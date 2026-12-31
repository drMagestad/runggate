"""
Validador de políticas: revisa tags.yaml, policy.yaml, model.yaml y permisos.yaml antes de cargarlos.

Busca tres clases de problemas:
  1. Estructura y referencias: tipos de regla desconocidos, claves faltantes o mal escritas,
     tags inexistentes, expresiones fuera de la gramática del motor, ids repetidos.
  2. Huecos: valores fuera de la envolvente segura alcanzables encadenando escrituras
     permitidas, tags escribibles sin tope, escrituras que pasan con el bloqueo de
     mantenimiento activo.
  3. Reglas muertas o que bloquean siempre.

Con --conectar, además se conecta a cada equipo (sin escribir nada) para comprobar lo que solo
se ve contra el PLC real: certificados, credenciales y tipos de dato de los nodos OPC UA.

Para las preguntas de alcanzabilidad usa el propio motor como oráculo, con la predicción
apagada (la predicción solo agrega bloqueos, así que el resultado es conservador).

Uso:  python -m runggate.validate [--policy ruta] [--tags ruta] [--model ruta] [--permisos ruta]
                                  [--tokens ruta] [--format text|json] [--strict] [--sellar] [--sello ruta]
                                  [--conectar]
Código de salida: 0 sin errores, 1 advertencias con --strict, 2 errores.
"""
import argparse
import ast
import os
import ipaddress
import re
import urllib.parse
import copy
import hashlib
import itertools
import json
import keyword
import math
import sys
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from .engine import ALLOW, APPROVAL, _BIN, _CMP, ExprError, InterlockEngine, ProcessModel, safe_eval
from .conectores.opcua import POLITICAS, POLITICAS_DEBILES, UA_ENTEROS, UA_TIPOS
from .equipos import LEGACY, tipo_de

ROOT = Path(__file__).resolve().parent.parent

ERROR, WARNING, INFO = "ERROR", "ADVERTENCIA", "INFO"
_LEVEL_ORDER = {ERROR: 0, WARNING: 1, INFO: 2}

RULE_KEYS = {
    "forbid": ({"tags"}, {"on_value"}),
    "range": ({"tags", "min", "max"}, set()),
    "rate": ({"tags", "max_change", "window_s"}, set()),
    "interlock": ({"tags", "deny_if"}, {"on_value"}),
    "approval": ({"tags", "when"}, set()),
    "predict": ({"tags", "hazard", "horizon_s"}, set()),
}
COMMON_KEYS = {"id", "type", "reason"}
SUPERVISE_KEYS = {"id", "hazard", "horizon_s", "safe_action", "reason"}
ENVELOPE_KEYS = {"safe_min", "safe_max", "source"}
LOCKOUT_KEYS = {"tag", "allow"}
PLC_KEYS = {"host", "port", "max_state_age_ms", "timeout_s", "supervise_stale_ms"}
EQUIPO_KEYS = PLC_KEYS | {"protocolo", "latido", "modo"}
OPCUA_KEYS = {"protocolo", "url", "seguridad", "certificado_servidor", "huella_sha256", "certificado_cliente",
              "clave_cliente", "clave_cliente_env", "usuario_env", "contrasena_env",
              "max_state_age_ms", "timeout_s", "supervise_stale_ms", "latido", "modo"}
OPCUA_REQUIRED = {"url", "seguridad", "certificado_servidor", "certificado_cliente", "clave_cliente",
                  "usuario_env", "contrasena_env"}
PROTOCOLS = {"modbus", "opcua"}
MODOS = {"control", "sombra"}
SIS_KEYS = {"sano", "motivo", "permitido"}
# Formas de NodeId aceptadas: ns=N;s=texto | ns=N;i=entero | i=entero (y g=, b= por completitud).
NODO_RE = re.compile(r"^(ns=\d+;)?(s=.+|i=\d+|g=[0-9A-Fa-f-]{36}|b=[A-Za-z0-9+/=]+)$")
ENV_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
LATIDO_UA = {"UInt16", "UInt32", "Int32"}
TIPOS = {"coil": "bool", "hr": "num"}
PLC_LIMITS = {"max_state_age_ms": (50, 2000), "timeout_s": (0.1, 10), "supervise_stale_ms": (200, 10000)}
REG_MAX = 65535
# Nombres que las expresiones de la política ya usan: un tag con ese nombre quedaría tapado.
RESERVED_NAMES = {"new", "old"}
AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SIN_PERMISOS = object()  # validate() sin permisos.yaml: no se revisan (tests de reglas sueltas)
# Textos de tags.yaml que le llegan al agente: cortos y sin saltos de línea, para que un
# tags.yaml manipulado no sirva para inyectarle instrucciones.
TEXT_LIMITS = {"desc": 120, "unit": 16}
MAX_GRID = 20000  # estados por pregunta; por encima no se puede demostrar nada y es error


@dataclass(frozen=True)
class Finding:
    level: str
    code: str
    where: str
    message: str

    def line(self):
        return f"{self.level:<11} {self.code:<20} {self.where}: {self.message}"


class Report:
    def __init__(self):
        self.findings = []

    def add(self, level, code, where, message):
        f = Finding(level, code, where, message)
        if f not in self.findings:
            self.findings.append(f)

    def _of(self, level):
        return [f for f in self.findings if f.level == level]

    @property
    def errors(self):
        return self._of(ERROR)

    @property
    def warnings(self):
        return self._of(WARNING)

    def sorted(self):
        return sorted(self.findings, key=lambda f: (_LEVEL_ORDER[f.level], f.code, f.where, f.message))

    def summary(self):
        return f"{len(self.errors)} errores, {len(self.warnings)} advertencias, {len(self._of(INFO))} info"

    def text(self):
        lines = [f.line() for f in self.sorted()]
        return "\n".join(lines + [self.summary()])

    def to_json(self):
        return json.dumps({
            "ok": not self.errors,
            "errores": len(self.errors),
            "advertencias": len(self.warnings),
            "info": len(self._of(INFO)),
            "hallazgos": [asdict(f) for f in self.sorted()],
        }, ensure_ascii=False, indent=2, sort_keys=True)

    def exit_code(self, strict=False):
        if self.errors:
            return 2
        if strict and self.warnings:
            return 1
        return 0


# ---------- carga de YAML: claves duplicadas son error, no "gana la última" ----------
class _StrictLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"clave duplicada: {key!r}", key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def parse_yaml(data):
    return yaml.load(data, Loader=_StrictLoader)  # noqa: S506 (SafeLoader con chequeo de duplicados)


def load_yaml(path):
    return parse_yaml(read_bytes(path).decode("utf-8"))


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


# ---------- sello: la configuración que se carga es la que se revisó ----------
SEAL_NAME = "sello.json"
SEAL_FORMAT = 1


def default_seal_path(policy_path=None):
    return Path(policy_path or ROOT / "config/policy.yaml").parent / SEAL_NAME


def config_digest(hashes):
    """Un solo hash para toda la configuración: identifica qué política tomó cada decisión."""
    return hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


def seal_document(hashes):
    return json.dumps({"formato": SEAL_FORMAT, "archivos": hashes, "configuracion": config_digest(hashes)},
                      indent=2, sort_keys=True) + "\n"


def check_seal(hashes, seal_path, rep, level):
    """Compara los hashes de lo que se leyó con el sello. Las diferencias se anotan con `level`."""
    w = str(Path(seal_path).name)
    try:
        doc = json.loads(read_bytes(seal_path).decode("utf-8"))
        sealed = doc["archivos"] if doc.get("formato") == SEAL_FORMAT else None
        if not isinstance(sealed, dict):
            raise ValueError("formato desconocido")
    except FileNotFoundError:
        rep.add(level, "SEAL-MISSING", w, "no hay sello: revisá la configuración y sellala con "
                "`python -m runggate.validate --sellar`")
        return
    except (OSError, ValueError, KeyError) as e:
        rep.add(level, "SEAL-INVALID", w, f"el sello no se puede leer ({e})")
        return
    for name in sorted(set(hashes) | set(sealed)):
        if hashes.get(name) != sealed.get(name):
            rep.add(level, "SEAL-MISMATCH", f"{w}:{name}",
                    "el archivo no es el que se selló: cambió después de la última revisión")


# ---------- expresiones ----------
_ALLOWED_NODES = (ast.Expression, ast.Constant, ast.Name, ast.Load, ast.UnaryOp, ast.Not, ast.USub,
                  ast.BoolOp, ast.And, ast.Or, ast.BinOp, ast.Compare, *_BIN, *_CMP)


def check_expr(expr, names, where, rep):
    """Devuelve el AST si la expresión es válida para safe_eval, o None (y anota el error)."""
    if not isinstance(expr, str) or not expr.strip():
        rep.add(ERROR, "EXPR-INVALID", where, "la expresión tiene que ser un texto no vacío")
        return None
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as e:
        rep.add(ERROR, "EXPR-INVALID", where, f"sintaxis inválida: {e.msg}")
        return None
    ok = True
    for n in ast.walk(tree):
        if not isinstance(n, _ALLOWED_NODES):
            rep.add(ERROR, "EXPR-INVALID", where, f"construcción no permitida: {type(n).__name__}")
            ok = False
        elif isinstance(n, ast.Constant) and (isinstance(n.value, str) or n.value is None
                                               or not isinstance(n.value, (int, float, bool))):
            rep.add(ERROR, "EXPR-INVALID", where, f"constante no permitida: {n.value!r}")
            ok = False
        elif isinstance(n, ast.Name) and n.id not in names | {"True", "False"}:
            rep.add(ERROR, "EXPR-UNKNOWN-NAME", where, f"nombre desconocido: {n.id}")
            ok = False
        elif isinstance(n, ast.BinOp) and isinstance(n.op, ast.Div):
            if not (isinstance(n.right, ast.Constant) and n.right.value not in (0, False)):
                rep.add(WARNING, "EXPR-DIV", where,
                        "división por algo que no es una constante distinta de cero: puede fallar en tiempo de ejecución")
    return tree if ok else None


def expr_names(tree):
    return {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id not in ("True", "False")}


def expr_constants(tree):
    return {n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)) and not isinstance(n.value, bool)}


def _safe_text(x, limit):
    return isinstance(x, str) and len(x) <= limit and not any(unicodedata.category(c)[0] == "C" for c in x)


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


# ---------- validación ----------
class _Ctx:
    def __init__(self, tags, rules, supervise, envelope, lockout, model_cfg):
        self.tags = tags
        self.rules = rules
        self.supervise = supervise
        self.envelope = envelope
        self.lockout = lockout
        self.model_cfg = model_cfg
        self.trees = {}       # (rule_id, key) -> ast
        self.constants = set()

    def writable(self, name):
        m = self.tags.get(name)
        return isinstance(m, dict) and m.get("writable", True) is not False

    def is_coil(self, name):
        return self.tags[name]["tipo"] == "bool"

    def resolution(self, name):
        m = self.tags[name]
        if m.get("ua_tipo") in ("Float", "Double"):
            return 0.001
        return float(m.get("scale", 1))


def _check_tags(tags_cfg, rep):
    if not isinstance(tags_cfg, dict) or not isinstance(tags_cfg.get("tags"), dict) or not tags_cfg["tags"]:
        rep.add(ERROR, "TAGS-INVALID", "tags.yaml", "falta la sección `tags` o está vacía")
        return None
    tags = tags_cfg["tags"]
    implicit = []
    seen_addr = {}
    eqs = tags_cfg.get("equipos") if isinstance(tags_cfg.get("equipos"), dict) else {}
    protos = {n: c.get("protocolo", "modbus") for n, c in eqs.items() if isinstance(c, dict)}
    for name, m in tags.items():
        w = f"tags.yaml:{name}"
        if not isinstance(name, str) or not name.isidentifier() or keyword.iskeyword(name) or name in RESERVED_NAMES:
            rep.add(ERROR, "TAG-RESERVED-NAME", w,
                    "el nombre tiene que ser un identificador que no choque con `new`, `old`, `True`, "
                    "`False` ni palabras reservadas de Python")
            continue
        if not isinstance(m, dict):
            rep.add(ERROR, "TAG-INVALID", w, "la definición tiene que ser un mapa")
            continue
        if protos.get(m.get("equipo")) == "opcua":
            if _check_tag_opcua(name, m, w, seen_addr, rep):
                if "writable" not in m:
                    implicit.append(name)
                elif not isinstance(m["writable"], bool):
                    rep.add(ERROR, "TAG-INVALID", w, "`writable` tiene que ser true o false")
                for key, limit in TEXT_LIMITS.items():
                    if key in m and not _safe_text(m[key], limit):
                        rep.add(ERROR, "TAG-TEXT-UNSAFE", w,
                                f"`{key}` tiene que ser un texto de hasta {limit} caracteres, sin saltos de línea "
                                "ni caracteres de control (le llega al agente)")
            continue
        if "nodo" in m or "ua_tipo" in m:
            rep.add(ERROR, "TAG-INVALID", w, "`nodo` y `ua_tipo` son de equipos OPC UA; en Modbus van `table` y `address`")
            continue
        if m.get("table") not in ("coil", "hr"):
            rep.add(ERROR, "TAG-INVALID", w, "`table` tiene que ser coil o hr")
            continue
        if "tipo" in m and m["tipo"] != TIPOS[m["table"]]:
            rep.add(ERROR, "TAG-INVALID", w, f"`tipo` {m['tipo']!r} no corresponde a la tabla {m['table']} "
                                              f"(tiene que ser {TIPOS[m['table']]})")
        eq = m.get("equipo")
        addr = m.get("address")
        if not isinstance(addr, int) or isinstance(addr, bool) or addr < 0:
            rep.add(ERROR, "TAG-INVALID", w, "`address` tiene que ser un entero >= 0")
        elif (eq, m["table"], addr) in seen_addr:
            rep.add(ERROR, "TAG-DUP-ADDRESS", w, f"misma dirección que {seen_addr[(eq, m['table'], addr)]}")
        else:
            seen_addr[(eq, m["table"], addr)] = name
        for key, limit in TEXT_LIMITS.items():
            if key in m and not _safe_text(m[key], limit):
                rep.add(ERROR, "TAG-TEXT-UNSAFE", w,
                        f"`{key}` tiene que ser un texto de hasta {limit} caracteres, sin saltos de línea "
                        "ni caracteres de control (le llega al agente)")
        if "writable" not in m:
            implicit.append(name)
        elif not isinstance(m["writable"], bool):
            rep.add(ERROR, "TAG-INVALID", w, "`writable` tiene que ser true o false")
        scale = m.get("scale", 1)
        if not _num(scale) or scale <= 0:
            rep.add(ERROR, "TAG-INVALID", w, "`scale` tiene que ser un número positivo")
            continue
        if m["table"] == "hr" and m.get("writable", True) is not False:
            span = m.get("span")
            if span is None:
                rep.add(WARNING, "NO-SPAN", w, "tag analógico escribible sin `span` (escala de ingeniería)")
            elif not (isinstance(span, list) and len(span) == 2 and all(_num(x) for x in span) and span[0] < span[1]):
                rep.add(ERROR, "TAG-INVALID", w, "`span` tiene que ser [mínimo, máximo] con mínimo < máximo")
            elif span[0] / scale < 0 or span[1] / scale > REG_MAX:
                rep.add(ERROR, "SPAN-NOT-REPRESENTABLE", w,
                        f"el span {span} no entra en un registro de 16 bits sin signo con escala {scale}")
    if implicit:
        rep.add(WARNING, "IMPLICIT-WRITABLE", "tags.yaml",
                f"`writable` no declarado (vale true por defecto) en: {', '.join(sorted(implicit))}")
    return tags


def _check_tag_opcua(name, m, w, seen, rep):
    """Un tag de un equipo OPC UA: nodo y tipo de dato, sin tabla ni dirección. True si se puede seguir."""
    if "table" in m or "address" in m or "scale" in m:
        rep.add(ERROR, "TAG-INVALID", w, "en un equipo OPC UA cada tag usa `nodo` y `ua_tipo` (sin `table`, "
                                          "`address` ni `scale`: el servidor da el valor en unidades de ingeniería)")
        return False
    nodo, ut = m.get("nodo"), m.get("ua_tipo")
    ok = True
    if not isinstance(nodo, str) or not NODO_RE.match(nodo):
        rep.add(ERROR, "OPCUA-NODE-INVALID", w, f"`nodo` tiene que ser un NodeId como \"ns=2;s=Tanque.Bomba\", no {nodo!r}")
        ok = False
    elif (m.get("equipo"), "nodo", nodo) in seen:
        rep.add(ERROR, "TAG-DUP-ADDRESS", w, f"mismo nodo que {seen[(m.get('equipo'), 'nodo', nodo)]}")
    else:
        seen[(m.get("equipo"), "nodo", nodo)] = name
    if ut not in UA_TIPOS:
        rep.add(ERROR, "OPCUA-NODE-INVALID", w, f"`ua_tipo` tiene que ser uno de {', '.join(UA_TIPOS)}, no {ut!r}")
        return False
    tipo = "bool" if ut == "Boolean" else "num"
    if "tipo" in m and m["tipo"] != tipo:
        rep.add(ERROR, "TAG-INVALID", w, f"`tipo` {m['tipo']!r} no corresponde a ua_tipo {ut} (tiene que ser {tipo})")
    if tipo == "num" and m.get("writable", True) is not False:
        span = m.get("span")
        if span is None:
            rep.add(WARNING, "NO-SPAN", w, "tag analógico escribible sin `span` (escala de ingeniería)")
        elif not (isinstance(span, list) and len(span) == 2 and all(_num(x) for x in span) and span[0] < span[1]):
            rep.add(ERROR, "TAG-INVALID", w, "`span` tiene que ser [mínimo, máximo] con mínimo < máximo")
        elif ut in UA_ENTEROS and not (UA_ENTEROS[ut][0] <= span[0] and span[1] <= UA_ENTEROS[ut][1]):
            rep.add(ERROR, "UA-TYPE-SPAN", w, f"el span {span} no entra en un {ut} {list(UA_ENTEROS[ut])}")
    return ok


def _host_local(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_opcua_cfg(c, w, rep):
    extra = set(c) - OPCUA_KEYS
    if extra:
        rep.add(ERROR, "PLC-INVALID", w, f"claves desconocidas: {', '.join(sorted(map(str, extra)))}")
    missing = OPCUA_REQUIRED - set(c)
    if missing:
        rep.add(ERROR, "PLC-INVALID", w, f"faltan claves: {', '.join(sorted(missing))}")
    url = c.get("url")
    host = None
    if isinstance(url, str):
        u = urllib.parse.urlsplit(url)
        host = u.hostname
        if u.scheme != "opc.tcp" or not host:
            rep.add(ERROR, "PLC-INVALID", w, f"`url` tiene que ser opc.tcp://host:puerto/..., no {url!r}")
    elif "url" in c:
        rep.add(ERROR, "PLC-INVALID", w, "`url` tiene que ser un texto")
    seg = c.get("seguridad")
    if "seguridad" in c:
        pol = seg.get("politica") if isinstance(seg, dict) else None
        modo = seg.get("modo", "SignAndEncrypt") if isinstance(seg, dict) else None
        if not isinstance(seg, dict) or set(seg) - {"politica", "modo"}:
            rep.add(ERROR, "OPCUA-SECURITY", w, "`seguridad` tiene que ser {politica, modo}")
        elif pol in POLITICAS_DEBILES:
            rep.add(ERROR, "OPCUA-SECURITY", w, f"la política {pol} no da seguridad suficiente; usá {', '.join(POLITICAS)}")
        elif pol not in POLITICAS:
            rep.add(ERROR, "OPCUA-SECURITY", w, f"política desconocida {pol!r}; aceptadas: {', '.join(POLITICAS)}")
        elif modo != "SignAndEncrypt":
            rep.add(ERROR, "OPCUA-SECURITY", w, f"el modo tiene que ser SignAndEncrypt (firmado y cifrado), no {modo!r}")
    for key in ("certificado_servidor", "certificado_cliente", "clave_cliente"):
        if key in c and (not isinstance(c[key], str) or not c[key]):
            rep.add(ERROR, "OPCUA-CERT", w, f"`{key}` tiene que ser la ruta de un archivo")
    huella = c.get("huella_sha256")
    if huella is not None and not (isinstance(huella, str) and re.fullmatch(r"[0-9a-fA-F]{64}", huella)):
        rep.add(ERROR, "OPCUA-CERT", w, "`huella_sha256` tiene que ser la huella SHA-256 del certificado (64 hexadecimales)")
    elif huella is None and host and not _host_local(host):
        rep.add(WARNING, "OPCUA-CERT-NOT-SEALED", w,
                "el certificado del servidor está fijado solo por archivo: declarando `huella_sha256` queda dentro del sello")
    for key in ("usuario_env", "contrasena_env", "clave_cliente_env"):
        if key in c and not (isinstance(c[key], str) and ENV_RE.match(c[key])):
            rep.add(ERROR, "OPCUA-CREDENTIALS", w,
                    f"`{key}` tiene que ser el nombre de una variable de entorno (MAYÚSCULAS_Y_GUIONES): "
                    "las credenciales nunca van en el archivo")
    for key, (lo, hi) in PLC_LIMITS.items():
        if key in c and not (_num(c[key]) and lo <= c[key] <= hi):
            rep.add(ERROR, "PLC-INVALID", w, f"`{key}` tiene que ser un número entre {lo} y {hi}")


def _check_plc_cfg(plc, w, keys, rep):
    extra = set(plc) - keys
    if extra:
        rep.add(ERROR, "PLC-INVALID", w, f"claves desconocidas: {', '.join(sorted(map(str, extra)))}")
    if not isinstance(plc.get("host"), str) or not plc["host"]:
        rep.add(ERROR, "PLC-INVALID", w, "`host` tiene que ser un texto")
    port = plc.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        rep.add(ERROR, "PLC-INVALID", w, "`port` tiene que ser un entero entre 1 y 65535")
    for key, (lo, hi) in PLC_LIMITS.items():
        if key in plc and not (_num(plc[key]) and lo <= plc[key] <= hi):
            rep.add(ERROR, "PLC-INVALID", w, f"`{key}` tiene que ser un número entre {lo} y {hi}")
    if isinstance(plc.get("host"), str) and plc["host"] and not _host_local(plc["host"]):
        rep.add(WARNING, "PLC-UNENCRYPTED", w,
                "Modbus TCP no cifra ni autentica: fuera de esta máquina, el PLC tiene que estar en una red "
                "segmentada solo para RungGate (ver SECURITY.md)")


def _check_equipos(tags_cfg, tags, rep):
    """Valida `equipos:` (o el `plc:` anterior a la v0.7) y que cada tag apunte a un equipo que existe.

    Devuelve {equipo: cfg} o None si no se puede seguir.
    """
    if not isinstance(tags_cfg, dict):
        return None
    has_eq, has_plc = "equipos" in tags_cfg, "plc" in tags_cfg
    if has_eq and has_plc:
        rep.add(ERROR, "EQUIPO-INVALID", "tags.yaml", "hay `equipos` y `plc` a la vez: usá solo `equipos`")
        return None
    if not has_eq:
        plc = tags_cfg.get("plc")
        w = "tags.yaml:plc"
        if not isinstance(plc, dict):
            rep.add(ERROR, "PLC-INVALID", w, "falta la sección `equipos` (o `plc`, con host y port)")
            return None
        rep.add(WARNING, "CONFIG-LEGACY", w,
                f"formato anterior a la v0.7: se carga como un equipo llamado {LEGACY}. "
                "Pasalo a `equipos:`; en una versión próxima va a dejar de aceptarse")
        _check_plc_cfg(plc, w, PLC_KEYS, rep)
        for name, m in (tags or {}).items():
            if isinstance(m, dict) and m.get("equipo", LEGACY) != LEGACY:
                rep.add(ERROR, "EQUIPO-UNKNOWN", f"tags.yaml:{name}", f"equipo {m['equipo']!r} inexistente")
        return {LEGACY: plc}
    eqs = tags_cfg["equipos"]
    if not isinstance(eqs, dict) or not eqs:
        rep.add(ERROR, "EQUIPO-INVALID", "tags.yaml:equipos", "tiene que ser un mapa no vacío nombre -> {protocolo, host, port, ...}")
        return None
    good = {}
    for name, c in eqs.items():
        w = f"tags.yaml:equipos.{name}"
        if not isinstance(name, str) or not name.isidentifier():
            rep.add(ERROR, "EQUIPO-INVALID", w, "el nombre del equipo tiene que ser un identificador")
            continue
        if not isinstance(c, dict):
            rep.add(ERROR, "EQUIPO-INVALID", w, "tiene que ser un mapa")
            continue
        proto = c.get("protocolo", "modbus")
        if proto not in PROTOCOLS:
            rep.add(ERROR, "EQUIPO-INVALID", w, f"protocolo no soportado {proto!r}; soportados: {', '.join(sorted(PROTOCOLS))}")
            continue
        if proto == "opcua":
            _check_opcua_cfg(c, w, rep)
        else:
            _check_plc_cfg(c, w, EQUIPO_KEYS, rep)
        _check_modo(name, c, w, rep)
        good[name] = c
    for name, m in (tags or {}).items():
        if not isinstance(m, dict):
            continue
        eq = m.get("equipo")
        if eq is None:
            rep.add(ERROR, "EQUIPO-UNKNOWN", f"tags.yaml:{name}", "falta `equipo`: con `equipos:` cada tag dice a qué equipo pertenece")
        elif eq not in eqs:
            rep.add(ERROR, "EQUIPO-UNKNOWN", f"tags.yaml:{name}", f"equipo {eq!r} inexistente")
    return good


def _check_modo(name, c, w, rep):
    """`modo: control` (por defecto) o `modo: sombra`: en sombra RungGate solo lee."""
    modo = c.get("modo", "control")
    if modo not in MODOS:
        rep.add(ERROR, "MODE-INVALID", w, f"`modo` tiene que ser control o sombra, no {modo!r}")
        return
    if modo != "sombra":
        return
    rep.add(INFO, "MODE-SHADOW", w,
            f"{name} está en modo sombra: RungGate lee y anota qué hubiera hecho, pero no escribe nada en este equipo")
    if c.get("latido"):
        rep.add(WARNING, "SHADOW-HEARTBEAT", w,
                f"en sombra RungGate no escribe el latido de {name}: si la lógica del PLC tiene armado el corte por "
                "latido, va a parar lo que esté andando. Desarmalo mientras dure la sombra")


def _check_latidos(equipos, tags, rep):
    """El tag de latido lo escribe solo RungGate: tiene que existir en su equipo, ser numérico y no escribible."""
    for eq, c in sorted(equipos.items()):
        lat = c.get("latido")
        if lat is None:
            continue
        w = f"tags.yaml:equipos.{eq}.latido"
        if not isinstance(lat, dict) or set(lat) != {"tag"}:
            rep.add(ERROR, "HEARTBEAT-INVALID", w, "tiene que ser {tag: <registro>}")
            continue
        t = lat["tag"]
        m = tags.get(t) if isinstance(t, str) else None
        if m is None:
            rep.add(ERROR, "HEARTBEAT-INVALID", w, f"tag inexistente {t!r}")
        elif m.get("equipo") != eq:
            rep.add(ERROR, "HEARTBEAT-INVALID", w, f"{t} pertenece a otro equipo ({m.get('equipo')})")
        elif m.get("tipo") != "num" or m.get("scale", 1) != 1:
            rep.add(ERROR, "HEARTBEAT-INVALID", w, f"{t} tiene que ser un registro numérico sin escala")
        elif "ua_tipo" in m and m["ua_tipo"] not in LATIDO_UA:
            rep.add(ERROR, "HEARTBEAT-INVALID", w,
                    f"{t} es {m['ua_tipo']}: el contador de latido llega a 65535, tiene que ser {', '.join(sorted(LATIDO_UA))}")
        elif m.get("writable", True) is not False:
            rep.add(ERROR, "HEARTBEAT-WRITABLE", w,
                    f"{t} es escribible: el latido lo escribe solo RungGate; declaralo `writable: false`")


def _check_rules(ctx, rep):
    ids = set()
    names = set(ctx.tags) | {"new", "old"}
    for i, r in enumerate(ctx.rules):
        if not isinstance(r, dict):
            rep.add(ERROR, "RULE-INVALID", f"rules[{i}]", "la regla tiene que ser un mapa")
            continue
        rid = r.get("id")
        w = f"policy.yaml:{rid if isinstance(rid, str) else f'rules[{i}]'}"
        if not isinstance(rid, str) or not rid:
            rep.add(ERROR, "RULE-INVALID", w, "falta `id`")
        elif rid in ids:
            rep.add(ERROR, "RULE-DUP-ID", w, "id repetido")
        ids.add(rid)
        t = r.get("type")
        if t not in RULE_KEYS:
            rep.add(ERROR, "RULE-UNKNOWN-TYPE", w,
                    f"tipo desconocido {t!r}: el motor la ignoraría en silencio. Tipos válidos: {', '.join(RULE_KEYS)}")
            continue
        req, opt = RULE_KEYS[t]
        missing = (req | COMMON_KEYS) - set(r)
        extra = set(r) - req - opt - COMMON_KEYS
        if missing:
            rep.add(ERROR, "RULE-MISSING-KEY", w, f"faltan claves: {', '.join(sorted(missing))}")
        if extra:
            rep.add(ERROR, "RULE-UNKNOWN-KEY", w, f"claves desconocidas: {', '.join(sorted(extra))}")
        if "reason" in r and (not isinstance(r["reason"], str) or not r["reason"].strip()):
            rep.add(ERROR, "RULE-INVALID", w, "`reason` tiene que explicar el bloqueo")
        tl = r.get("tags")
        if not isinstance(tl, list) or not tl or not all(isinstance(x, str) for x in tl):
            rep.add(ERROR, "RULE-INVALID", w, "`tags` tiene que ser una lista no vacía de nombres")
            tl = []
        for tag in tl:
            if tag not in ctx.tags:
                rep.add(ERROR, "RULE-UNKNOWN-TAG", w, f"tag inexistente {tag}: la regla nunca se aplicaría")
            elif not ctx.writable(tag):
                rep.add(WARNING, "RULE-READONLY-TAG", w, f"{tag} es de solo lectura: la regla nunca se evalúa sobre él")
        known = [x for x in tl if x in ctx.tags and isinstance(ctx.tags[x], dict) and "tipo" in ctx.tags[x]]
        if "on_value" in r:
            for tag in known:
                coil = ctx.is_coil(tag)
                v = r["on_value"]
                if coil and not (isinstance(v, bool) or v in (0, 1)):
                    rep.add(ERROR, "RULE-INVALID", w, f"`on_value` de un coil ({tag}) tiene que ser true/false")
                elif not coil and not _num(v):
                    rep.add(ERROR, "RULE-INVALID", w, f"`on_value` de {tag} tiene que ser un número")
        if t in ("range", "rate"):
            for tag in known:
                if ctx.is_coil(tag):
                    rep.add(ERROR, "RULE-TYPE-MISMATCH", w, f"una regla {t} no tiene sentido sobre el coil {tag}")
        if t == "range" and not missing:
            lo, hi = r["min"], r["max"]
            if not (_num(lo) and _num(hi)):
                rep.add(ERROR, "RULE-INVALID", w, "`min` y `max` tienen que ser números finitos")
            elif lo > hi:
                rep.add(ERROR, "RANGE-EMPTY", w, f"min {lo} > max {hi}: bloquea cualquier valor")
            else:
                ctx.constants |= {lo, hi}
        if t == "rate" and not missing:
            if not (_num(r["max_change"]) and r["max_change"] > 0 and _num(r["window_s"]) and r["window_s"] > 0):
                rep.add(ERROR, "RULE-INVALID", w, "`max_change` y `window_s` tienen que ser números positivos")
        if t == "predict" and not missing:
            if not (_num(r["horizon_s"]) and r["horizon_s"] > 0):
                rep.add(ERROR, "RULE-INVALID", w, "`horizon_s` tiene que ser un número positivo")
            if ctx.model_cfg is None:
                rep.add(ERROR, "PREDICT-NO-MODEL", w, "regla predictiva sin model.yaml: el motor la apagaría en silencio")
        for key in ("deny_if", "when", "hazard"):
            if key in r:
                allowed = set(ctx.tags) if key == "hazard" else names
                tree = check_expr(r[key], allowed, f"{w}.{key}", rep)
                if tree is not None:
                    ctx.trees[(rid, key)] = tree
                    ctx.constants |= expr_constants(tree)


def _check_supervise(ctx, rep):
    ids = set()
    for i, s in enumerate(ctx.supervise):
        if not isinstance(s, dict):
            rep.add(ERROR, "SUP-INVALID", f"supervise[{i}]", "tiene que ser un mapa")
            continue
        sid = s.get("id", f"supervise[{i}]")
        w = f"policy.yaml:{sid}"
        if sid in ids:
            rep.add(ERROR, "SUP-DUP-ID", w, "id repetido")
        ids.add(sid)
        missing, extra = SUPERVISE_KEYS - set(s), set(s) - SUPERVISE_KEYS
        if missing:
            rep.add(ERROR, "SUP-MISSING-KEY", w, f"faltan claves: {', '.join(sorted(missing))}")
        if extra:
            rep.add(ERROR, "SUP-UNKNOWN-KEY", w, f"claves desconocidas: {', '.join(sorted(extra))}")
        if ctx.model_cfg is None:
            rep.add(ERROR, "SUP-NO-MODEL", w, "la vigilancia necesita model.yaml")
        if "hazard" in s:
            tree = check_expr(s["hazard"], set(ctx.tags), f"{w}.hazard", rep)
            if tree is not None:
                ctx.constants |= expr_constants(tree)
        if "horizon_s" in s and not (_num(s["horizon_s"]) and s["horizon_s"] > 0):
            rep.add(ERROR, "SUP-INVALID", w, "`horizon_s` tiene que ser un número positivo")
        act = s.get("safe_action")
        if act is not None:
            if not isinstance(act, dict) or not act:
                rep.add(ERROR, "SUP-INVALID", w, "`safe_action` tiene que ser un mapa no vacío")
                continue
            for tag, v in act.items():
                if tag not in ctx.tags:
                    rep.add(ERROR, "SUP-UNKNOWN-TAG", w, f"safe_action sobre tag inexistente {tag}")
                elif ctx.tags[tag].get("tipo") != "bool":
                    rep.add(ERROR, "SUP-SAFE-ACTION", w, f"safe_action solo admite coils; {tag} no lo es")
                elif v not in (0, False):
                    rep.add(ERROR, "SUP-SAFE-ACTION", w,
                            f"safe_action tiene que des-energizar ({tag}: 0), no {v!r}")


def _check_model(ctx, rep):
    if ctx.model_cfg is None:
        return
    w = "model.yaml"
    try:
        ProcessModel(ctx.model_cfg)
    except (ExprError, TypeError, ValueError, AttributeError) as e:
        rep.add(ERROR, "MODEL-INVALID", w, str(e))
        return
    names = set(ctx.tags)
    for line in ctx.model_cfg.get("logic", []) or []:
        m = ProcessModel._ASSIGN.match(line)
        var, expr = m.group(1), m.group(2)
        if var not in names:
            rep.add(ERROR, "MODEL-UNKNOWN-NAME", w, f"la lógica asigna {var}, que no es un tag")
        check_expr(expr, names, f"{w}:logic {var}", rep)
    derivs = ctx.model_cfg.get("derivatives", {}) or {}
    if not isinstance(derivs, dict):
        rep.add(ERROR, "MODEL-INVALID", w, "`derivatives` tiene que ser un mapa")
        derivs = {}
    for var, expr in derivs.items():
        if var not in names:
            rep.add(ERROR, "MODEL-UNKNOWN-NAME", w, f"derivada de {var}, que no es un tag")
        check_expr(expr, names, f"{w}:derivatives {var}", rep)
    for var, lim in (ctx.model_cfg.get("limits", {}) or {}).items():
        if var not in names:
            rep.add(ERROR, "MODEL-UNKNOWN-NAME", w, f"límite de {var}, que no es un tag")
        if not (isinstance(lim, list) and len(lim) == 2 and all(_num(x) for x in lim) and lim[0] <= lim[1]):
            rep.add(ERROR, "MODEL-INVALID", w, f"límite de {var} tiene que ser [mínimo, máximo]")


def _check_envelope(ctx, rep):
    env = ctx.envelope
    if env is None:
        env = {}
    if not isinstance(env, dict):
        rep.add(ERROR, "ENV-INVALID", "policy.yaml:envelope", "tiene que ser un mapa tag -> {safe_min, safe_max, source}")
        env = {}
    analog = [n for n in ctx.tags if ctx.writable(n) and ctx.tags[n].get("tipo") == "num"]
    for name in analog:
        if name not in env:
            rep.add(ERROR, "ENV-MISSING", f"policy.yaml:envelope.{name}",
                    f"{name} es escribible y no tiene envolvente segura declarada (safe_min, safe_max)")
    good = {}
    for name, e in env.items():
        w = f"policy.yaml:envelope.{name}"
        if name not in ctx.tags:
            rep.add(ERROR, "ENV-UNKNOWN-TAG", w, "tag inexistente")
            continue
        if ctx.tags[name].get("tipo") != "num":
            rep.add(ERROR, "ENV-INVALID", w, "la envolvente es para tags analógicos")
            continue
        if not ctx.writable(name):
            rep.add(WARNING, "ENV-READONLY-TAG", w, "tag de solo lectura: la envolvente no se usa")
            continue
        if not isinstance(e, dict):
            rep.add(ERROR, "ENV-INVALID", w, "tiene que ser un mapa {safe_min, safe_max, source}")
            continue
        extra = set(e) - ENVELOPE_KEYS
        if extra:
            rep.add(ERROR, "ENV-INVALID", w, f"claves desconocidas: {', '.join(sorted(extra))}")
        lo, hi = e.get("safe_min"), e.get("safe_max")
        if not (_num(lo) and _num(hi)) or lo > hi:
            rep.add(ERROR, "ENV-INVALID", w, "safe_min y safe_max tienen que ser números con safe_min <= safe_max")
            continue
        if not isinstance(e.get("source"), str) or not e["source"].strip():
            rep.add(WARNING, "ENV-NO-SOURCE", w, "falta `source`: de dónde sale el límite (curva, HAZOP, laboratorio)")
        span = ctx.tags[name].get("span")
        if isinstance(span, list) and len(span) == 2 and (lo < span[0] or hi > span[1]):
            rep.add(WARNING, "ENV-OUTSIDE-SPAN", w, f"la envolvente [{lo}, {hi}] sale del span {span}")
        good[name] = (lo, hi)
        ctx.constants |= {lo, hi}
    return good


def _check_lockout(ctx, rep):
    """Devuelve una lista de (equipo, tag, allow): un bloqueo de mantenimiento por equipo.

    Forma de un equipo: {tag, allow}. Forma por equipo: {EQUIPO: {tag, allow}, ...}.
    """
    lk = ctx.lockout
    w = "policy.yaml:lockout"
    if lk is None:
        rep.add(WARNING, "LOTO-UNDECLARED", w,
                "no hay bloqueo de mantenimiento declarado: no se puede verificar qué pasa con el bloqueo activo")
        return []
    if not isinstance(lk, dict) or not lk:
        rep.add(ERROR, "LOTO-INVALID", w, "tiene que ser {tag: <coil>, allow: {...}} o {EQUIPO: {tag, allow}, ...}")
        return []
    if "tag" in lk:
        items = [(None, lk, w)]
    else:
        items = [(eq, v, f"{w}.{eq}") for eq, v in sorted(lk.items(), key=lambda kv: str(kv[0]))]
    out = []
    for eq, one, wi in items:
        r = _check_one_lockout(ctx, eq, one, wi, rep)
        if r:
            out.append(r)
    seen = {}
    for eq, _, _ in out:
        if eq in seen:
            rep.add(ERROR, "LOCKOUT-EQUIPO", w, f"el equipo {eq} tiene más de un bloqueo de mantenimiento")
        seen[eq] = True
    equipos = {m.get("equipo") for m in ctx.tags.values() if isinstance(m, dict)}
    for eq in sorted(e for e in equipos - set(seen) if e is not None):
        if any(ctx.writable(n) and ctx.tags[n].get("equipo") == eq for n in ctx.tags):
            rep.add(WARNING, "LOTO-UNDECLARED", f"{w}.{eq}",
                    f"el equipo {eq} no tiene bloqueo de mantenimiento declarado")
    return out


def _check_one_lockout(ctx, eq, lk, w, rep):
    if not isinstance(lk, dict) or set(lk) - LOCKOUT_KEYS or "tag" not in lk:
        rep.add(ERROR, "LOTO-INVALID", w, "tiene que ser {tag: <coil>, allow: {TAG: false, ...}}")
        return None
    tag = lk["tag"]
    if tag not in ctx.tags or ctx.tags[tag].get("tipo") != "bool":
        rep.add(ERROR, "LOTO-INVALID", w, f"`tag` tiene que ser un coil declarado; {tag!r} no lo es")
        return None
    tag_eq = ctx.tags[tag].get("equipo")
    if eq is None:
        eq = tag_eq
    elif tag_eq != eq:
        rep.add(ERROR, "LOCKOUT-EQUIPO", w, f"{tag} es del equipo {tag_eq}, no de {eq}")
        return None
    allow = lk.get("allow") or {}
    if not isinstance(allow, dict):
        rep.add(ERROR, "LOTO-INVALID", w, "`allow` tiene que ser un mapa TAG: valor")
        return None
    ok = {}
    for t, v in allow.items():
        if t not in ctx.tags or ctx.tags[t].get("tipo") != "bool":
            rep.add(ERROR, "LOTO-INVALID", w, f"`allow` solo admite coils declarados; {t!r} no lo es")
        elif ctx.tags[t].get("equipo") != eq:
            rep.add(ERROR, "LOCKOUT-EQUIPO", w,
                    f"`allow` de {eq} incluye {t}, que es del equipo {ctx.tags[t].get('equipo')}: "
                    "cada bloqueo solo permite paradas de su propio equipo")
        elif v not in (0, False):
            rep.add(ERROR, "LOTO-INVALID", w, f"`allow` solo admite escrituras que des-energizan ({t}: false), no {v!r}")
        else:
            ok[t] = False
    return eq, tag, ok


def _check_sis(ctx, sis, equipos, lockout, rep):
    """`sis:` = {EQUIPO: {sano, motivo, permitido?}}. El tag `sano` lo da el SIS: solo lectura, y nadie lo escribe."""
    if sis is None:
        return
    w = "policy.yaml:sis"
    if not isinstance(sis, dict) or not sis:
        rep.add(ERROR, "SIS-INVALID", w, "tiene que ser un mapa EQUIPO: {sano: <tag>, motivo: <texto>, permitido: {...}}")
        return
    escritos = {}  # tag -> quién lo escribe (vigilancia, bloqueo, latido)
    for s_ in ctx.supervise:
        if isinstance(s_, dict) and isinstance(s_.get("safe_action"), dict):
            for t in s_["safe_action"]:
                escritos.setdefault(t, f"la vigilancia {s_.get('id')}")
    for eq, lk_tag, allow in lockout:
        escritos.setdefault(lk_tag, f"el bloqueo de {eq}")
        for t in allow:
            escritos.setdefault(t, f"el bloqueo de {eq}")
    for eq, c in equipos.items():
        if isinstance(c, dict) and isinstance(c.get("latido"), dict):
            escritos.setdefault(c["latido"].get("tag"), f"el latido de {eq}")
    for eq, c in sorted(sis.items(), key=lambda kv: str(kv[0])):
        wi = f"{w}.{eq}"
        if eq not in equipos:
            rep.add(ERROR, "SIS-INVALID", wi, f"equipo {eq!r} inexistente")
            continue
        if not isinstance(c, dict) or set(c) - SIS_KEYS or "sano" not in c:
            rep.add(ERROR, "SIS-INVALID", wi, "tiene que ser {sano: <tag>, motivo: <texto>, permitido: {TAG: valor}}")
            continue
        sano = c["sano"]
        m = ctx.tags.get(sano) if isinstance(sano, str) else None
        if m is None:
            rep.add(ERROR, "SIS-INVALID", wi, f"`sano` tiene que ser un tag declarado; {sano!r} no lo es")
            continue
        if m.get("equipo") != eq:
            rep.add(ERROR, "SIS-INVALID", wi, f"{sano} es del equipo {m.get('equipo')}, no de {eq}")
        if m.get("tipo") != "bool":
            rep.add(ERROR, "SIS-INVALID", wi, f"{sano} tiene que ser booleano (sano / no sano)")
        if ctx.writable(sano):
            rep.add(ERROR, "SIS-WRITABLE", wi, f"{sano} es escribible: el estado del SIS lo da el SIS; declaralo `writable: false`")
        if sano in escritos:
            rep.add(ERROR, "SIS-TAG-WRITTEN", wi, f"{escritos[sano]} escribe {sano}: RungGate nunca escribe tags del SIS")
        if "motivo" in c and not _safe_text(c["motivo"], TEXT_LIMITS["desc"]):
            rep.add(ERROR, "SIS-INVALID", wi, f"`motivo` tiene que ser un texto de hasta {TEXT_LIMITS['desc']} caracteres")
        perm = c.get("permitido")
        if perm is None:
            if not any(x[0] == eq for x in lockout):
                rep.add(WARNING, "SIS-NOTHING-ALLOWED", wi,
                        f"sin `permitido` ni bloqueo de mantenimiento en {eq}: con el SIS no sano no se permite ninguna escritura")
            continue
        if not isinstance(perm, dict):
            rep.add(ERROR, "SIS-INVALID", wi, "`permitido` tiene que ser un mapa TAG: valor")
            continue
        if not perm:
            rep.add(WARNING, "SIS-NOTHING-ALLOWED", wi,
                    f"`permitido` vacío: con el SIS de {eq} no sano no se permite ninguna escritura")
            continue
        for t, v in perm.items():
            mt = ctx.tags.get(t)
            if mt is None or not ctx.writable(t):
                rep.add(ERROR, "SIS-INVALID", wi, f"`permitido` solo admite tags escribibles; {t!r} no lo es")
            elif mt.get("equipo") != eq:
                rep.add(ERROR, "SIS-INVALID", wi, f"`permitido` de {eq} incluye {t}, que es del equipo {mt.get('equipo')}")
            elif mt.get("tipo") == "bool" and v not in (0, 1, False, True):
                rep.add(ERROR, "SIS-INVALID", wi, f"{t} es booleano: `permitido` necesita true o false, no {v!r}")
            elif mt.get("tipo") == "num" and not _num(v):
                rep.add(ERROR, "SIS-INVALID", wi, f"{t} es numérico: `permitido` necesita un número, no {v!r}")
            elif t == sano:
                rep.add(ERROR, "SIS-TAG-WRITTEN", wi, f"`permitido` escribe {sano}: RungGate nunca escribe tags del SIS")


# ---------- análisis semántico (motor como oráculo) ----------
def _crit_values(ctx, name, in_span=False):
    """Valores representativos de un tag: bordes del span, límites de reglas y constantes ± resolución.
    Para un valor a escribir se prueba un paso fuera del span; para el estado leído, solo dentro."""
    m = ctx.tags[name]
    if m["tipo"] == "bool":
        return [False, True]
    res = ctx.resolution(name)
    span = m.get("span") if isinstance(m.get("span"), list) else [0, REG_MAX * res]
    vals = set(span)
    for c in ctx.constants:
        vals |= {c - res, c, c + res}
    lo, hi = (span[0], span[1]) if in_span else (span[0] - res, span[1] + res)
    return sorted(round(v, 6) for v in vals if lo <= v <= hi)


def _grid(ctx, names, fixed):
    names = sorted(set(names) - set(fixed))
    axes = [_crit_values(ctx, n, in_span=True) for n in names]
    size = math.prod(len(a) for a in axes) if axes else 1
    if size > MAX_GRID:
        return None
    base = {n: (False if ctx.tags[n]["tipo"] == "bool" else 0.0) for n in ctx.tags}
    base.update(fixed)
    # No usar yield acá: en un generador, el `return None` de arriba devolvería un
    # generador vacío y el análisis pasaría sin revisar nada.
    return _states(base, names, axes)


def _states(base, names, axes):
    for combo in itertools.product(*axes):
        s = dict(base)
        s.update(zip(names, combo))
        yield s


def _rule_deps(ctx, tag):
    deps = set()
    for r in ctx.rules:
        if tag in r.get("tags", []) and r.get("type") != "predict":
            for key in ("deny_if", "when"):
                tree = ctx.trees.get((r.get("id"), key))
                if tree is not None:
                    deps |= expr_names(tree) - {"new", "old"}
    return deps


def _decide(engine, tag, value, state, now, rep, where):
    try:
        return engine.decide(tag, value, state, now)
    except Exception as e:  # cualquier excepción en decide es un bloqueo sin registro: se reporta
        rep.add(ERROR, "EVAL-ERROR", where, f"el motor falla al evaluar {tag}={_fmt(value)} con estado {_fmt_state(state)}: {e!r}")
        return None


def _fmt(v):
    return str(v) if isinstance(v, bool) else f"{v:g}"


def _fmt_state(s, keys=None):
    keys = keys if keys is not None else sorted(s)
    return "{" + ", ".join(f"{k}={_fmt(s[k])}" for k in keys) + "}"


def _fresh_engine(ctx):
    return InterlockEngine(ctx.tags, ctx.rules, model=None, predictive=False)


def _reachability(ctx, envelope, rep):
    for tag, (safe_lo, safe_hi) in sorted(envelope.items()):
        w = f"policy.yaml:envelope.{tag}"
        rules = [r for r in ctx.rules if tag in r.get("tags", [])]
        ranges = [r for r in rules if r.get("type") == "range"]
        rates = [r for r in rules if r.get("type") == "rate"]
        if not ranges:
            msg = f"{tag} no tiene regla range: cualquier valor es alcanzable"
            if rates:
                msg += f" ({', '.join(r['id'] for r in rates)} limita el ritmo, no el valor)"
            rep.add(ERROR, "RANGE-MISSING", w, msg)
        span = ctx.tags[tag].get("span")
        for r in ranges:
            if isinstance(span, list) and [r["min"], r["max"]] == list(span) and (safe_lo, safe_hi) != tuple(span):
                rep.add(WARNING, "RANGE-FULL-SCALE", f"policy.yaml:{r['id']}",
                        f"el rango [{r['min']}, {r['max']}] es la escala completa de {tag}")
        deps = _rule_deps(ctx, tag)
        worst = {}
        for v in _crit_values(ctx, tag):
            if safe_lo <= v <= safe_hi:
                continue
            grid = _grid(ctx, deps, {})
            if grid is None:
                rep.add(ERROR, "ANALYSIS-TRUNCATED", w, "demasiadas combinaciones de estado: no se puede demostrar que no haya huecos")
                break
            for s in grid:
                s[tag] = v  # old == new: aísla el valor del ritmo (el ritmo no acota el valor)
                d = _decide(_fresh_engine(ctx), tag, v, s, 0.0, rep, w)
                if d is None or d.verdict not in (ALLOW, APPROVAL):
                    continue
                side = "hi" if v > safe_hi else "lo"
                cur = worst.get(side)
                if cur is None or abs(v - (safe_hi if side == "hi" else safe_lo)) > abs(cur[0] - (safe_hi if side == "hi" else safe_lo)):
                    worst[side] = (v, d.verdict, s)
                break
        for side, (v, verdict, s) in sorted(worst.items()):
            how = "sin aprobación" if verdict == ALLOW else "con aprobación de un operador"
            path = _path_to(ctx, tag, v, (safe_lo + safe_hi) / 2, s)
            rules_used = ", ".join(r["id"] for r in ranges + rates) or "ninguna"
            rep.add(ERROR, "ENV-REACHABLE", w,
                    f"{tag}={v:g} queda fuera de la envolvente [{safe_lo:g}, {safe_hi:g}] y es alcanzable {how} "
                    f"(reglas: {rules_used}). {path}")


def _path_to(ctx, tag, target, start, state):
    """Arma una secuencia concreta de escrituras permitidas desde `start` hasta `target` con el motor real."""
    res = ctx.resolution(tag)
    cur = round(start / res) * res
    rates = [r for r in ctx.rules if tag in r.get("tags", []) and r.get("type") == "rate"]
    step = min((r["max_change"] for r in rates), default=abs(target - cur)) or res
    wait = max((r["window_s"] for r in rates), default=0) + 1
    eng = _fresh_engine(ctx)
    s = dict(state)
    t = 0.0
    seq = [f"{cur:g}"]
    for _ in range(200):
        if cur == target:
            break
        nxt = target if abs(target - cur) <= step else cur + math.copysign(step, target - cur)
        nxt = round(nxt / res) * res
        s[tag] = cur
        try:
            d = eng.decide(tag, nxt, s, t)
        except Exception:
            return "No se pudo armar la secuencia."
        if d.verdict not in (ALLOW, APPROVAL):
            return f"Desde {start:g} no se llega por escalones (bloqueado en {nxt:g} por {', '.join(d.rules)})."
        eng.record(tag, cur, nxt, t)
        seq.append(f"{nxt:g} (t={t:g} s{', aprobación' if d.verdict == APPROVAL else ''})")
        cur = nxt
        t += wait
    if cur != target:
        return "No se pudo armar la secuencia."
    return f"Secuencia: {' -> '.join(seq)}, {len(seq) - 1} escrituras."


def _lockout_coverage(ctx, lockout, rep):
    eq, lk_tag, allow = lockout
    w = "policy.yaml:lockout" + (f".{eq}" if len({m.get("equipo") for m in ctx.tags.values()}) > 1 else "")
    for tag in sorted(t for t in ctx.tags if ctx.writable(t) and ctx.tags[t].get("equipo") == eq):
        deps = _rule_deps(ctx, tag) | {lk_tag}
        for v in _crit_values(ctx, tag):
            if any(f.code == "LOTO-COVERAGE" and f"se permite {tag}=" in f.message for f in rep.findings):
                break  # un contraejemplo por tag alcanza
            permitted = (tag == lk_tag and v is True) or allow.get(tag, object()) == v
            grid = _grid(ctx, deps, {lk_tag: True})
            if grid is None:
                rep.add(ERROR, "ANALYSIS-TRUNCATED", w, f"demasiadas combinaciones para {tag}: no se puede demostrar que el bloqueo esté completo")
                break
            for s in grid:
                if tag not in deps:
                    s[tag] = v
                d = _decide(_fresh_engine(ctx), tag, v, s, 0.0, rep, w)
                if d is None:
                    break
                passes = d.verdict in (ALLOW, APPROVAL)
                if passes and not permitted:
                    rep.add(ERROR, "LOTO-COVERAGE", w,
                            f"con {lk_tag} activo se permite {tag}={_fmt(v)} (estado {_fmt_state(s, sorted(deps))})")
                    break
                if not passes and permitted and tag != lk_tag:
                    rep.add(WARNING, "LOTO-STOP-BLOCKED", w,
                            f"con {lk_tag} activo no se puede {tag}={_fmt(v)}, que debería poder hacerse siempre "
                            f"(bloquea {', '.join(d.rules)})")
                    break


def _dead_rules(ctx, rep):
    for r in ctx.rules:
        t = r.get("type")
        key = {"interlock": "deny_if", "approval": "when"}.get(t)
        if key is None or (r.get("id"), key) not in ctx.trees:
            continue
        tree = ctx.trees[(r["id"], key)]
        w = f"policy.yaml:{r['id']}"
        names = expr_names(tree) - {"new", "old"}
        for tag in [x for x in r["tags"] if x in ctx.tags and ctx.writable(x)]:
            news = _crit_values(ctx, tag)
            if "on_value" in r:
                news = [v for v in news if v == r["on_value"]]
            ranges = [x for x in ctx.rules if x.get("type") == "range" and tag in x.get("tags", [])]
            news = [v for v in news if all(x["min"] <= v <= x["max"] for x in ranges)]
            if not news:
                rep.add(WARNING, "RULE-NEVER-FIRES", w, f"sobre {tag}: ningún valor permitido por los rangos la activa")
                continue
            grid = _grid(ctx, names | {tag}, {})
            if grid is None:
                rep.add(ERROR, "ANALYSIS-TRUNCATED", w,
                        f"demasiadas combinaciones para {tag}: no se puede revisar si la regla está muerta o bloquea siempre")
                continue
            seen = set()
            for s in grid:
                for v in news:
                    try:
                        seen.add(bool(safe_eval(r[key], dict(s, new=v, old=s[tag]))))
                    except Exception as e:
                        rep.add(ERROR, "EVAL-ERROR", w, f"`{key}` falla con {_fmt_state(s, sorted(names))}: {e!r}")
                        seen = {True, False}
                        break
                if seen == {True, False}:
                    break
            if seen == {False}:
                rep.add(WARNING, "RULE-NEVER-FIRES", w, f"`{key}` nunca es verdadero para {tag}: la regla no hace nada")
            elif seen == {True}:
                what = "el tag queda prohibido de hecho" if t == "interlock" else "toda escritura pide aprobación"
                rep.add(WARNING, "RULE-ALWAYS-FIRES", w, f"`{key}` siempre es verdadero para {tag}: {what}")
        if t == "approval":
            for tag in r["tags"]:
                for f in ctx.rules:
                    if f.get("type") == "forbid" and "on_value" not in f and tag in f.get("tags", []):
                        rep.add(WARNING, "APPROVAL-SHADOWED", w, f"{f['id']} prohíbe siempre {tag}: la aprobación nunca se pide")


def _informational(ctx, rep):
    for tag in sorted(t for t in ctx.tags if ctx.writable(t)):
        rules = [r for r in ctx.rules if tag in r.get("tags", [])]
        if rules and all(r.get("type") == "forbid" and "on_value" not in r for r in rules):
            rep.add(INFO, "FORBID-ONLY", f"tags.yaml:{tag}",
                    "solo tiene forbid incondicional; declararlo `writable: false` lo protege sin depender de una regla")
        if not rules:
            rep.add(ERROR, "TAG-UNCOVERED", f"tags.yaml:{tag}", "tag escribible sin ninguna regla")
    for r in ctx.rules:
        if r.get("type") == "rate":
            rep.add(INFO, "RATE-VOLATILE", f"policy.yaml:{r['id']}",
                    "el ritmo solo cuenta escrituras que pasaron por RungGate (al reiniciar se reconstruye desde el registro); no es un tope de valor")


def _check_permisos(doc, ctx, equipos, lockout, rep):
    """permisos.yaml: cada agente, qué equipos lee, qué tags escribe y qué equipos puede parar."""
    from .permisos import AGENTE_KEYS, TODOS
    w = "permisos.yaml"
    if not isinstance(doc, dict) or set(doc) != {"agentes"} or not isinstance(doc["agentes"], dict) or not doc["agentes"]:
        rep.add(ERROR, "PERMS-INVALID", w, "tiene que ser `agentes:` con al menos un agente: {leer, escribir, parar}")
        return
    equipos = set(equipos) or {m.get("equipo") for m in ctx.tags.values()}
    con_parada = {ctx.tags[t]["equipo"] for _, _, allow in lockout for t in allow if t in ctx.tags}
    for nombre, p in sorted(doc["agentes"].items(), key=lambda kv: str(kv[0])):
        wa = f"{w}:{nombre}"
        if not isinstance(nombre, str) or not AGENT_NAME_RE.match(nombre):
            rep.add(ERROR, "PERMS-INVALID", wa, "nombre de agente inválido: entre 1 y 64 caracteres, letras, números, _ . -")
            continue
        if p is None:
            p = {}
        if not isinstance(p, dict) or set(p) - AGENTE_KEYS:
            rep.add(ERROR, "PERMS-INVALID", wa, f"claves válidas: {', '.join(sorted(AGENTE_KEYS))}")
            continue
        leer, escribir, parar = p.get("leer") or [], p.get("escribir") or {}, p.get("parar") or []
        if not isinstance(leer, list) or not isinstance(parar, list) or not isinstance(escribir, dict):
            rep.add(ERROR, "PERMS-INVALID", wa, "`leer` y `parar` son listas de equipos; `escribir` es equipo -> [tags]")
            continue
        for eq in sorted(map(str, set(leer) | set(parar) | set(escribir))):
            if eq not in equipos:
                rep.add(ERROR, "PERMS-UNKNOWN-EQUIPO", wa, f"equipo {eq!r} inexistente")
        for eq in sorted(map(str, (set(escribir) | set(parar)) - set(leer))):
            if eq in equipos:
                rep.add(ERROR, "PERMS-NO-READ", wa, f"puede escribir o parar {eq} sin poder leerlo: sin ver la planta no se opera")
        for eq, lista in sorted(escribir.items(), key=lambda kv: str(kv[0])):
            if lista == TODOS:
                rep.add(WARNING, "PERMS-WILDCARD", f"{wa}.escribir.{eq}",
                        f"`todos`: el agente puede escribir cualquier tag de {eq}, también los que se agreguen después")
                continue
            if not isinstance(lista, list) or not lista:
                rep.add(ERROR, "PERMS-INVALID", f"{wa}.escribir.{eq}", "tiene que ser una lista de tags o `todos`")
                continue
            for t in lista:
                m = ctx.tags.get(t)
                if m is None or m.get("equipo") != eq:
                    rep.add(ERROR, "PERMS-UNKNOWN-TAG", f"{wa}.escribir.{eq}", f"{t!r} no es un tag de {eq}")
                elif not ctx.writable(t):
                    rep.add(ERROR, "PERMS-NOT-WRITABLE", f"{wa}.escribir.{eq}", f"{t} es de solo lectura")
        for eq in sorted(map(str, parar)):
            if eq in equipos and eq not in con_parada:
                rep.add(WARNING, "PERMS-NO-SAFE", f"{wa}.parar",
                        f"{eq} no tiene posición segura declarada (lockout.allow): `parar` no le permite nada")
        if not leer and not escribir and not parar:
            rep.add(WARNING, "PERMS-EMPTY", wa, "el agente no puede hacer nada: si no hace falta, sacalo del archivo")


def check_tokens_vs_permisos(tokens_doc, permisos_doc, rep):
    """Cruza el archivo de tokens con permisos.yaml (python -m runggate.validate --tokens)."""
    con_token = {t.get("agente") for t in (tokens_doc or {}).get("tokens", [])}
    con_permiso = set(((permisos_doc or {}).get("agentes") or {}))
    for a in sorted(con_token - con_permiso):
        rep.add(WARNING, "PERMS-TOKEN-SIN-PERMISOS", f"tokens:{a}",
                "tiene token pero no figura en permisos.yaml: se va a autenticar y no va a poder hacer nada")
    for a in sorted(con_permiso - con_token):
        rep.add(INFO, "PERMS-SIN-TOKEN", f"permisos.yaml:{a}", "tiene permisos pero todavía no tiene token")


def check_ancla(destino, ca, rep):
    """El destino de las anclas del registro (RUNGGATE_ANCLA), si se declaró."""
    w = "RUNGGATE_ANCLA"
    if destino.startswith("tls://"):
        u = urllib.parse.urlsplit(destino)
        if not u.hostname or not u.port:
            rep.add(ERROR, "ANCHOR-INVALID", w, "usá tls://host:puerto")
        elif not ca:
            rep.add(ERROR, "ANCHOR-TLS-NO-CA", w, "con tls:// hace falta RUNGGATE_ANCLA_CA (certificado del colector o de su CA)")
        else:
            try:
                read_bytes(ca)
                rep.add(INFO, "ANCHOR-TLS", w, f"anclas por syslog sobre TLS a {u.hostname}:{u.port}")
            except OSError as e:
                rep.add(ERROR, "ANCHOR-CA-INVALID", "RUNGGATE_ANCLA_CA", f"no se puede leer ({e})")
    elif ":" in destino:
        rep.add(WARNING, "ANCHOR-UDP", w, "anclas por syslog UDP: no se sabe si llegan y no se autentica el origen. "
                                          "Solo laboratorio; en una planta, tls://host:puerto")
    else:
        rep.add(INFO, "ANCHOR-LOCAL", w, "anclas al syslog de esta misma máquina: quien la controle puede borrarlas también")


def validate(tags_cfg, policy, model_cfg=None, permisos=_SIN_PERMISOS):
    rep = Report()
    tags = _check_tags(tags_cfg, rep)
    equipos = _check_equipos(tags_cfg, tags, rep)
    if tags is not None:
        # Cada tag con su equipo y su tipo, como los ve el motor.
        legacy = isinstance(tags_cfg, dict) and "equipos" not in tags_cfg
        tags = {n: dict(m, tipo=tipo_de(m), **({"equipo": m.get("equipo", LEGACY)} if legacy else {}))
                for n, m in tags.items()
                if isinstance(m, dict) and (m.get("table") in ("coil", "hr") or m.get("ua_tipo") in UA_TIPOS)}
        if equipos:
            _check_latidos(equipos, tags, rep)
    if not isinstance(policy, dict):
        rep.add(ERROR, "POLICY-INVALID", "policy.yaml", "el archivo tiene que ser un mapa")
        return rep
    rules = policy.get("rules")
    if not isinstance(rules, list) or not rules:
        rep.add(ERROR, "POLICY-INVALID", "policy.yaml", "falta la lista `rules` o está vacía")
        return rep
    known = {"rules", "supervise", "envelope", "lockout", "sis"}
    extra = set(policy) - known
    if extra:
        rep.add(ERROR, "POLICY-UNKNOWN-KEY", "policy.yaml", f"secciones desconocidas: {', '.join(sorted(map(str, extra)))}")
    if tags is None:
        return rep
    sup = policy.get("supervise") or []
    if not isinstance(sup, list):
        rep.add(ERROR, "SUP-INVALID", "policy.yaml:supervise", "tiene que ser una lista")
        sup = []
    if model_cfg is not None and not isinstance(model_cfg, dict):
        rep.add(ERROR, "MODEL-INVALID", "model.yaml", "el archivo tiene que ser un mapa")
        model_cfg = {}
    ctx = _Ctx(tags, rules, sup, policy.get("envelope"), policy.get("lockout"), model_cfg)
    _check_rules(ctx, rep)
    _check_supervise(ctx, rep)
    _check_model(ctx, rep)
    structural = bool(rep.errors)
    envelope = _check_envelope(ctx, rep)
    lockout = _check_lockout(ctx, rep)
    _check_sis(ctx, policy.get("sis"), equipos or {}, lockout, rep)
    if permisos is not _SIN_PERMISOS:
        _check_permisos(permisos, ctx, equipos or {}, lockout, rep)
    if structural:
        rep.add(INFO, "SEMANTIC-SKIPPED", "policy.yaml",
                "con errores de estructura no se analizan alcanzabilidad, bloqueo ni reglas muertas")
        return rep
    _informational(ctx, rep)
    _reachability(ctx, envelope, rep)
    for lk in lockout:
        _lockout_coverage(ctx, lk, rep)
    _dead_rules(ctx, rep)
    return rep


def default_permisos_path(policy_path=None):
    return Path(policy_path or ROOT / "config/policy.yaml").parent / "permisos.yaml"


def load_and_validate(tags_path=None, policy_path=None, model_path=None, seal_path=None, seal_level=None,
                      permisos_path=None):
    """Lee cada archivo una sola vez, valida ese contenido y, si se pide, lo compara con el sello.

    Devuelve (reporte, tags, política, modelo); el reporte trae además `hashes` (SHA-256 de los
    bytes leídos). Quien carga RungGate tiene que usar exactamente estos datos: volver a leer
    los archivos abriría una ventana para cargar algo distinto de lo validado y sellado.
    `seal_level` es ERROR para cargar (sin sello no arranca), WARNING para la CLI, o None.
    permisos.yaml (junto a policy.yaml, salvo que se indique otro) es obligatorio y entra al sello;
    lo que se leyó queda en `reporte.permisos`.
    """
    paths = {
        "tags.yaml": Path(tags_path or ROOT / "config/tags.yaml"),
        "policy.yaml": Path(policy_path or ROOT / "config/policy.yaml"),
    }
    mp = Path(model_path or ROOT / "config/model.yaml")
    pp = Path(permisos_path) if permisos_path else default_permisos_path(paths["policy.yaml"])
    data, hashes = {}, {}
    rep = Report()

    def read(label, p):
        raw = read_bytes(p)
        hashes[label] = hashlib.sha256(raw).hexdigest()
        return parse_yaml(raw.decode("utf-8"))

    for label, p in paths.items():
        try:
            data[label] = read(label, p)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
            rep.add(ERROR, "YAML-INVALID", label, str(e).replace("\n", " "))
    model = None
    if mp.exists():
        try:
            model = read("model.yaml", mp)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
            rep.add(ERROR, "YAML-INVALID", "model.yaml", str(e).replace("\n", " "))
            model = {}
    permisos = None
    try:
        permisos = read("permisos.yaml", pp)
    except FileNotFoundError:
        rep.add(ERROR, "PERMS-MISSING", "permisos.yaml",
                f"no está {pp.name} junto a policy.yaml: sin permisos por agente ningún agente puede hacer nada")
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        rep.add(ERROR, "YAML-INVALID", "permisos.yaml", str(e).replace("\n", " "))
    if rep.errors:
        rep.hashes = hashes
        rep.permisos = None
        return rep, None, None, None
    tags, policy = data["tags.yaml"], data["policy.yaml"]
    rep = validate(copy.deepcopy(tags), copy.deepcopy(policy), copy.deepcopy(model), copy.deepcopy(permisos))
    rep.hashes = hashes
    rep.permisos = permisos
    if seal_level is not None:
        check_seal(hashes, seal_path or default_seal_path(paths["policy.yaml"]), rep, seal_level)
    return rep, tags, policy, model


def validate_files(tags_path=None, policy_path=None, model_path=None):
    return load_and_validate(tags_path, policy_path, model_path)[0]


def conectar_equipos(tags_path, rep):
    """Abre una conexión con cada equipo, lee una vez y cierra. Nunca escribe."""
    from .conectores import PLCError, crear
    from .conectores.modbus import modbus_client
    from .equipos import equipos_y_tags
    tags_cfg = load_yaml(tags_path)
    equipos, tags = equipos_y_tags(tags_cfg)
    for eq, c in sorted(equipos.items()):
        w = f"tags.yaml:equipos.{eq}"
        con = crear(eq, c, {n: m for n, m in tags.items() if m["equipo"] == eq}, modbus_client,
                    base_dir=Path(tags_path).resolve().parent)
        try:
            if not con.conectar():
                motivo = getattr(con, "inutilizable", None)
                if motivo:
                    rep.add(ERROR, "EQUIPO-UNUSABLE", w, f"RungGate dejaría este equipo inutilizable: {motivo}")
                else:
                    rep.add(ERROR, "CONNECT-FAILED", w, f"no responde ({getattr(con, 'motivo', None) or 'sin conexión'})")
                continue
            try:
                con.leer()
            except PLCError as e:
                rep.add(ERROR, "CONNECT-FAILED", w, f"conecta, pero no se puede leer: {e}")
                continue
            rep.add(INFO, "CONNECT-OK", w, f"conecta y lee los {sum(1 for m in tags.values() if m['equipo'] == eq)} tags")
        finally:
            con.cerrar()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m runggate.validate", description="Valida la política antes de cargarla.")
    ap.add_argument("--tags")
    ap.add_argument("--policy")
    ap.add_argument("--model")
    ap.add_argument("--permisos", help="ruta de permisos.yaml (por defecto, junto a policy.yaml)")
    ap.add_argument("--tokens", default=os.environ.get("RUNGGATE_TOKENS"),
                    help="archivo de tokens para cruzarlo con permisos.yaml (por defecto, RUNGGATE_TOKENS)")
    ap.add_argument("--ancla", default=os.environ.get("RUNGGATE_ANCLA"),
                    help="destino de las anclas del registro (por defecto, RUNGGATE_ANCLA)")
    ap.add_argument("--ancla-ca", default=os.environ.get("RUNGGATE_ANCLA_CA"),
                    help="certificado del colector de anclas (por defecto, RUNGGATE_ANCLA_CA)")
    ap.add_argument("--sello", help="ruta del sello (por defecto, sello.json junto a policy.yaml)")
    ap.add_argument("--sellar", action="store_true",
                    help="si no hay errores, escribe el sello con los hashes de lo que se acaba de validar")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--strict", action="store_true", help="las advertencias también hacen fallar")
    ap.add_argument("--conectar", action="store_true",
                    help="además, conectarse a cada equipo (sin escribir) para revisar certificados, credenciales y tipos")
    a = ap.parse_args(argv)
    seal_path = Path(a.sello) if a.sello else default_seal_path(a.policy)
    rep = load_and_validate(a.tags, a.policy, a.model, seal_path=seal_path,
                            seal_level=None if a.sellar else WARNING, permisos_path=a.permisos)[0]
    if a.tokens and rep.permisos is not None:
        try:
            tokens_doc = json.loads(read_bytes(a.tokens).decode("utf-8"))
        except FileNotFoundError:
            tokens_doc = None
        except (OSError, ValueError) as e:
            rep.add(ERROR, "TOKENS-INVALID", Path(a.tokens).name, f"no se puede leer ({e})")
            tokens_doc = None
        if tokens_doc is not None:
            check_tokens_vs_permisos(tokens_doc, rep.permisos, rep)
    if a.ancla:
        check_ancla(a.ancla, a.ancla_ca, rep)
    if a.sellar and not rep.errors:
        seal_path.write_text(seal_document(rep.hashes), encoding="utf-8")
        rep.add(INFO, "SEALED", seal_path.name, f"configuración sellada ({config_digest(rep.hashes)[:16]})")
    if a.conectar and not rep.errors:
        conectar_equipos(Path(a.tags) if a.tags else ROOT / "config/tags.yaml", rep)
    print(rep.to_json() if a.format == "json" else rep.text())
    return rep.exit_code(a.strict)


if __name__ == "__main__":
    sys.exit(main())
