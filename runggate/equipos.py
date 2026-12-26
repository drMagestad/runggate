"""
Equipos: qué PLC tiene cada tag, de qué equipos depende cada decisión y qué parte del
modelo hace falta para predecir un peligro.

Un RungGate puede manejar varios equipos (PLC). Los nombres de tags son únicos en todo
tags.yaml, así las reglas no cambian de forma: una regla puede mirar tags de dos equipos.
Para cada tag escribible se calcula, al cargar, qué equipos hay que leer para decidir sobre
él. Una escritura lee solo esos; si alguno no responde, se bloquea (fail-closed), y un PLC
caído no frena lo que no depende de él.
"""
import ast

from .engine import ProcessModel

# tags.yaml anterior a la v0.7: una sola sección `plc:`. Se carga como un equipo con este nombre.
LEGACY = "plc"


def tipo_de(meta):
    """bool o num. Si el tag no lo declara, sale de la tabla Modbus (coil es bool) o del tipo OPC UA."""
    if meta.get("tipo"):
        return meta["tipo"]
    if "ua_tipo" in meta:
        return "bool" if meta["ua_tipo"] == "Boolean" else "num"
    return "bool" if meta.get("table") == "coil" else "num"


def equipos_y_tags(tags_cfg):
    """Devuelve (equipos, tags) con cada tag completado con `equipo` y `tipo`.

    Supone una configuración ya validada.
    """
    if "equipos" in tags_cfg:
        equipos = {n: dict(c) for n, c in tags_cfg["equipos"].items()}
        default = None
    else:
        equipos = {LEGACY: dict(tags_cfg["plc"])}
        default = LEGACY
    tags = {}
    for name, m in tags_cfg["tags"].items():
        m = dict(m)
        if default is not None:
            m.setdefault("equipo", default)
        m["tipo"] = tipo_de(m)
        tags[name] = m
    return equipos, tags


def bloqueos(lockout, tags):
    """Normaliza la sección `lockout` a una lista de {equipo, tag, allow}.

    Acepta la forma de un solo equipo ({tag, allow}) y la forma por equipo
    ({EQUIPO: {tag, allow}, ...}).
    """
    if not lockout:
        return []
    if "tag" in lockout:
        items = [(tags[lockout["tag"]]["equipo"], lockout)]
    else:
        items = sorted(lockout.items())
    return [{"equipo": eq, "tag": lk["tag"], "allow": dict(lk.get("allow") or {})} for eq, lk in items]


def nombres(expr):
    return {n.id for n in ast.walk(ast.parse(expr, mode="eval")) if isinstance(n, ast.Name)} - {"True", "False"}


def cierre(model_cfg, inicial):
    """Variables que hacen falta para simular `inicial`: las que aparecen en su lógica y sus
    derivadas, y así hasta que no aparece ninguna nueva."""
    lineas = [(m.group(1), m.group(2)) for m in map(ProcessModel._ASSIGN.match, model_cfg.get("logic", []) or [])]
    lineas += list((model_cfg.get("derivatives") or {}).items())
    c = set(inicial)
    cambio = True
    while cambio:
        cambio = False
        for var, expr in lineas:
            if var in c:
                nuevos = nombres(expr) - c
                if nuevos:
                    c |= nuevos
                    cambio = True
    return c


class ModeloAcotado:
    """El mismo modelo, pero para cada peligro simula solo las variables de las que depende.

    El resultado es idéntico al del modelo completo: lo que queda afuera no influye en las
    variables del peligro (por eso quedó afuera). Sirve para que predecir un peligro del
    tanque T1 no exija leer el PLC del tanque T2.
    """

    def __init__(self, cfg):
        self.cfg = cfg
        self.completo = ProcessModel(cfg)
        self.dt = self.completo.dt
        self._por_peligro = {}

    def variables(self, hazard):
        return cierre(self.cfg, nombres(hazard))

    def _modelo(self, hazard):
        m = self._por_peligro.get(hazard)
        if m is None:
            vs = self.variables(hazard)
            cfg = dict(self.cfg)
            cfg["logic"] = [l for l in self.cfg.get("logic", []) or [] if ProcessModel._ASSIGN.match(l).group(1) in vs]
            cfg["derivatives"] = {v: e for v, e in (self.cfg.get("derivatives") or {}).items() if v in vs}
            cfg["limits"] = {v: x for v, x in (self.cfg.get("limits") or {}).items() if v in vs}
            m = self._por_peligro[hazard] = ProcessModel(cfg)
        return m

    def time_to_hazard(self, state, hazard, horizon_s):
        return self._modelo(hazard).time_to_hazard(state, hazard, horizon_s)


def dependencias(tags, rules, model_cfg=None, predictive=True):
    """Para cada tag, el conjunto de equipos que hay que leer para decidir una escritura sobre él."""
    deps = {}
    for tag, meta in tags.items():
        eqs = {meta["equipo"]}
        for r in rules:
            if tag not in r.get("tags", ()):
                continue
            usados = set()
            for key in ("deny_if", "when"):
                if key in r:
                    usados |= nombres(r[key])
            if r.get("type") == "predict" and predictive and model_cfg is not None:
                usados |= cierre(model_cfg, nombres(r["hazard"]))
            eqs |= {tags[n]["equipo"] for n in usados - {"new", "old"} if n in tags}
        deps[tag] = eqs
    return deps


def dependencias_vigilancia(tags, sup_rules, model_cfg):
    """Para cada regla de vigilancia, los equipos que hay que leer para evaluarla y actuar."""
    out = {}
    for r in sup_rules:
        usados = cierre(model_cfg, nombres(r["hazard"])) | set(r["safe_action"])
        out[r["id"]] = frozenset(tags[n]["equipo"] for n in usados if n in tags)
    return out
