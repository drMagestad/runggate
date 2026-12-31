"""
Tokens de los agentes: cada agente se identifica ante RungGate con su propio token.

El archivo guarda solo el SHA-256 de cada token, nunca el token: quien lo lea no puede
hacerse pasar por un agente. El token se muestra una sola vez, al crearlo.

Desde la v0.10 cada token vence (90 días por defecto) y RungGate vuelve a mirar el archivo en
cada pedido: revocar un token corta al agente en su próximo pedido, sin reiniciar. Si el
archivo queda ilegible, se rechaza a todos hasta que se arregle.

Uso:  python -m runggate.tokens nuevo --agente operador-ia-1 [--vence-dias 90] [--archivo ruta]
      python -m runggate.tokens revocar --agente operador-ia-1 [--archivo ruta]
      python -m runggate.tokens listar [--archivo ruta]
El archivo por defecto es el de la variable RUNGGATE_TOKENS.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from pathlib import Path

AGENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
TOKEN_BYTES = 32
VENCE_DIAS = 90          # vigencia por defecto de un token nuevo
VENCE_DIAS_MAX = 3650
AVISO_DIAS = 7           # se avisa en el registro cuando a un token le queda menos que esto
DIA = 86400


class TokenError(RuntimeError):
    pass


def _digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _load(path):
    p = Path(path)
    if not p.exists():
        return {"formato": 1, "tokens": []}
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("formato") != 1 or not isinstance(doc.get("tokens"), list):
        raise TokenError(f"{p}: formato de archivo de tokens desconocido")
    return doc


def _save(path, doc):
    p = Path(path)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, p)


def new_token(path, agent, dias=VENCE_DIAS, clock=time.time):
    """Crea un token para `agent`, guarda su hash y devuelve el token (no se vuelve a poder ver).

    El token vence a los `dias` días."""
    if not isinstance(agent, str) or not AGENT_RE.match(agent):
        raise TokenError("el nombre del agente tiene que tener entre 1 y 64 caracteres: letras, números, _ . -")
    if isinstance(dias, bool) or not isinstance(dias, int) or not 1 <= dias <= VENCE_DIAS_MAX:
        raise TokenError(f"la vigencia tiene que ser un número entero de días entre 1 y {VENCE_DIAS_MAX}")
    doc = _load(path)
    if any(t["agente"] == agent for t in doc["tokens"]):
        raise TokenError(f"ya hay un token para {agent}: revocalo antes de crear otro")
    token = secrets.token_urlsafe(TOKEN_BYTES)
    ahora = int(clock())
    doc["tokens"].append({"agente": agent, "sha256": _digest(token), "creado": ahora, "vence": ahora + dias * DIA})
    _save(path, doc)
    return token


def revoke(path, agent):
    doc = _load(path)
    before = len(doc["tokens"])
    doc["tokens"] = [t for t in doc["tokens"] if t["agente"] != agent]
    if len(doc["tokens"]) == before:
        raise TokenError(f"no hay token para {agent}")
    _save(path, doc)


def _firma(path):
    st = os.stat(path)
    return (st.st_ino, st.st_mtime_ns, st.st_size)


class TokenStore:
    """Tokens de los agentes. Un archivo vacío o ilegible no arranca el servidor.

    En cada pedido se mira si el archivo cambió (inodo, fecha y tamaño) y, si cambió, se vuelve
    a leer: una revocación vale desde el pedido siguiente. Si después del arranque el archivo
    desaparece o queda ilegible, no se acepta ningún token (fail-closed). `avisar(veredicto,
    detalle)` recibe lo que conviene dejar en el registro: tokens vencidos, por vencer, sin
    vencimiento o un archivo ilegible.
    """

    def __init__(self, path, clock=time.time, avisar=None):
        if not path:
            raise TokenError("falta RUNGGATE_TOKENS: sin tokens nadie podría identificarse")
        self.path = Path(path)
        self.clock = clock
        self.avisar = avisar or (lambda veredicto, detalle: None)
        self._lock = threading.Lock()
        self._avisados = set()
        doc = _load(path)
        if not self.path.exists() or not doc["tokens"]:
            raise TokenError(f"{path}: no hay tokens. Creá uno con `python -m runggate.tokens nuevo --agente NOMBRE`")
        self._entries = self._parse(doc)
        self._firma = _firma(self.path)
        self.error = None
        self._revisar_vencimientos()

    def _parse(self, doc):
        entries = []
        for t in doc["tokens"]:
            vence = t.get("vence")
            if (not AGENT_RE.match(str(t.get("agente", ""))) or not re.fullmatch(r"[0-9a-f]{64}", str(t.get("sha256", "")))
                    or (vence is not None and (isinstance(vence, bool) or not isinstance(vence, int)))):
                raise TokenError(f"{self.path}: entrada inválida")
            entries.append((t["sha256"], t["agente"], vence))
        return entries

    def _avisar_una_vez(self, clave, veredicto, detalle):
        if clave not in self._avisados:
            self._avisados.add(clave)
            self.avisar(veredicto, detalle)

    def _revisar_vencimientos(self):
        ahora = self.clock()
        for h, agent, vence in self._entries:
            if vence is None:
                self._avisar_una_vez(("sin", h), "TOKEN_SIN_VENCIMIENTO",
                                     f"El token de {agent} no vence (creado antes de la v0.10): conviene revocarlo y crear otro.")
            elif vence <= ahora:
                self._avisar_una_vez(("vencido", h), "TOKEN_VENCIDO", f"El token de {agent} venció: se rechaza.")
            elif vence - ahora < AVISO_DIAS * DIA:
                dias = max(1, int((vence - ahora) // DIA))
                self._avisar_una_vez(("por_vencer", h), "TOKEN_POR_VENCER",
                                     f"Al token de {agent} le quedan {dias} día(s): creá uno nuevo antes de que venza.")

    def _refrescar(self):
        try:
            firma = _firma(self.path)
            if firma == self._firma and self.error is None:
                return
            entries = self._parse(_load(self.path))
        except (OSError, ValueError, TokenError) as e:
            self._entries = []
            if self.error is None:
                self.error = str(e)[:200]
                self.avisar("TOKENS_ILEGIBLES", f"El archivo de tokens no se puede leer ({self.error}): "
                                                "se rechaza a todos los agentes hasta que se arregle.")
            self._firma = None
            return
        antes = {a for _, a, _ in self._entries}
        self._entries, self._firma = entries, firma
        if self.error is not None:
            self.error = None
            self.avisar("TOKENS_RECUPERADOS", "El archivo de tokens se puede leer otra vez.")
        despues = {a for _, a, _ in entries}
        cambios = [f"sin token: {', '.join(sorted(antes - despues))}" if antes - despues else "",
                   f"con token nuevo: {', '.join(sorted(despues - antes))}" if despues - antes else ""]
        self.avisar("TOKENS_RECARGADOS", "Cambió el archivo de tokens. " + "; ".join(c for c in cambios if c))
        self._revisar_vencimientos()

    def agent_for(self, token):
        """El agente dueño del token, o None. Compara contra todos en tiempo constante."""
        if not isinstance(token, str) or not token:
            return None
        d = _digest(token)
        with self._lock:
            self._refrescar()
            entries = list(self._entries)
            ahora = self.clock()
            found = None
            for h, agent, vence in entries:
                if hmac.compare_digest(h, d):
                    found = (h, agent, vence)
            if found is None:
                return None
            h, agent, vence = found
            if vence is not None and vence <= ahora:
                self._avisar_una_vez(("vencido", h), "TOKEN_VENCIDO", f"El token de {agent} venció: se rechaza.")
                return None
            if vence is not None and vence - ahora < AVISO_DIAS * DIA:
                self._revisar_vencimientos()
            return agent


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m runggate.tokens", description="Tokens de los agentes.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("nuevo", "revocar", "listar"):
        p = sub.add_parser(name)
        p.add_argument("--archivo", default=os.environ.get("RUNGGATE_TOKENS"))
        if name != "listar":
            p.add_argument("--agente", required=True)
        if name == "nuevo":
            p.add_argument("--vence-dias", type=int, default=VENCE_DIAS,
                           help=f"días de vigencia del token (por defecto {VENCE_DIAS}, máximo {VENCE_DIAS_MAX})")
    a = ap.parse_args(argv)
    if not a.archivo:
        print("Indicá el archivo con --archivo o la variable RUNGGATE_TOKENS.")
        return 2
    try:
        if a.cmd == "nuevo":
            token = new_token(a.archivo, a.agente, a.vence_dias)
            print(f"Token de {a.agente}, vence en {a.vence_dias} días (se muestra una sola vez; "
                  f"guardalo donde corre el agente):\n{token}")
        elif a.cmd == "revocar":
            revoke(a.archivo, a.agente)
            print(f"Token de {a.agente} revocado. RungGate lo rechaza desde el próximo pedido.")
        else:
            ahora = time.time()
            for t in _load(a.archivo)["tokens"]:
                creado = time.strftime('%Y-%m-%d %H:%M', time.localtime(t['creado']))
                vence = t.get("vence")
                if vence is None:
                    estado = "no vence (anterior a la v0.10: conviene reemplazarlo)"
                elif vence <= ahora:
                    estado = "VENCIDO"
                else:
                    estado = f"vence {time.strftime('%Y-%m-%d', time.localtime(vence))}"
                print(f"{t['agente']}  creado {creado}  {estado}")
    except (TokenError, OSError, ValueError) as e:
        print(e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
