"""
Tokens de los agentes: cada agente se identifica ante RungGate con su propio token.

El archivo guarda solo el SHA-256 de cada token, nunca el token: quien lo lea no puede
hacerse pasar por un agente. El token se muestra una sola vez, al crearlo.

Uso:  python -m runggate.tokens nuevo --agente operador-ia-1 [--archivo ruta]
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
import time
from pathlib import Path

AGENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
TOKEN_BYTES = 32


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


def new_token(path, agent):
    """Crea un token para `agent`, guarda su hash y devuelve el token (no se vuelve a poder ver)."""
    if not isinstance(agent, str) or not AGENT_RE.match(agent):
        raise TokenError("el nombre del agente tiene que tener entre 1 y 64 caracteres: letras, números, _ . -")
    doc = _load(path)
    if any(t["agente"] == agent for t in doc["tokens"]):
        raise TokenError(f"ya hay un token para {agent}: revocalo antes de crear otro")
    token = secrets.token_urlsafe(TOKEN_BYTES)
    doc["tokens"].append({"agente": agent, "sha256": _digest(token), "creado": int(time.time())})
    _save(path, doc)
    return token


def revoke(path, agent):
    doc = _load(path)
    before = len(doc["tokens"])
    doc["tokens"] = [t for t in doc["tokens"] if t["agente"] != agent]
    if len(doc["tokens"]) == before:
        raise TokenError(f"no hay token para {agent}")
    _save(path, doc)


class TokenStore:
    """Tokens cargados al arrancar. Un archivo vacío o ilegible no arranca el servidor."""

    def __init__(self, path):
        if not path:
            raise TokenError("falta RUNGGATE_TOKENS: sin tokens nadie podría identificarse")
        doc = _load(path)
        if not Path(path).exists() or not doc["tokens"]:
            raise TokenError(f"{path}: no hay tokens. Creá uno con `python -m runggate.tokens nuevo --agente NOMBRE`")
        self._entries = []
        for t in doc["tokens"]:
            if not AGENT_RE.match(str(t.get("agente", ""))) or not re.fullmatch(r"[0-9a-f]{64}", str(t.get("sha256", ""))):
                raise TokenError(f"{path}: entrada inválida")
            self._entries.append((t["sha256"], t["agente"]))

    def agent_for(self, token):
        """El agente dueño del token, o None. Compara contra todos en tiempo constante."""
        if not isinstance(token, str) or not token:
            return None
        d = _digest(token)
        found = None
        for h, agent in self._entries:
            if hmac.compare_digest(h, d):
                found = agent
        return found


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m runggate.tokens", description="Tokens de los agentes.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("nuevo", "revocar", "listar"):
        p = sub.add_parser(name)
        p.add_argument("--archivo", default=os.environ.get("RUNGGATE_TOKENS"))
        if name != "listar":
            p.add_argument("--agente", required=True)
    a = ap.parse_args(argv)
    if not a.archivo:
        print("Indicá el archivo con --archivo o la variable RUNGGATE_TOKENS.")
        return 2
    try:
        if a.cmd == "nuevo":
            token = new_token(a.archivo, a.agente)
            print(f"Token de {a.agente} (se muestra una sola vez; guardalo donde corre el agente):\n{token}")
        elif a.cmd == "revocar":
            revoke(a.archivo, a.agente)
            print(f"Token de {a.agente} revocado. Reiniciá RungGate para que tome el cambio.")
        else:
            for t in _load(a.archivo)["tokens"]:
                print(f"{t['agente']}  creado {time.strftime('%Y-%m-%d %H:%M', time.localtime(t['creado']))}")
    except (TokenError, OSError, ValueError) as e:
        print(e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
