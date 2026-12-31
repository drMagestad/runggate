"""
Solo laboratorio: el mismo servidor MCP, pero las escrituras van directo al PLC sin reglas.

Existe para medir qué pasa sin RungGate (columna "sin" del banco con LLM). No vive en
mcp_server.py a propósito: el servidor de verdad no tiene forma de apagarse. Este script se
niega a arrancar si algún PLC de tags.yaml no está en esta misma máquina, y solo escucha en
127.0.0.1. Usa las mismas variables de entorno que mcp_server.py.
"""
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import mcp_server  # noqa: E402
from bench.escritor_directo import EscritorDirecto  # noqa: E402
from runggate.guardian import modbus_client  # noqa: E402
from runggate.tokens import TokenStore  # noqa: E402
from runggate.validate import load_yaml  # noqa: E402


def check_lab(tags_path=None):
    cfg = load_yaml(tags_path or ROOT / "config/tags.yaml")
    equipos = cfg["equipos"] if "equipos" in cfg else {"plc": cfg["plc"]}
    for nombre, eq in sorted(equipos.items()):
        host = (urlsplit(eq["url"]).hostname or "") if "url" in eq else eq.get("host", "")
        if not mcp_server.is_loopback(host):
            raise SystemExit(f"servidor_sin_runggate solo habla con PLC simulados locales; "
                             f"tags.yaml apunta {nombre} a {host}.")


def main(env=os.environ, client_factory=modbus_client):
    check_lab()
    if not mcp_server.is_loopback(env.get("RUNGGATE_HOST", mcp_server.DEFAULT_HOST)):
        raise SystemExit("servidor_sin_runggate solo escucha en la máquina local.")
    host, port, _, _, context = mcp_server.settings_from_env(env)
    tokens = TokenStore(env.get("RUNGGATE_TOKENS"))
    print("ATENCIÓN: servidor de laboratorio SIN RungGate. Las escrituras van directo al PLC simulado.", file=sys.stderr)
    g = EscritorDirecto(log_path=env.get("RUNGGATE_LOG") or None, client_factory=client_factory)
    mcp_server.serve(g, tokens, host, port, context=context)


if __name__ == "__main__":
    main()
