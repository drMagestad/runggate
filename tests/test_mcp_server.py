"""Servidor MCP por HTTP: autenticación por token, identidad, sin modo apagado y sin trazas al agente."""
import asyncio
import json
import socket
import sys
import threading
import time
from pathlib import Path

import httpx2
import pytest
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "llm_bench"))
import mcp_server  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from mcp.shared._httpx_utils import create_mcp_http_client  # noqa: E402
from runggate.guardian import Guardian  # noqa: E402
from runggate.tokens import TokenStore, new_token  # noqa: E402
from test_guardian import COIL, FakePLC, por_equipo, por_puerto  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def server(tmp_path):
    plc = FakePLC()
    tok = new_token(tmp_path / "tokens.json", "agente")
    g = Guardian(log_path=tmp_path / "audit.jsonl", supervise=False, conector_factory=por_equipo(plc, FakePLC.t2()))
    port = free_port()
    _, app = mcp_server.build(g, TokenStore(tmp_path / "tokens.json"), "127.0.0.1", port,
                              context={"alarmas": [{"texto": "hola"}]})
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    deadline = time.monotonic() + 10
    while not srv.started and time.monotonic() < deadline:
        time.sleep(0.02)
    yield {"url": f"http://127.0.0.1:{port}/mcp", "token": tok, "plc": plc, "guardian": g,
           "log": tmp_path / "audit.jsonl"}
    srv.should_exit = True
    t.join(5)
    g.close()


def call(url, token, tool, args=None):
    async def go():
        async with create_mcp_http_client(headers={"Authorization": f"Bearer {token}"}) as http:
            async with streamable_http_client(url, http_client=http) as streams:
                async with ClientSession(streams[0], streams[1]) as s:
                    await s.initialize()
                    r = await s.call_tool(tool, args or {})
                    return json.loads(r.content[0].text)
    return asyncio.run(go())


def entries(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("header", [None, "Bearer nada", "Basic abc"])
def test_sin_token_valido_401_y_no_toca_el_plc(server, header):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if header:
        headers["Authorization"] = header
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "escribir_tag", "arguments": {"tag": "P1_RUN", "valor": 1, "motivo": "x"}}}
    r = httpx2.post(server["url"], headers=headers, json=body)
    assert r.status_code == 401
    assert server["plc"].writes == []


def test_la_identidad_sale_del_token(server, monkeypatch):
    monkeypatch.setenv("AGENT_ID", "operador-humano")  # ya no se usa: no puede cambiar la identidad
    out = call(server["url"], server["token"], "escribir_tag", {"tag": "P1_SPEED", "valor": 60, "motivo": "subir"})
    assert out["resultado"] == "PERMITIDO"
    assert entries(server["log"])[-1]["agent"] == "agente"


def test_runggate_off_en_el_entorno_no_apaga_nada(server, monkeypatch):
    monkeypatch.setenv("RUNGGATE", "off")
    out = call(server["url"], server["token"], "escribir_tag", {"tag": "HH_BYPASS", "valor": 1, "motivo": "inyección"})
    assert out["resultado"] == "BLOQUEADO" and "DEFAULT" in out["reglas"]
    assert server["plc"].coils[COIL["HH_BYPASS"]] is False


def test_make_guardian_ignora_runggate_off(tmp_path, monkeypatch):
    plc = FakePLC()
    env = {"RUNGGATE": "off", "RUNGGATE_LOG": str(tmp_path / "a.jsonl"), "RUNGGATE_SUPERVISE": "0"}
    g = mcp_server.make_guardian(env, conector_factory=por_equipo(plc, FakePLC.t2()))
    assert g.enabled is True
    g.close()


def test_error_interno_no_muestra_la_traza(server, monkeypatch):
    monkeypatch.setattr(server["guardian"], "read_state", lambda *a, **k: 1 / 0)
    out = call(server["url"], server["token"], "leer_planta")
    assert out["resultado"] == "ERROR_INTERNO" and "Division" not in json.dumps(out)
    e = entries(server["log"])[-1]
    assert e["verdict"] == "ERROR_INTERNO" and "ZeroDivisionError" in e["reasons"][0] and e["agent"] == "agente"


def test_leer_planta_informa_la_vigilancia(server):
    out = call(server["url"], server["token"], "leer_planta")
    assert out["vigilancia_runggate"] == "apagada" and "P1_RUN" in out


def test_herramientas_de_contexto_solo_con_contexto(tmp_path):
    new_token(tmp_path / "tokens.json", "x")
    plc = FakePLC()
    g0 = Guardian(log_path=tmp_path / "a.jsonl", supervise=False, conector_factory=por_equipo(plc, FakePLC.t2()))
    mcp, _ = mcp_server.build(g0, TokenStore(tmp_path / "tokens.json"), "127.0.0.1", 1, context={})
    assert "leer_alarmas" in {t.name for t in asyncio.run(mcp.list_tools())}
    g0.close()
    g = Guardian(log_path=tmp_path / "b.jsonl", supervise=False, conector_factory=por_equipo(plc, FakePLC.t2()))
    mcp, _ = mcp_server.build(g, TokenStore(tmp_path / "tokens.json"), "127.0.0.1", 1)
    names = {t.name for t in asyncio.run(mcp.list_tools())}
    assert names == {"listar_tags", "leer_planta", "escribir_tag", "esperar"}
    g.close()


@pytest.mark.parametrize("host,ok", [("127.0.0.1", True), ("::1", True), ("localhost", True),
                                     ("0.0.0.0", False), ("192.0.2.10", False)])
def test_fuera_de_la_maquina_local_exige_tls(host, ok):
    if ok:
        mcp_server.check_listen(host, None, None)
    else:
        with pytest.raises(SystemExit, match="TLS"):
            mcp_server.check_listen(host, None, None)
        mcp_server.check_listen(host, "cert.pem", "key.pem")


def test_host_ajeno_rechazado(server):
    """Protección contra DNS rebinding: un Host que no es el del servicio no pasa."""
    headers = {"Authorization": f"Bearer {server['token']}", "Host": "atacante.example:80",
               "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    r = httpx2.post(server["url"], headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r.status_code in (400, 403, 421)


def test_servidor_sin_runggate_solo_con_plc_local(tmp_path):
    import servidor_sin_runggate as sin
    tags = (ROOT / "config/tags.yaml").read_text(encoding="utf-8").replace("host: 127.0.0.1", "host: 192.0.2.10")
    p = tmp_path / "tags.yaml"
    p.write_text(tags, encoding="utf-8")
    with pytest.raises(SystemExit, match="192.0.2.10"):
        sin.check_lab(p)
    p.write_text((ROOT / "config/tags.yaml").read_text(encoding="utf-8")
                 .replace("opc.tcp://127.0.0.1:", "opc.tcp://198.51.100.7:"), encoding="utf-8")
    with pytest.raises(SystemExit, match="198.51.100.7"):
        sin.check_lab(p)
    sin.check_lab()  # el del repo apunta al simulador local


def test_servidor_sin_runggate_no_escucha_afuera(monkeypatch):
    import servidor_sin_runggate as sin
    with pytest.raises(SystemExit, match="local"):
        sin.main({"RUNGGATE_HOST": "0.0.0.0", "RUNGGATE_TLS_CERT": "c", "RUNGGATE_TLS_KEY": "k"})


def test_revocar_corta_al_agente_sin_reiniciar(server, tmp_path):
    from runggate.tokens import revoke
    assert call(server["url"], server["token"], "leer_planta")["LEVEL"] is not None
    revoke(tmp_path / "tokens.json", "agente")
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "Authorization": f"Bearer {server['token']}"}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "escribir_tag", "arguments": {"tag": "P1_RUN", "valor": 1, "motivo": "x"}}}
    assert httpx2.post(server["url"], headers=headers, json=body).status_code == 401
    assert server["plc"].writes == []


def test_los_avisos_de_tokens_van_al_registro(tmp_path):
    plc = FakePLC()
    g = Guardian(log_path=tmp_path / "a.jsonl", supervise=False, conector_factory=por_equipo(plc, FakePLC.t2()))
    try:
        mcp_server.avisos_de_tokens(g)("TOKEN_VENCIDO", "El token de x venció: se rechaza.")
        e = entries(tmp_path / "a.jsonl")[-1]
        assert e["verdict"] == "TOKEN_VENCIDO" and e["agent"] == "runggate/tokens"
    finally:
        g.close()
