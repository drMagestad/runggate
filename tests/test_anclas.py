"""Anclas del registro por syslog sobre TLS (v0.10) y qué pasa si el colector se cae."""
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import mcp_server  # noqa: E402
from bench.colector_anclas import Colector  # noqa: E402
from runggate import guardian as guardian_mod  # noqa: E402
from runggate.audit import AnclaTLS, crear_ancla  # noqa: E402
from runggate.engine import ALLOW, DENY  # noqa: E402
from runggate.guardian import Guardian  # noqa: E402
from test_guardian import FakePLC, log_entries, por_equipo  # noqa: E402


@pytest.fixture
def colector(tmp_path):
    c = Colector(tmp_path / "colector").arrancar()
    yield c
    c.detener()


def esperar(cond, s=5.0):
    fin = time.monotonic() + s
    while time.monotonic() < fin:
        if cond():
            return True
        time.sleep(0.02)
    return False


def guardian(tmp_path, anchor, plc=None, **kw):
    plc = plc or FakePLC()
    return Guardian(log_path=tmp_path / "audit.jsonl", supervise=False, anchor=anchor,
                    conector_factory=por_equipo(plc, FakePLC.t2()), **kw), plc


def test_las_anclas_llegan_al_colector_por_tls(tmp_path, colector):
    ancla, tipo = crear_ancla(f"tls://localhost:{colector.puerto}", colector.certificado)
    assert tipo == "tls"
    g, _ = guardian(tmp_path, ancla)
    try:
        assert esperar(lambda: colector.anclas)
        primera = colector.anclas[0]
        assert primera["tipo"] == "apertura" and primera["registro"] == "audit.jsonl"
        g.write("P1_SPEED", 60)
        g.log.anclar_ahora()
        assert esperar(lambda: len(colector.anclas) >= 2)
        ultima = colector.anclas[-1]
        e = [x for x in log_entries(g) if x["seq"] == ultima["seq"]][0]
        assert e["hash"] == ultima["hash"]
    finally:
        g.close()


def test_el_pem_tambien_sirve_como_certificado(tmp_path, colector):
    ancla, _ = crear_ancla(f"tls://localhost:{colector.puerto}", colector.dir / "colector.crt")
    ancla({"seq": 1, "hash": "0" * 64, "tipo": "prueba", "ts": time.time()})
    assert esperar(lambda: colector.anclas)
    ancla.cerrar()


def test_un_colector_con_otro_certificado_se_rechaza(tmp_path, colector):
    otro = Colector(tmp_path / "otro")
    ancla = AnclaTLS("localhost", colector.puerto, otro.certificado)
    with pytest.raises(Exception, match="(?i)certificate|verify"):
        ancla({"seq": 1, "hash": "0" * 64, "tipo": "prueba", "ts": time.time()})
    assert colector.anclas == []


def test_un_nombre_que_no_coincide_se_rechaza(tmp_path, colector):
    ancla = AnclaTLS("otro-nombre.invalid", colector.puerto, colector.certificado)
    ancla.host = "127.0.0.2"  # conecta, pero el certificado no es de ese nombre
    with pytest.raises(Exception):
        ancla({"seq": 1, "hash": "0" * 64, "tipo": "prueba", "ts": time.time()})


@pytest.mark.parametrize("destino, ca", [("tls://localhost:6514", None), ("tls://localhost", "x"), ("tls://:6514", "x")])
def test_destinos_tls_invalidos(destino, ca):
    with pytest.raises(ValueError):
        crear_ancla(destino, ca)


def test_sin_ancla_por_mucho_tiempo_solo_paradas(tmp_path, colector, monkeypatch):
    monkeypatch.setattr(guardian_mod, "ANCHOR_RETRY_S", 0)
    ancla, _ = crear_ancla(f"tls://localhost:{colector.puerto}", colector.certificado)
    g, plc = guardian(tmp_path, ancla, anchor_max_s=0.5)
    try:
        assert g.write("P1_SPEED", 60)[0].verdict == ALLOW
        colector.detener()
        # El primer envío después del corte puede salir igual (TCP no avisa enseguida): se insiste.
        assert esperar(lambda: not g.log.anclar_ahora())
        time.sleep(0.6)
        d = g.write("P1_RUN", 1)[0]
        assert d.verdict == DENY and d.rules == ["ANCLA"]
        assert g.write("P2_RUN", 0)[0].verdict == ALLOW      # parar sí
        assert g.write("MAINT_MODE_T2", 1)[0].verdict == ALLOW  # poner el bloqueo, también
        assert g.write("P1_SPEED", 65)[0].verdict == DENY
        veredictos = [e["verdict"] for e in log_entries(g)]
        assert "ANCLA_VENCIDA" in veredictos
        colector.arrancar()
        assert esperar(lambda: g.write("P1_SPEED", 65)[0].verdict == ALLOW)
        assert "ANCLA_RECUPERADA" in [e["verdict"] for e in log_entries(g)]
    finally:
        g.close()


def test_sin_ancla_configurada_no_se_restringe(tmp_path):
    g, _ = guardian(tmp_path, None, anchor_max_s=0.01)
    try:
        time.sleep(0.05)
        assert g.write("P1_SPEED", 60)[0].verdict == ALLOW
    finally:
        g.close()


def test_el_servidor_avisa_si_no_hay_anclas_o_van_por_udp(tmp_path):
    for env, v in (({}, "SIN_ANCLAS"), ({"RUNGGATE_ANCLA": "127.0.0.1:5514"}, "ANCLA_SIN_PROTECCION")):
        log = tmp_path / f"{v}.jsonl"
        g = mcp_server.make_guardian(dict(env, RUNGGATE_LOG=str(log), RUNGGATE_SUPERVISE="0"),
                                     conector_factory=por_equipo(FakePLC(), FakePLC.t2()))
        try:
            assert v in [e["verdict"] for e in log_entries(g)]
        finally:
            g.close()


@pytest.mark.parametrize("valor", ["1", "4000", "x"])
def test_limite_de_ancla_fuera_de_rango(valor):
    with pytest.raises(ValueError):
        mcp_server.anchor_max_s({"RUNGGATE_ANCLA_MAX_S": valor})


def test_tls_sin_certificado_no_arranca():
    with pytest.raises(ValueError, match="RUNGGATE_ANCLA_CA"):
        mcp_server.make_guardian({"RUNGGATE_ANCLA": "tls://localhost:6514"})


@pytest.mark.parametrize("destino, ca, code, level", [
    ("127.0.0.1:5514", None, "ANCHOR-UDP", "ADVERTENCIA"),
    ("/dev/log", None, "ANCHOR-LOCAL", "INFO"),
    ("tls://localhost:6514", None, "ANCHOR-TLS-NO-CA", "ERROR"),
    ("tls://localhost:6514", "/no/existe.der", "ANCHOR-CA-INVALID", "ERROR"),
    ("tls://localhost", "x", "ANCHOR-INVALID", "ERROR"),
])
def test_el_validador_revisa_el_destino_de_las_anclas(destino, ca, code, level):
    from runggate.validate import Report, check_ancla
    rep = Report()
    check_ancla(destino, ca, rep)
    assert [(f.code, f.level) for f in rep.findings] == [(code, level)]


def test_el_validador_acepta_tls_con_certificado(tmp_path, colector, capsys):
    from runggate.validate import main
    assert main(["--ancla", f"tls://localhost:{colector.puerto}", "--ancla-ca", str(colector.certificado)]) == 0
    assert "ANCHOR-TLS" in capsys.readouterr().out


def test_el_colector_no_atiende_una_conexion_que_termino_de_negociar_despues_de_detenerse(tmp_path):
    # En una máquina lenta, la conexión de RungGate puede terminar el saludo TLS justo después de
    # detener el colector. Esa conexión no puede quedar viva: si no, las anclas "siguen saliendo".
    c = Colector(tmp_path / "colector").arrancar()
    real = c.ctx.wrap_socket

    def lento(*a, **k):
        s = real(*a, **k)
        time.sleep(0.5)
        return s

    c.ctx.wrap_socket = lento
    ancla = AnclaTLS("localhost", c.puerto, c.certificado)
    try:
        ancla({"seq": 1, "hash": "a"})
        c.detener()
        assert esperar(lambda: _falla(ancla))
        assert c._conexiones == []
    finally:
        ancla.cerrar()
        c.detener()


def _falla(ancla):
    try:
        ancla({"seq": 2, "hash": "b"})
    except OSError:
        return True
    return False
