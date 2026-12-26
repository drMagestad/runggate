"""v0.8: conector OPC UA contra el servidor OPC UA del simulador, en esta máquina.

Cubre: canal cifrado con certificado fijado, credenciales por entorno, tipos verificados al
conectar, calidad del dato y lo que pasa cuando algo no coincide (el equipo queda inutilizable
y se dice por qué).
"""
import asyncio
import copy
import datetime
import os
import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
pytest.importorskip("asyncua")
import plant  # noqa: E402
from runggate import pki  # noqa: E402
from runggate.conectores import PLCError  # noqa: E402
from runggate.conectores.opcua import OpcUaConector  # noqa: E402
from runggate.validate import load_yaml  # noqa: E402

TAGS = load_yaml(ROOT / "config/tags.yaml")
TAGS_T2 = {t: m for t, m in TAGS["tags"].items() if m["equipo"] == "T2"}


def _puerto_libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    """PKI de laboratorio nueva y el servidor OPC UA del simulador en un puerto libre."""
    base = tmp_path_factory.mktemp("config")
    d = base / "pki"
    d.mkdir()
    env = {}
    texto = pki.laboratorio(d)
    for linea in texto.splitlines():
        if "=" in linea and not linea.startswith("#"):
            k, v = linea.split("=", 1)
            env[k] = v
    viejo = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    t2 = plant.Tanque2(2.0)
    srv = plant.ServidorOpcUa(t2)
    port = _puerto_libre()
    loop = asyncio.new_event_loop()
    listo = threading.Event()

    def correr():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(srv.iniciar("127.0.0.1", port, d))
        listo.set()
        loop.run_forever()

    hilo = threading.Thread(target=correr, daemon=True)
    hilo.start()
    assert listo.wait(30)

    def publicar():
        asyncio.run_coroutine_threadsafe(srv.publicar(), loop).result(5)

    def sincronizar():
        asyncio.run_coroutine_threadsafe(srv.sincronizar_entrada(), loop).result(5)

    yield {"dir": d, "base": base, "env": env, "port": port, "t2": t2, "publicar": publicar, "sincronizar": sincronizar}
    asyncio.run_coroutine_threadsafe(srv.srv.stop(), loop).result(10)
    loop.call_soon_threadsafe(loop.stop)
    hilo.join(5)
    for k, v in viejo.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def cfg_t2(lab, **cambios):
    c = copy.deepcopy(TAGS["equipos"]["T2"])
    c["url"] = f"opc.tcp://127.0.0.1:{lab['port']}/runggate/"
    c.update(cambios)
    return c


def conector(lab, cfg=None, tags=None, env=None):
    return OpcUaConector("T2", cfg or cfg_t2(lab), tags or copy.deepcopy(TAGS_T2), base_dir=lab["base"],
                         environ=dict(lab["env"]) if env is None else env)


@pytest.fixture
def con(lab):
    lab["t2"].reset()
    lab["publicar"]()
    c = conector(lab)
    yield c
    c.cerrar()


# ---------- lo que funciona ----------
def test_conecta_lee_y_escribe(lab, con):
    assert con.conectar(), (con.inutilizable, con.motivo)
    s = con.leer()
    assert s["LEVEL_T2"] == pytest.approx(20.0) and s["P3_RUN"] is False and isinstance(s["ALARMS_T2"], int)
    assert con.escribir("P3_RUN", True) == ("ok", "")
    lab["sincronizar"]()
    assert lab["t2"].coils[0] is True


def test_huella_correcta_conecta(lab):
    der = (lab["dir"] / "servidor.der").read_bytes()
    c = conector(lab, cfg_t2(lab, huella_sha256=pki.huella(der).upper()))
    try:
        assert c.conectar(), (c.inutilizable, c.motivo)
    finally:
        c.cerrar()


@pytest.mark.parametrize("politica", ["Aes128_Sha256_RsaOaep", "Basic256Sha256"])
def test_otras_politicas_aceptadas(lab, politica):
    c = conector(lab, cfg_t2(lab, seguridad={"politica": politica, "modo": "SignAndEncrypt"}))
    try:
        assert c.conectar(), (c.inutilizable, c.motivo)
    finally:
        c.cerrar()


def test_normaliza_segun_el_tipo(con):
    assert con.normalizar("P3_RUN", 1) is True
    assert con.normalizar("LEVEL_T2", 12.345678901) == pytest.approx(12.34568, abs=1e-5)
    with pytest.raises(ValueError):
        con.normalizar("P3_RUN", 2)
    with pytest.raises(ValueError):
        con.normalizar("ALARMS_T2", 70000)
    with pytest.raises(ValueError):
        con.normalizar("ALARMS_T2", 1.5)


# ---------- calidad del dato ----------
def test_valor_sin_calidad_good_es_no_leido(lab, con):
    assert con.conectar()
    lab["t2"].hr[plant.UA_CALIDAD] = 1
    lab["publicar"]()
    try:
        with pytest.raises(PLCError, match="LEVEL_T2.*Uncertain"):
            con.leer()
    finally:
        lab["t2"].hr[plant.UA_CALIDAD] = 0
        lab["publicar"]()
    assert con.leer()["LEVEL_T2"] == pytest.approx(20.0)


# ---------- lo que deja el equipo inutilizable, con el motivo ----------
def _inutilizable(c, texto):
    try:
        assert not c.conectar()
        assert c.inutilizable and texto in c.inutilizable, c.inutilizable
        with pytest.raises(PLCError, match="inutilizable"):
            c.leer()
        r, motivo = c.escribir("P3_RUN", True)
        assert r == "fallida" and "inutilizable" in motivo
        assert not c.conectar()  # no se reintenta: hace falta que una persona lo arregle
    finally:
        c.cerrar()


def test_servidor_con_otro_certificado(lab, tmp_path):
    pki.generar(tmp_path, "otro", pki.APP_URI_SERVIDOR, pki.ExtendedKeyUsageOID.SERVER_AUTH)
    _inutilizable(conector(lab, cfg_t2(lab, certificado_servidor=str(tmp_path / "otro.der"))), "certificado distinto")


def test_huella_que_no_coincide(lab):
    _inutilizable(conector(lab, cfg_t2(lab, huella_sha256="0" * 64)), "huella")


def test_certificado_vencido(lab, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "vencido")])
    ahora = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key())
            .serial_number(1).not_valid_before(ahora - datetime.timedelta(days=30))
            .not_valid_after(ahora - datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    (tmp_path / "vencido.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    _inutilizable(conector(lab, cfg_t2(lab, certificado_servidor=str(tmp_path / "vencido.der"))), "venci")


def test_falta_la_variable_de_entorno(lab):
    env = dict(lab["env"])
    del env["RUNGGATE_T2_CONTRASENA"]
    _inutilizable(conector(lab, env=env), "RUNGGATE_T2_CONTRASENA")


@pytest.mark.parametrize("politica", ["None", "Basic256", "Basic128Rsa15"])
def test_politica_debil_no_se_usa(lab, politica):
    _inutilizable(conector(lab, cfg_t2(lab, seguridad={"politica": politica, "modo": "SignAndEncrypt"})),
                  "seguridad no permitida")


def test_modo_solo_firma_no_se_usa(lab):
    _inutilizable(conector(lab, cfg_t2(lab, seguridad={"politica": "Aes256_Sha256_RsaPss", "modo": "Sign"})),
                  "seguridad no permitida")


def test_tipo_distinto_del_declarado(lab):
    tags = copy.deepcopy(TAGS_T2)
    tags["LEVEL_T2"]["ua_tipo"] = "Double"
    _inutilizable(conector(lab, tags=tags), "LEVEL_T2: el nodo es de tipo Float, no Double")


def test_nodo_que_no_existe(lab):
    tags = copy.deepcopy(TAGS_T2)
    tags["P3_RUN"]["nodo"] = "ns=2;s=T2.NO_EXISTE"
    _inutilizable(conector(lab, tags=tags), "no existe")


# ---------- lo que se reintenta ----------
def test_contrasena_incorrecta_se_reintenta(lab):
    env = dict(lab["env"], RUNGGATE_T2_CONTRASENA="incorrecta")
    c = conector(lab, env=env)
    try:
        assert not c.conectar()
        assert c.inutilizable is None and c.motivo
        with pytest.raises(PLCError, match="sin conexión"):
            c.leer()
    finally:
        c.cerrar()


def test_servidor_apagado_se_reintenta(lab):
    c = conector(lab, cfg_t2(lab, url=f"opc.tcp://127.0.0.1:{_puerto_libre()}/runggate/", timeout_s=0.5))
    try:
        assert not c.conectar()
        assert c.inutilizable is None and c.motivo
    finally:
        c.cerrar()
