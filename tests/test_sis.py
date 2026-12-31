"""v0.8: estado del SIS como condición, equipo inutilizable a la vista y validación de OPC UA y `sis:`."""
import copy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from runggate.conectores.modbus import ModbusConector  # noqa: E402
from runggate.conectores.opcua import OpcUaConector  # noqa: E402
from runggate.engine import ALLOW, DENY  # noqa: E402
from runggate.guardian import Guardian  # noqa: E402
from runggate.validate import ERROR, WARNING, load_yaml, validate  # noqa: E402
from test_guardian import COIL, FakePLC, log_entries, por_equipo, por_puerto  # noqa: E402

TAGS = load_yaml(ROOT / "config/tags.yaml")
POLICY = load_yaml(ROOT / "config/policy.yaml")
MODEL = load_yaml(ROOT / "config/model.yaml")


def cfg():
    return copy.deepcopy(TAGS), copy.deepcopy(POLICY), copy.deepcopy(MODEL)


def codes(rep, level=None):
    return {f.code for f in rep.findings if level is None or f.level == level}


@pytest.fixture
def t1():
    return FakePLC()


@pytest.fixture
def t2():
    return FakePLC.t2()


@pytest.fixture
def make(t1, t2, tmp_path):
    made = []

    def _make(**kw):
        kw.setdefault("supervise", False)
        kw.setdefault("conector_factory", por_equipo(t1, t2))
        g = Guardian(log_path=tmp_path / "audit.jsonl", **kw)
        made.append(g)
        return g

    yield _make
    for g in made:
        g.close()


def veredictos(g, *nombres):
    return [e for e in log_entries(g) if e.get("verdict") in nombres]


# ---------- SIS sano: nada cambia ----------
def test_con_sis_sano_no_hay_cambios_ni_alarmas(t1, make):
    g = make()
    assert g.write("P1_SPEED", 60)[0].verdict == ALLOW
    assert not veredictos(g, "SIS_DEGRADADO", "SIS_NORMAL")
    assert g.equipos_status()["T1"]["sis"] == "sano"


# ---------- SIS no sano: solo el estado seguro ----------
def test_sis_no_sano_bloquea_arrancar_y_permite_parar(t1, make):
    t1.coils[COIL["P1_RUN"]] = True
    t1.coils[COIL["SIS_OK"]] = False
    g = make()
    d = g.write("P1_SPEED", 60)[0]
    assert d.verdict == DENY and d.rules == ["SIS"]
    assert "no está sano" in d.reasons[0] and "P1_RUN=false" in d.reasons[0]
    assert t1.hr[1] != 60
    assert g.write("P1_RUN", 0)[0].verdict == ALLOW and t1.coils[COIL["P1_RUN"]] is False
    assert g.write("P1_RUN", 1)[0].rules == ["SIS"]
    assert g.write("MAINT_MODE", 1)[0].verdict == ALLOW


def test_sis_degradado_y_normal_quedan_en_la_auditoria_una_vez(t1, make):
    g = make()
    g.write("P1_SPEED", 55)
    t1.coils[COIL["SIS_OK"]] = False
    g.write("P1_SPEED", 56)
    g.write("P1_SPEED", 57)
    [deg] = veredictos(g, "SIS_DEGRADADO")
    assert deg["equipo"] == "T1" and deg["rules"] == ["SIS"]
    assert g.equipos_status()["T1"]["sis"] == "no_sano"
    t1.coils[COIL["SIS_OK"]] = True
    assert g.write("P1_SPEED", 58)[0].verdict == ALLOW
    [norm] = veredictos(g, "SIS_NORMAL")
    assert norm["equipo"] == "T1"
    assert g.equipos_status()["T1"]["sis"] == "sano"


def test_sis_de_t1_no_frena_lo_de_t2(t1, make):
    t1.coils[COIL["SIS_OK"]] = False
    g = make()
    d = g.write("V3_OPEN", 1)[0]
    assert "SIS" not in d.rules


def test_permitido_propio_reemplaza_al_bloqueo(t1, t2, tmp_path):
    from runggate.validate import load_and_validate, seal_document
    import yaml
    tags, pol, model = cfg()
    pol["sis"]["T1"]["permitido"] = {"P2_RUN": False}
    paths = {}
    for n, data in (("tags", tags), ("policy", pol), ("model", model)):
        paths[n] = tmp_path / f"{n}.yaml"
        paths[n].write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    (tmp_path / "pki").symlink_to(ROOT / "config" / "pki", target_is_directory=True) \
        if (ROOT / "config" / "pki").exists() else None
    from test_guardian import escribir_permisos
    escribir_permisos(tmp_path, tags)
    rep = load_and_validate(paths["tags"], paths["policy"], paths["model"])[0]
    assert not rep.errors, rep.text()
    (tmp_path / "sello.json").write_text(seal_document(rep.hashes), encoding="utf-8")
    t1.coils[COIL["SIS_OK"]] = False
    t1.coils[COIL["P1_RUN"]] = True
    t1.coils[COIL["P2_RUN"]] = True
    g = Guardian(log_path=tmp_path / "a.jsonl", tags_path=paths["tags"], policy_path=paths["policy"],
                 model_path=paths["model"], supervise=False, conector_factory=por_equipo(t1, t2))
    try:
        assert g.write("P1_RUN", 0)[0].rules == ["SIS"]
        assert g.write("P2_RUN", 0)[0].verdict == ALLOW
    finally:
        g.close()


def test_sis_ilegible_bloquea(t1, make, monkeypatch):
    g = make()
    real = ModbusConector.leer

    def sin_sis(self):
        s = real(self)
        s.pop("SIS_OK", None)
        return s
    monkeypatch.setattr(ModbusConector, "leer", sin_sis)
    d = g.write("P1_SPEED", 60)[0]
    assert d.verdict == DENY and d.rules == ["SIS"] and "no se pudo leer" in d.reasons[0]


def test_runggate_nunca_escribe_el_tag_del_sis(t1, make):
    g = make()
    d = g.write("SIS_OK", 1)[0]
    assert d.verdict == DENY
    assert t1.coils[COIL["SIS_OK"]] is True


# ---------- equipo inutilizable ----------
def test_equipo_inutilizable_se_avisa_y_bloquea_lo_que_depende(t1, make, capsys):
    def fabrica(nombre, c, tags):
        if c.get("protocolo") == "opcua":
            return OpcUaConector(nombre, c, tags, base_dir=ROOT / "config", environ={})
        return ModbusConector(nombre, c, tags, por_puerto(t1, t1))
    g = make(conector_factory=fabrica)
    [e] = veredictos(g, "EQUIPO_INUTILIZABLE")
    assert e["equipo"] == "T2" and e["reasons"]
    assert "T2" in capsys.readouterr().err
    st = g.equipos_status()["T2"]
    assert st["estado"] == "inutilizable" and "RUNGGATE_T2_USUARIO" in st["motivo"]
    d = g.write("P3_RUN", 1)[0]
    assert d.verdict == DENY and "inutilizable" in " ".join(d.reasons)
    assert g.write("P1_SPEED", 60)[0].verdict == ALLOW  # no depende de T2
    g.write("P3_RUN", 1)
    assert len(veredictos(g, "EQUIPO_INUTILIZABLE")) == 1


# ---------- validador: sis ----------
@pytest.mark.parametrize("mutate, code", [
    (lambda t, p: p.update(sis={}), "SIS-INVALID"),
    (lambda t, p: p["sis"].update(T9={"sano": "SIS_OK", "motivo": "x"}), "SIS-INVALID"),
    (lambda t, p: p["sis"]["T1"].update(sano="NO_EXISTE"), "SIS-INVALID"),
    (lambda t, p: p["sis"]["T1"].update(sano="LEVEL"), "SIS-INVALID"),
    (lambda t, p: p["sis"]["T1"].update(sano="P3_RUN"), "SIS-INVALID"),
    (lambda t, p: p["sis"]["T1"].update(extra=1), "SIS-INVALID"),
    (lambda t, p: p["sis"]["T1"].update(permitido={"P3_RUN": False}), "SIS-INVALID"),
    (lambda t, p: p["sis"]["T1"].update(permitido={"P1_RUN": 3}), "SIS-INVALID"),
    (lambda t, p: p["sis"]["T1"].update(permitido={"LEVEL": 1}), "SIS-INVALID"),
    (lambda t, p: t["tags"]["SIS_OK"].update(writable=True), "SIS-WRITABLE"),
    (lambda t, p: (t["tags"]["SIS_OK"].update(writable=True), p["sis"]["T1"].update(permitido={"SIS_OK": True})),
     "SIS-TAG-WRITTEN"),
    (lambda t, p: (t["tags"]["SIS_OK"].update(writable=True),
                   p["supervise"][0]["safe_action"].update(SIS_OK=True)), "SIS-TAG-WRITTEN"),
])
def test_errores_de_sis(mutate, code):
    tags, pol, model = cfg()
    mutate(tags, pol)
    assert code in codes(validate(tags, pol, model), ERROR)


def test_sis_sin_nada_permitido_advierte():
    tags, pol, model = cfg()
    pol["sis"]["T1"]["permitido"] = {}
    assert "SIS-NOTHING-ALLOWED" in codes(validate(tags, pol, model), WARNING)


def test_la_configuracion_del_repo_valida():
    tags, pol, model = cfg()
    rep = validate(tags, pol, model)
    assert not rep.errors, rep.text()


# ---------- validador: OPC UA ----------
def _t2(t):
    return t["equipos"]["T2"]


@pytest.mark.parametrize("mutate, code", [
    (lambda t: _t2(t).update(seguridad={"politica": "None", "modo": "SignAndEncrypt"}), "OPCUA-SECURITY"),
    (lambda t: _t2(t).update(seguridad={"politica": "Basic256", "modo": "SignAndEncrypt"}), "OPCUA-SECURITY"),
    (lambda t: _t2(t).update(seguridad={"politica": "Basic128Rsa15", "modo": "SignAndEncrypt"}), "OPCUA-SECURITY"),
    (lambda t: _t2(t).update(seguridad={"politica": "Inventada", "modo": "SignAndEncrypt"}), "OPCUA-SECURITY"),
    (lambda t: _t2(t).update(seguridad={"politica": "Aes256_Sha256_RsaPss", "modo": "Sign"}), "OPCUA-SECURITY"),
    (lambda t: _t2(t).update(seguridad="Aes256_Sha256_RsaPss"), "OPCUA-SECURITY"),
    (lambda t: _t2(t).pop("certificado_servidor"), "PLC-INVALID"),
    (lambda t: _t2(t).update(certificado_servidor=5), "OPCUA-CERT"),
    (lambda t: _t2(t).update(huella_sha256="abc"), "OPCUA-CERT"),
    (lambda t: _t2(t).pop("usuario_env"), "PLC-INVALID"),
    (lambda t: _t2(t).update(contrasena_env="minúsculas no"), "OPCUA-CREDENTIALS"),
    (lambda t: _t2(t).update(url="http://127.0.0.1:4840/"), "PLC-INVALID"),
    (lambda t: _t2(t).update(puerto=4840), "PLC-INVALID"),
    (lambda t: t["tags"]["P3_RUN"].update(nodo="T2.P3_RUN"), "OPCUA-NODE-INVALID"),
    (lambda t: t["tags"]["P3_RUN"].update(ua_tipo="String"), "OPCUA-NODE-INVALID"),
    (lambda t: t["tags"]["V3_OPEN"].update(nodo=t["tags"]["P3_RUN"]["nodo"]), "TAG-DUP-ADDRESS"),
    (lambda t: t["tags"]["LEVEL_T2"].update(ua_tipo="UInt16", span=[-5, 100], writable=True), "UA-TYPE-SPAN"),
])
def test_errores_de_opcua(mutate, code):
    tags, pol, model = cfg()
    mutate(tags)
    assert code in codes(validate(tags, pol, model), ERROR)


def test_servidor_remoto_sin_huella_advierte():
    tags, pol, model = cfg()
    _t2(tags)["url"] = "opc.tcp://198.51.100.7:4840/runggate/"
    assert "OPCUA-CERT-NOT-SEALED" in codes(validate(tags, pol, model), WARNING)
    _t2(tags)["huella_sha256"] = "a" * 64
    assert "OPCUA-CERT-NOT-SEALED" not in codes(validate(tags, pol, model))


def test_modbus_remoto_advierte_que_no_va_cifrado():
    tags, pol, model = cfg()
    tags["equipos"]["T1"]["host"] = "192.0.2.10"
    assert "PLC-UNENCRYPTED" in codes(validate(tags, pol, model), WARNING)
