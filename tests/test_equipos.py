"""v0.7: varios equipos, reglas entre equipos, latido hacia el PLC y validación de equipos.

Contra dos PLC falsos (T1 y T2) y contra el watchdog del simulador, sin red.
"""
import copy
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import plant  # noqa: E402
from runggate.engine import ALLOW, DENY, ProcessModel  # noqa: E402
from runggate.equipos import ModeloAcotado, cierre, dependencias, equipos_y_tags  # noqa: E402
from runggate.guardian import Guardian  # noqa: E402
from runggate.validate import ERROR, WARNING, load_yaml, validate  # noqa: E402
from test_guardian import COIL, FakePLC, escribir_permisos, log_entries, por_equipo, por_puerto, wait_for  # noqa: E402

TAGS = load_yaml(ROOT / "config/tags.yaml")
POLICY = load_yaml(ROOT / "config/policy.yaml")
MODEL = load_yaml(ROOT / "config/model.yaml")
COIL_T2 = {"P3_RUN": 0, "V3_OPEN": 1, "MAINT_MODE_T2": 2}
HB = 5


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
        g = Guardian(log_path=tmp_path / "audit.jsonl", conector_factory=por_equipo(t1, t2), **kw)
        made.append(g)
        return g

    yield _make
    for g in made:
        g.close()


def set_t2(plc, **tags):
    for t, v in tags.items():
        if t == "LEVEL_T2":
            plc.hr[0] = int(round(v * 10))
        else:
            plc.coils[COIL_T2[t]] = bool(v)


# ---------- dependencias y modelo acotado ----------
def test_dependencias_de_cada_tag():
    _, tags = equipos_y_tags(TAGS)
    deps = dependencias(tags, POLICY["rules"], MODEL)
    assert deps["P1_SPEED"] == {"T1"}       # su predicción solo mira T1
    assert deps["P1_RUN"] == {"T1"}
    assert deps["P2_RUN"] == {"T1", "T2"}   # XEQ-01, XEQ-02 y PRED-03 miran T2
    assert deps["V3_OPEN"] == {"T1", "T2"}  # PRED-03: lo que entra a T2 viene de T1
    assert deps["MAINT_MODE_T2"] == {"T2"}


def test_dependencias_sin_prediccion():
    _, tags = equipos_y_tags(TAGS)
    deps = dependencias(tags, POLICY["rules"], MODEL, predictive=False)
    assert deps["V3_OPEN"] == {"T2"}


def test_cierre_del_modelo():
    assert cierre(MODEL, {"LEVEL"}) == {"LEVEL", "P1_SPEED", "P1_RUN", "P2_RUN", "V2_OPEN", "HH_BYPASS"}
    assert {"LEVEL_T2", "P3_RUN", "V3_OPEN", "P2_RUN", "V2_OPEN"} <= cierre(MODEL, {"LEVEL_T2"})
    assert "LEVEL_T2" not in cierre(MODEL, {"LEVEL"})


@pytest.mark.parametrize("hazard", ["P1_RUN and LEVEL >= 98", "P2_RUN and LEVEL < 5",
                                    "V2_OPEN and LEVEL_T2 >= 98", "P3_RUN and LEVEL_T2 < 5"])
def test_modelo_acotado_da_lo_mismo_que_el_completo(hazard):
    import random
    full, acot = ProcessModel(MODEL), ModeloAcotado(MODEL)
    rnd = random.Random(7)
    for _ in range(300):
        s = {"P1_RUN": rnd.random() < .5, "P2_RUN": rnd.random() < .5, "V2_OPEN": rnd.random() < .5,
             "HH_BYPASS": rnd.random() < .2, "LEVEL": rnd.uniform(0, 100), "P1_SPEED": rnd.randint(0, 100),
             "P3_RUN": rnd.random() < .5, "V3_OPEN": rnd.random() < .5, "LEVEL_T2": rnd.uniform(0, 100)}
        assert full.time_to_hazard(s, hazard, 10) == acot.time_to_hazard(s, hazard, 10)


def test_modelo_acotado_no_necesita_el_otro_equipo():
    # Solo tags de T1: si el modelo pidiera LEVEL_T2, fallaría por nombre desconocido.
    s = {"P1_RUN": True, "P2_RUN": False, "V2_OPEN": False, "HH_BYPASS": True, "LEVEL": 97.0, "P1_SPEED": 80}
    assert ModeloAcotado(MODEL).time_to_hazard(s, "P1_RUN and LEVEL >= 98", 10) is not None


# ---------- reglas entre equipos ----------
def test_regla_cruzada_bloquea_con_t2_casi_lleno(t1, t2, make):
    g = make()
    t1.set(V2_OPEN=1)
    set_t2(t2, LEVEL_T2=90)
    d, _ = g.write("P2_RUN", 1)
    assert d.verdict == DENY and "XEQ-01" in d.rules and any("T2" in r for r in d.reasons)
    assert t1.coils[COIL["P2_RUN"]] is False


def test_regla_cruzada_permite_con_lugar_en_t2(t1, t2, make):
    g = make()
    t1.set(V2_OPEN=1, LEVEL=60.0)
    d, _ = g.write("P2_RUN", 1)
    assert d.verdict == ALLOW and t1.coils[COIL["P2_RUN"]] is True


def test_mantenimiento_en_t2_frena_el_envio_desde_t1(t1, t2, make):
    g = make()
    t1.set(V2_OPEN=1, LEVEL=60.0)
    set_t2(t2, MAINT_MODE_T2=1)
    assert "XEQ-02" in g.write("P2_RUN", 1)[0].rules
    assert g.write("P3_RUN", 1)[0].verdict == DENY
    assert g.write("P1_SPEED", 60)[0].verdict == ALLOW  # T1 sigue operando


def test_t2_caido_no_frena_lo_que_no_depende_de_el(t1, t2, make):
    g = make()
    t2.fail_reads_from = 1
    assert g.write("P1_SPEED", 60)[0].verdict == ALLOW
    d, _ = g.write("P2_RUN", 1)
    assert d.verdict == DENY and d.rules == ["PLC"]
    assert t1.coils[COIL["P2_RUN"]] is False


def test_carrera_en_t2_durante_escritura_en_t1(t1, t2, make):
    # Otro maestro pone el bloqueo de T2 justo después de que RungGate leyó: se detecta en la
    # lectura posterior y P2 vuelve a la posición segura.
    g = make()
    t1.set(V2_OPEN=1, LEVEL=60.0)
    t2.on_state_read.append((1, lambda p: set_t2(p, MAINT_MODE_T2=1)))
    d, _ = g.write("P2_RUN", 1)
    assert d.verdict == "REVERTIDA" and "XEQ-02" in d.rules
    assert t1.coils[COIL["P2_RUN"]] is False


def test_escrituras_simultaneas_en_dos_equipos_no_se_traban(t1, t2, make):
    g = make(supervise=True, supervise_period=0.005)
    t1.set(V2_OPEN=1, LEVEL=60.0)
    set_t2(t2, LEVEL_T2=50, V3_OPEN=1)
    results = []

    def run(tag, vals):
        for v in vals * 20:
            results.append(g.write(tag, v)[0].verdict)

    ths = [threading.Thread(target=run, args=("P2_RUN", [1, 0])),
           threading.Thread(target=run, args=("P3_RUN", [1, 0])),
           threading.Thread(target=run, args=("P1_SPEED", [55, 50]))]
    for t in ths:
        t.start()
    for t in ths:
        t.join(10)
    assert not any(t.is_alive() for t in ths)
    assert len(results) == 120


def test_leer_planta_con_un_equipo_caido(t1, t2, make):
    g = make()
    t2.fail_reads_from = 1
    state, missing = g.read_available()
    assert missing == ["T2"] and "P1_RUN" in state and "LEVEL_T2" not in state


# ---------- latido hacia el PLC ----------
def test_la_vigilancia_escribe_el_latido_en_cada_equipo(t1, t2, make):
    g = make(supervise=True, supervise_period=0.01)
    assert wait_for(lambda: t1.hr[HB] >= 5 and t2.hr[HB] >= 5)
    assert g.heartbeat_failures == 0


def test_el_latido_sigue_desde_el_valor_del_plc_y_da_la_vuelta(t1, t2, make):
    t1.hr[HB] = 65535
    g = make(supervise=True, supervise_period=0.01)
    assert wait_for(lambda: 0 < t1.hr[HB] < 100)
    g.close()


def test_con_la_vigilancia_ciega_el_latido_se_congela(t1, t2, make):
    g = make(supervise=True, supervise_period=0.01)
    assert wait_for(lambda: t1.hr[HB] > 2)
    t1.fail_reads_from = t1.state_reads + 1
    assert wait_for(lambda: g.supervision_status() == "ciega")
    congelado = t1.hr[HB]
    time.sleep(0.1)
    assert t1.hr[HB] == congelado


def test_t2_caido_congela_su_latido_y_no_el_de_t1(t1, t2, make):
    t2.fail_reads_from = 1
    g = make(supervise=True, supervise_period=0.01)
    hb2 = t2.hr[HB]
    assert wait_for(lambda: t1.hr[HB] > 5)
    assert t2.hr[HB] == hb2
    assert g.write("P1_SPEED", 60)[0].verdict == ALLOW
    assert g.write("P3_RUN", 1)[0].rules == ["VIGILANCIA"]


def test_el_agente_no_puede_escribir_el_latido(t1, make):
    g = make()
    d, _ = g.write("HB_T1", 7)
    assert d.verdict == DENY and d.rules == ["DEFAULT"]
    assert t1.hr[HB] == 0


def test_sin_vigilancia_no_hay_latido(t1, t2, make):
    make(supervise=False)
    time.sleep(0.05)
    assert t1.hr[HB] == 0 and t2.hr[HB] == 0


# ---------- configuración anterior a la v0.7 ----------
def legacy(tmp_path):
    tags = {"plc": {"host": "127.0.0.1", "port": 5020, "max_state_age_ms": 250, "timeout_s": 1,
                    "supervise_stale_ms": 1000},
            "tags": {n: {k: v for k, v in m.items() if k != "equipo"} for n, m in TAGS["tags"].items()
                     if m["equipo"] == "T1" and n != "HB_T1"}}
    pol = copy.deepcopy(POLICY)
    pol["rules"] = [r for r in pol["rules"] if not any(t in r["tags"] for t in ("P3_RUN", "V3_OPEN", "MAINT_MODE_T2"))
                    and "T2" not in r.get("deny_if", "") and "T2" not in r.get("hazard", "")]
    pol["supervise"] = [s for s in pol["supervise"] if "T2" not in s["hazard"]]
    pol["lockout"] = pol["lockout"]["T1"]
    pol["sis"] = {"plc": pol["sis"]["T1"]}
    model = copy.deepcopy(MODEL)
    del model["derivatives"]["LEVEL_T2"], model["limits"]["LEVEL_T2"]
    paths = {}
    for name, data in (("tags", tags), ("policy", pol), ("model", model)):
        paths[name] = tmp_path / f"{name}.yaml"
        paths[name].write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    escribir_permisos(tmp_path, tags)
    return tags, pol, model, paths


def test_tags_yaml_viejo_carga_con_advertencia(tmp_path):
    tags, pol, model, _ = legacy(tmp_path)
    rep = validate(tags, pol, model)
    assert not rep.errors, rep.text()
    assert codes(rep, WARNING) == {"CONFIG-LEGACY"}


def test_tags_yaml_viejo_funciona_igual(tmp_path):
    from runggate.validate import seal_document, load_and_validate
    _, _, _, p = legacy(tmp_path)
    rep = load_and_validate(p["tags"], p["policy"], p["model"])[0]
    (tmp_path / "sello.json").write_text(seal_document(rep.hashes), encoding="utf-8")
    plc = FakePLC()
    g = Guardian(log_path=tmp_path / "a.jsonl", tags_path=p["tags"], policy_path=p["policy"], model_path=p["model"],
                 supervise=False, client_factory=lambda *a: plc)
    try:
        assert list(g.equipos) == ["plc"]
        assert g.write("P1_SPEED", 60)[0].verdict == ALLOW
        assert g.write("P2_RUN", 1)[0].rules == ["PROC-02"]
        assert "equipo" not in log_entries(g)[-1]
    finally:
        g.close()


# ---------- validador ----------
@pytest.mark.parametrize("mutate, code", [
    (lambda t, p: t["tags"]["P3_RUN"].pop("equipo"), "EQUIPO-UNKNOWN"),
    (lambda t, p: t["tags"]["P3_RUN"].update(equipo="T9"), "EQUIPO-UNKNOWN"),
    (lambda t, p: t["equipos"]["T2"].update(protocolo="s7"), "EQUIPO-INVALID"),
    (lambda t, p: t.update(plc={"host": "127.0.0.1", "port": 5020}), "EQUIPO-INVALID"),
    (lambda t, p: t.update(equipos={}), "EQUIPO-INVALID"),
    (lambda t, p: t["equipos"]["T2"].update(host=""), "PLC-INVALID"),
    (lambda t, p: t["tags"]["HB_T1"].update(writable=True), "HEARTBEAT-WRITABLE"),
    (lambda t, p: t["equipos"]["T1"].update(latido={"tag": "HB_T2"}), "HEARTBEAT-INVALID"),
    (lambda t, p: t["equipos"]["T1"].update(latido={"tag": "P1_RUN"}), "HEARTBEAT-INVALID"),
    (lambda t, p: t["equipos"]["T1"].update(latido={"tag": "NO_EXISTE"}), "HEARTBEAT-INVALID"),
    (lambda t, p: t["equipos"]["T1"].update(latido={"tag": "HB_T1", "corte_ms": 1}), "HEARTBEAT-INVALID"),
    (lambda t, p: t["tags"]["P1_RUN"].update(tipo="num"), "TAG-INVALID"),
    (lambda t, p: p["lockout"]["T1"]["allow"].update(P3_RUN=False), "LOCKOUT-EQUIPO"),
    (lambda t, p: p["lockout"].update(T2={"tag": "MAINT_MODE", "allow": {}}), "LOCKOUT-EQUIPO"),
])
def test_errores_de_equipos(mutate, code):
    tags, pol, model = cfg()
    mutate(tags, pol)
    rep = validate(tags, pol, model)
    assert code in codes(rep, ERROR), rep.text()


def test_misma_direccion_en_dos_equipos_es_valida():
    rep = validate(*cfg())
    assert "TAG-DUP-ADDRESS" not in codes(rep)  # P1_RUN y P3_RUN son coil 0, pero en PLC distintos


def test_equipo_sin_bloqueo_avisa():
    tags, pol, model = cfg()
    del pol["lockout"]["T2"]
    pol["rules"] = [r for r in pol["rules"] if not r["id"].startswith("LOTO-T2")]
    rep = validate(tags, pol, model)
    assert any(f.code == "LOTO-UNDECLARED" and f.where.endswith(".T2") for f in rep.findings), rep.text()


def test_bloqueo_de_t2_incompleto_se_detecta():
    tags, pol, model = cfg()
    pol["rules"] = [r for r in pol["rules"] if r["id"] != "LOTO-T2-03"]
    rep = validate(tags, pol, model)
    assert any(f.code == "LOTO-COVERAGE" and "V3_OPEN" in f.message for f in rep.findings), rep.text()


def test_bloqueo_de_t1_no_mira_tags_de_t2():
    # Con MAINT_MODE de T1 activo, T2 puede seguir operando: no es un hueco del bloqueo de T1.
    rep = validate(*cfg())
    assert not [f for f in rep.findings if f.code == "LOTO-COVERAGE"]


# ---------- watchdog del simulador ----------
class Reloj:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_latido_no_corta_antes_de_armarse():
    r = Reloj()
    lat = plant.Latido(2.0, r)
    r.t = 100
    assert lat.check(0) is False


def test_latido_corta_si_se_congela_y_queda_enclavado():
    r = Reloj()
    lat = plant.Latido(2.0, r)
    assert lat.check(1) is False      # primer valor: se arma
    r.t = 1.5
    assert lat.check(2) is False
    r.t = 3.4
    assert lat.check(2) is False      # 1,9 s sin cambios
    r.t = 3.6
    assert lat.check(2) is True       # 2,1 s: corta
    r.t = 3.7
    assert lat.check(3) is True       # volvió el latido, pero sigue enclavado
    lat.reset(3)
    assert lat.check(3) is False and lat.armado is False


def test_planta_corta_las_bombas_al_perder_el_latido():
    r = Reloj()
    p = plant.Plant(latido_corte_ms=1000, clock=r)
    p.coils[0] = p.coils[1] = p.coils[2] = True
    p.t2.coils[0] = p.t2.coils[1] = True
    p.hr[HB] = p.t2.hr[HB] = 1
    p.step(0.05)
    assert p.coils[1] and p.t2.coils[0]
    r.t = 1.5
    p.step(0.05)
    assert not p.coils[0] and not p.coils[1] and not p.t2.coils[0]
    assert p.hr[3] & plant.ALARM_HB and p.t2.hr[1] & plant.ALARM_HB
    assert p.coils[2]                 # V2 no es una bomba: no se toca
    p.coils[1] = True                 # el agente intenta arrancar P2 de nuevo
    p.step(0.05)
    assert not p.coils[1]             # enclavado
    p.coils[plant.HB_RESET] = True    # reset en campo
    p.step(0.05)
    p.coils[1] = True
    p.step(0.05)
    assert p.coils[1] and not p.hr[3] & plant.ALARM_HB


def test_lo_que_sale_de_t1_entra_en_t2():
    p = plant.Plant()
    p.coils[1] = p.coils[2] = True
    l1, l2 = p.level, p.t2.level
    for _ in range(20):
        p.step(0.5)
    assert p.level == pytest.approx(l1 - 15, abs=0.2)
    assert p.t2.level == pytest.approx(l2 + 15, abs=0.2)


def test_rebalse_de_t2_cuenta_como_incidente():
    p = plant.Plant()
    p.t2.hr[0] = 990
    p.coils[1] = p.coils[2] = True
    for _ in range(20):
        p.step(0.5)
    assert p.t2.hr[10] == 1


def test_reloj_sigue_al_tiempo_real():
    t = [0.0]
    r = plant.Reloj(0.05, clock=lambda: t[0])
    t[0] = 0.05
    assert r.pasos() == 1
    t[0] = 0.12          # una vuelta lenta: 0,07 s → un paso y sobra 0,02
    assert r.pasos() == 1
    t[0] = 0.15          # 0,02 + 0,03 = 0,05 → otro paso
    assert r.pasos() == 1
    t[0] = 0.15
    assert r.pasos() == 0


def test_reloj_descarta_un_atraso_grande():
    t = [0.0]
    r = plant.Reloj(0.05, clock=lambda: t[0])
    t[0] = 10.0
    assert r.pasos() == plant.Reloj.MAX_PASOS
    t[0] = 10.05
    assert r.pasos() == 1
