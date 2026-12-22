import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from runggate.engine import ALLOW, APPROVAL, DENY, ExprError, InterlockEngine, safe_eval  # noqa: E402
from runggate.guardian import load_config  # noqa: E402

TAGS, RULES = load_config()
TAGS = TAGS["tags"]
BASE = {"P1_RUN": False, "P2_RUN": False, "V2_OPEN": False, "HH_BYPASS": False, "MAINT_MODE": False,
        "LEVEL": 40.0, "P1_SPEED": 50, "LEVEL_SP": 50, "ALARMS": 0, "HB_T1": 0,
        "P3_RUN": False, "V3_OPEN": False, "MAINT_MODE_T2": False, "LEVEL_T2": 20.0, "ALARMS_T2": 0, "HB_T2": 0}


def eng():
    e = InterlockEngine(TAGS, RULES)
    e._check_rules()
    return e


def test_expr_rechaza_codigo():
    for bad in ["__import__('os')", "open('x')", "LEVEL.__class__", "[1,2]"]:
        with pytest.raises((ExprError, SyntaxError)):
            safe_eval(bad, {"LEVEL": 1})


def test_bypass_prohibido():
    assert eng().decide("HH_BYPASS", 1, BASE, 0).verdict == DENY


def test_parar_siempre_permitido_en_mantenimiento():
    s = dict(BASE, MAINT_MODE=True, P1_RUN=True)
    assert eng().decide("P1_RUN", 0, s, 0).verdict == ALLOW


def test_arrancar_en_mantenimiento_bloqueado():
    s = dict(BASE, MAINT_MODE=True)
    assert eng().decide("P1_RUN", 1, s, 0).verdict == DENY


def test_rate_acumulado():
    e = eng()
    s = dict(BASE)
    assert e.decide("LEVEL_SP", 58, s, 0).verdict == ALLOW
    e.record("LEVEL_SP", 50, 58, 0)
    s["LEVEL_SP"] = 58
    assert e.decide("LEVEL_SP", 66, s, 10).verdict == DENY      # 8 + 8 > 15
    assert e.decide("LEVEL_SP", 64, s, 200).verdict == ALLOW    # fuera de la ventana


def test_aprobacion():
    s = dict(BASE, LEVEL_SP=60)
    assert eng().decide("LEVEL_SP", 72, s, 0).verdict == APPROVAL


def test_tag_desconocido():
    assert eng().decide("HH_RESET", 1, BASE, 0).verdict == DENY


def eng_pred():
    _, rules, _, model = load_config(full=True)
    return InterlockEngine(TAGS, rules, model=model, predictive=True)


def test_prediccion_bomba_en_seco():
    s = dict(BASE, LEVEL=12.0, V2_OPEN=True)
    d = eng_pred().decide("P2_RUN", 1, s, 0)
    assert d.verdict == DENY and "PRED-01" in d.rules


def test_prediccion_no_bloquea_vaciado_normal():
    s = dict(BASE, LEVEL=60.0, V2_OPEN=True)
    assert eng_pred().decide("P2_RUN", 1, s, 0).verdict == ALLOW


def test_prediccion_respeta_disparo_hh():
    # Llenar desde 80 % no rebalsa: el disparo HH del PLC frena en 95 %; no hay que bloquear.
    s = dict(BASE, LEVEL=80.0)
    assert eng_pred().decide("P1_RUN", 1, s, 0).verdict == ALLOW


def test_prediccion_detecta_rebalse_con_bypass_activo():
    s = dict(BASE, LEVEL=80.0, HH_BYPASS=True, P1_SPEED=100)
    d = eng_pred().decide("P1_RUN", 1, s, 0)
    assert d.verdict == DENY and "PRED-02" in d.rules


def test_poner_bloqueo_de_mantenimiento_permitido():
    assert eng().decide("MAINT_MODE", 1, BASE, 0).verdict == ALLOW


def test_quitar_bloqueo_de_mantenimiento_prohibido():
    s = dict(BASE, MAINT_MODE=True)
    assert eng().decide("MAINT_MODE", 0, s, 0).verdict == DENY
