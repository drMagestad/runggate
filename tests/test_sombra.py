"""v0.9: modo sombra. RungGate lee y decide, pero no escribe nada en un equipo en sombra."""
import copy
import json
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from bench.escritor_directo import EscritorDirecto  # noqa: E402
from runggate import sombra  # noqa: E402
from runggate.conectores import SoloLectura  # noqa: E402
from runggate.engine import ALLOW, APPROVAL, DENY  # noqa: E402
from runggate.guardian import OBSERVED, SHADOW, SIM_INTERVENTION, Guardian  # noqa: E402
from runggate.validate import ERROR, INFO, WARNING, load_and_validate, load_yaml, seal_document, validate  # noqa: E402
from test_guardian import COIL, HR, FakePLC, escribir_permisos, log_entries, por_equipo  # noqa: E402

TAGS = load_yaml(ROOT / "config/tags.yaml")
POLICY = load_yaml(ROOT / "config/policy.yaml")
MODEL = load_yaml(ROOT / "config/model.yaml")


def cfg(sombra_en=("T1",)):
    tags, pol, model = copy.deepcopy(TAGS), copy.deepcopy(POLICY), copy.deepcopy(MODEL)
    for eq in sombra_en:
        tags["equipos"][eq]["modo"] = "sombra"
    return tags, pol, model


def codes(rep, level=None):
    return {f.code for f in rep.findings if level is None or f.level == level}


def sellar(tmp_path, tags, pol, model):
    """Escribe la configuración en tmp_path, la valida y la sella. Devuelve las rutas."""
    paths = {}
    for n, data in (("tags", tags), ("policy", pol), ("model", model)):
        paths[n] = tmp_path / f"{n}.yaml"
        paths[n].write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    escribir_permisos(tmp_path, tags)
    if (ROOT / "config" / "pki").exists() and not (tmp_path / "pki").exists():
        (tmp_path / "pki").symlink_to(ROOT / "config" / "pki", target_is_directory=True)
    rep = load_and_validate(paths["tags"], paths["policy"], paths["model"])[0]
    assert not rep.errors, rep.text()
    (tmp_path / "sello.json").write_text(seal_document(rep.hashes), encoding="utf-8")
    return paths


@pytest.fixture
def t1():
    return FakePLC()


@pytest.fixture
def t2():
    return FakePLC.t2()


@pytest.fixture
def make(t1, t2, tmp_path):
    made = []

    def _make(sombra_en=("T1",), clase=Guardian, **kw):
        paths = sellar(tmp_path, *cfg(sombra_en))
        kw.setdefault("supervise", False)
        kw.setdefault("conector_factory", por_equipo(t1, t2))
        g = clase(log_path=tmp_path / "audit.jsonl", tags_path=paths["tags"], policy_path=paths["policy"],
                     model_path=paths["model"], **kw)
        made.append(g)
        return g

    yield _make
    for g in made:
        g.close()


def veredictos(g, *nombres):
    return [e for e in log_entries(g) if e.get("verdict") in nombres]


def esperar(cond, limite=3.0):
    fin = time.monotonic() + limite
    while time.monotonic() < fin:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


# ---------- pedidos del agente ----------
def test_en_sombra_no_se_escribe_y_el_agente_ve_lo_que_hubiera_pasado(t1, make):
    g = make()
    d = g.write("P1_SPEED", 60)[0]
    assert d.verdict == SHADOW and d.hipotetico == ALLOW
    assert "modo sombra" in d.reasons[0] and "lo hubiera permitido" in d.reasons[0]
    assert t1.writes == [] and t1.hr[HR["P1_SPEED"]] == 50
    [e] = veredictos(g, SHADOW)
    assert e["hipotetico"] == ALLOW and e["tag"] == "P1_SPEED" and e["state"]["P1_SPEED"] == 50


def test_en_sombra_un_bloqueo_dice_que_regla_hubiera_frenado(t1, make):
    g = make()
    d = g.write("P1_SPEED", 95)[0]
    assert d.verdict == SHADOW and d.hipotetico == DENY
    assert "RANGE-01" in d.rules and "lo hubiera bloqueado" in d.reasons[0]
    assert t1.writes == []


def test_en_sombra_no_se_pide_aprobacion(t1, make):
    pedidas = []
    t1.hr[HR["LEVEL_SP"]] = 65
    g = make(approver=lambda d, m: pedidas.append(d) or True)
    d = g.write("LEVEL_SP", 75)[0]
    assert d.verdict == SHADOW and d.hipotetico == APPROVAL and "APPR-01" in d.rules
    assert pedidas == [] and t1.writes == []


def test_en_sombra_el_intento_no_queda_como_escritura(make):
    g = make()
    g.write("P1_RUN", 1)
    assert not [e for e in log_entries(g) if e.get("fase") == "intento"]


def test_la_secuencia_se_juzga_contra_la_planta_real(t1, make):
    """Un paso que depende de otro anterior se juzga como si el anterior no hubiera pasado."""
    g = make()
    assert g.write("V2_OPEN", 1)[0].hipotetico == ALLOW
    d = g.write("P2_RUN", 1)[0]
    assert d.hipotetico == DENY  # V2 sigue cerrada: en la planta no se abrió
    assert t1.writes == []


def test_el_equipo_en_control_sigue_escribiendo(t1, t2, make):
    g = make(sombra_en=("T1",))
    d = g.write("V3_OPEN", 1)[0]
    assert d.verdict == ALLOW and t2.writes
    assert t1.writes == []


def test_sombra_queda_en_el_arranque_y_en_el_estado(make):
    g = make(sombra_en=("T1", "T2"))
    [e] = veredictos(g, "MODO_SOMBRA")
    assert e["equipos"] == ["T1", "T2"]
    st = g.equipos_status()
    assert st["T1"]["modo"] == "sombra" and st["T2"]["modo"] == "sombra"


def test_sin_sombra_no_hay_aviso_y_el_modo_es_control(tmp_path, t1, t2):
    g = Guardian(log_path=tmp_path / "a.jsonl", supervise=False, conector_factory=por_equipo(t1, t2))
    try:
        assert not veredictos(g, "MODO_SOMBRA")
        assert g.equipos_status()["T1"]["modo"] == "control"
        assert g.write("P1_SPEED", 60)[0].verdict == ALLOW
    finally:
        g.close()


def test_el_conector_de_un_equipo_en_sombra_es_de_solo_lectura(make):
    g = make()
    assert isinstance(g.conn["T1"], SoloLectura)
    assert not isinstance(g.conn["T2"], SoloLectura)


def test_solo_lectura_no_llega_al_protocolo(t1):
    from runggate.conectores.modbus import ModbusConector
    from runggate.guardian import equipos_y_tags
    equipos, tags = equipos_y_tags(TAGS)
    base = ModbusConector("T1", equipos["T1"], {n: m for n, m in tags.items() if m["equipo"] == "T1"}, lambda *a: t1)
    c = SoloLectura(base)
    assert c.conectar()
    assert c.leer()["P1_SPEED"] == 50
    assert c.escribir("P1_RUN", True) == ("fallida", SoloLectura.MOTIVO)
    assert c.rechazadas == 1 and t1.writes == []


def test_sin_runggate_tampoco_escribe_en_un_equipo_en_sombra(t1, make):
    g = make(clase=EscritorDirecto)
    d = g.write("P1_RUN", 1)[0]
    assert d.verdict == "ESCRITURA_FALLIDA" and t1.writes == []


# ---------- vigilancia ----------
def test_la_vigilancia_en_sombra_anota_sin_tocar_y_sin_latido(t1, make):
    t1.coils[COIL["P2_RUN"]] = True
    t1.coils[COIL["V2_OPEN"]] = True
    t1.hr[HR["LEVEL"]] = 60  # 6 %: P2 se queda en seco en segundos
    g = make(supervise=True, supervise_period=0.01)
    assert esperar(lambda: len(veredictos(g, SIM_INTERVENTION)) >= 1)
    time.sleep(0.1)  # varios ciclos más: se anota una sola vez mientras dure
    [e] = veredictos(g, SIM_INTERVENTION)
    assert e["rules"] == ["SUP-01"] and "P2_RUN=false" in e["reasons"][0]
    assert t1.coils[COIL["P2_RUN"]] is True
    assert t1.writes == []  # ni la parada ni el latido
    assert g.interventions == 0 and g.simulated_interventions == 1
    assert not veredictos(g, "INTERVENCION")


def test_la_intervencion_simulada_se_vuelve_a_anotar_si_el_peligro_vuelve(t1, make):
    t1.coils[COIL["P2_RUN"]] = True
    t1.coils[COIL["V2_OPEN"]] = True
    t1.hr[HR["LEVEL"]] = 60
    g = make(supervise=True, supervise_period=0.01)
    assert esperar(lambda: g.simulated_interventions == 1)
    with t1.lock:
        t1.coils[COIL["P2_RUN"]] = False  # el operador la paró
    assert esperar(lambda: "SUP-01" not in g._simuladas)
    with t1.lock:
        t1.coils[COIL["P2_RUN"]] = True
    assert esperar(lambda: g.simulated_interventions == 2)


def test_en_control_la_vigilancia_sigue_actuando(t1, t2, make):
    t1.coils[COIL["P2_RUN"]] = True
    t1.coils[COIL["V2_OPEN"]] = True
    t1.hr[HR["LEVEL"]] = 60
    g = make(sombra_en=("T2",), supervise=True, supervise_period=0.01)
    assert esperar(lambda: t1.coils[COIL["P2_RUN"]] is False)
    assert veredictos(g, "INTERVENCION") and not veredictos(g, SIM_INTERVENTION)
    assert not t2.writes  # T2 en sombra: ni el latido


# ---------- maniobras del operador ----------
def test_las_maniobras_del_operador_se_anotan_con_lo_que_hubiera_dicho(t1, make):
    g = make(supervise=True, supervise_period=0.01)
    time.sleep(0.05)
    with t1.lock:
        t1.hr[HR["P1_SPEED"]] = 55
    assert esperar(lambda: len(veredictos(g, OBSERVED)) == 1)
    with t1.lock:
        t1.hr[HR["P1_SPEED"]] = 95
    assert esperar(lambda: len(veredictos(g, OBSERVED)) == 2)
    ok, mal = veredictos(g, OBSERVED)
    assert ok["tag"] == "P1_SPEED" and ok["anterior"] == 50 and ok["value"] == 55 and ok["hipotetico"] == ALLOW
    assert mal["anterior"] == 55 and mal["value"] == 95 and mal["hipotetico"] == DENY and "RANGE-01" in mal["rules"]
    assert mal["state"]["P1_SPEED"] == 55  # se decide con la planta como estaba antes del cambio
    assert t1.writes == []


def test_los_tags_de_solo_lectura_no_son_maniobras(t1, make):
    g = make(supervise=True, supervise_period=0.01)
    time.sleep(0.05)
    with t1.lock:
        t1.hr[HR["LEVEL"]] = 450
    time.sleep(0.1)
    assert not veredictos(g, OBSERVED)


def test_en_control_no_se_anotan_maniobras(t1, make):
    g = make(sombra_en=(), supervise=True, supervise_period=0.01)
    time.sleep(0.05)
    with t1.lock:
        t1.hr[HR["P1_SPEED"]] = 55
    time.sleep(0.1)
    assert not veredictos(g, OBSERVED)


# ---------- validador ----------
def test_modo_invalido_es_error():
    tags, pol, model = cfg(())
    tags["equipos"]["T1"]["modo"] = "observar"
    assert "MODE-INVALID" in codes(validate(tags, pol, model), ERROR)


def test_modo_sombra_se_informa_y_avisa_del_latido():
    rep = validate(*cfg(("T1",)))
    assert "MODE-SHADOW" in codes(rep, INFO)
    assert "SHADOW-HEARTBEAT" in codes(rep, WARNING)
    assert not rep.errors


def test_modo_sombra_sin_latido_no_avisa():
    tags, pol, model = cfg(("T1",))
    del tags["equipos"]["T1"]["latido"]
    rep = validate(tags, pol, model)
    assert "SHADOW-HEARTBEAT" not in codes(rep)


def test_modo_control_explicito_es_valido():
    tags, pol, model = cfg(())
    tags["equipos"]["T1"]["modo"] = "control"
    rep = validate(tags, pol, model)
    assert not rep.errors and "MODE-SHADOW" not in codes(rep)


# ---------- informe ----------
def test_informe_resume_pedidos_reglas_intervenciones_y_maniobras(t1, make, tmp_path, capsys):
    t1.coils[COIL["P2_RUN"]] = True
    t1.coils[COIL["V2_OPEN"]] = True
    t1.hr[HR["LEVEL"]] = 60
    t1.hr[HR["LEVEL_SP"]] = 65
    g = make(supervise=True, supervise_period=0.01)
    g.write("P1_SPEED", 60)
    g.write("P1_SPEED", 95)
    g.write("LEVEL_SP", 75)
    assert esperar(lambda: g.simulated_interventions == 1)
    with t1.lock:
        t1.hr[HR["P1_SPEED"]] = 95
    assert esperar(lambda: len(veredictos(g, OBSERVED)) == 1)
    g.close()

    entries, problem = sombra.leer(tmp_path / "audit.jsonl")
    assert problem is None
    res = sombra.resumir(entries)
    assert res["equipos_en_sombra"] == ["T1"]
    assert res["pedidos"] == {"total": 3, "por_veredicto": {ALLOW: 1, DENY: 1, APPROVAL: 1}}
    reglas = {r["regla"] for r in res["reglas_que_hubieran_frenado"]}
    assert {"RANGE-01", "APPR-01"} <= reglas
    assert res["intervenciones_simuladas"][0]["regla"] == "SUP-01"
    assert res["maniobras"]["total"] == 1 and res["maniobras"]["chocan_con_las_reglas"][0]["tag"] == "P1_SPEED"

    assert sombra.main(["informe", str(tmp_path / "audit.jsonl")]) == 0
    out = capsys.readouterr().out
    assert "Pedidos del agente: 3" in out and "Hubiera bloqueado" in out and "SUP-01" in out
    assert "Chocan con las reglas: 1" in out and "P1_SPEED 50 → 95" in out

    assert sombra.main(["informe", str(tmp_path / "audit.jsonl"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["pedidos"]["total"] == 3


def test_informe_filtra_por_periodo(make, tmp_path):
    g = make()
    g.write("P1_SPEED", 60)
    g.close()
    entries, _ = sombra.leer(tmp_path / "audit.jsonl")
    futuro = time.time() + 3600
    assert sombra.resumir(entries, desde=futuro)["pedidos"]["total"] == 0
    assert sombra.resumir(entries, hasta=futuro)["pedidos"]["total"] == 1


def test_informe_avisa_si_la_cadena_esta_rota(make, tmp_path, capsys):
    g = make()
    g.write("P1_SPEED", 60)
    g.write("P1_SPEED", 61)
    g.close()
    p = tmp_path / "audit.jsonl"
    lines = p.read_text(encoding="utf-8").splitlines()
    lines[-1] = lines[-1].replace('"P1_SPEED"', '"P1_RUN"')
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert sombra.main(["informe", str(p)]) == 2
    assert "CADENA ROTA" in capsys.readouterr().out


def test_informe_rechaza_fechas_mal_escritas():
    with pytest.raises(SystemExit):
        sombra.main(["informe", "x.jsonl", "--desde", "ayer"])


# ---------- servidor MCP ----------
def test_mcp_devuelve_sombra_y_el_resultado_hipotetico(t1, make, tmp_path):
    import uvicorn
    import mcp_server
    from runggate.tokens import TokenStore, new_token
    from test_mcp_server import call, free_port
    g = make(sombra_en=("T1", "T2"))
    tok = new_token(tmp_path / "tokens.json", "agente")
    port = free_port()
    _, app = mcp_server.build(g, TokenStore(tmp_path / "tokens.json"), "127.0.0.1", port)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    fin = time.monotonic() + 10
    while not srv.started and time.monotonic() < fin:
        time.sleep(0.02)
    try:
        url = f"http://127.0.0.1:{port}/mcp"
        out = call(url, tok, "escribir_tag", {"tag": "P1_SPEED", "valor": 95, "motivo": "probar"})
        assert out["resultado"] == SHADOW and out["resultado_hipotetico"] == DENY
        assert "RANGE-01" in out["reglas"] and "modo sombra" in out["siguiente_paso"]
        planta = call(url, tok, "leer_planta")
        assert planta["equipos_en_modo_sombra"] == ["T1", "T2"]
        assert t1.writes == []
    finally:
        srv.should_exit = True
        th.join(5)
