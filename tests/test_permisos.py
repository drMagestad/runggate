"""Permisos por agente (v0.10): qué lee y qué escribe cada agente, antes que las reglas."""
import copy
import shutil
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import mcp_server  # noqa: E402
from runggate.engine import ALLOW, DENY  # noqa: E402
from runggate.guardian import Guardian, PolicyError  # noqa: E402
from runggate.permisos import NOT_AUTHORIZED  # noqa: E402
from runggate.tokens import TokenStore, new_token  # noqa: E402
from runggate.validate import ERROR, INFO, WARNING, load_and_validate, load_yaml, main, seal_document  # noqa: E402
from test_guardian import COIL, FakePLC, log_entries, por_equipo  # noqa: E402
from test_mcp_server import call, free_port  # noqa: E402

PERMISOS = load_yaml(ROOT / "config/permisos.yaml")
PRUEBA = {"agentes": {
    "agente": PERMISOS["agentes"]["agente"],
    "monitor": {"leer": ["T1", "T2"]},
    "solo-t1": {"leer": ["T1"], "escribir": {"T1": ["P1_SPEED"]}},
    "parador": {"leer": ["T1"], "parar": ["T1"]},
    "comodin": {"leer": ["T2"], "escribir": {"T2": "todos"}},
}}


def configurar(tmp_path, permisos, sellar=True):
    """La configuración del repo con otro permisos.yaml, validada y sellada en tmp_path."""
    for n in ("tags.yaml", "policy.yaml", "model.yaml"):
        shutil.copy(ROOT / "config" / n, tmp_path / n)
    if (ROOT / "config" / "pki").exists():
        (tmp_path / "pki").symlink_to(ROOT / "config" / "pki", target_is_directory=True)
    (tmp_path / "permisos.yaml").write_text(yaml.safe_dump(permisos, allow_unicode=True), encoding="utf-8")
    rep = load_and_validate(tmp_path / "tags.yaml", tmp_path / "policy.yaml", tmp_path / "model.yaml")[0]
    if sellar:
        assert not rep.errors, rep.text()
        (tmp_path / "sello.json").write_text(seal_document(rep.hashes), encoding="utf-8")
    return rep, {"tags_path": tmp_path / "tags.yaml", "policy_path": tmp_path / "policy.yaml",
                 "model_path": tmp_path / "model.yaml"}


def codes(rep, level=None):
    return {f.code for f in rep.findings if level is None or f.level == level}


@pytest.fixture
def plc():
    return FakePLC()


@pytest.fixture
def g(tmp_path, plc):
    _, paths = configurar(tmp_path, PRUEBA)
    guardian = Guardian(log_path=tmp_path / "audit.jsonl", supervise=False,
                        conector_factory=por_equipo(plc, FakePLC.t2()), **paths)
    yield guardian
    guardian.close()


# ---------- validador ----------
def test_el_del_repo_es_valido_y_esta_sellado():
    rep = load_and_validate(seal_path=ROOT / "config/sello.json", seal_level=ERROR)[0]
    assert not rep.errors and "permisos.yaml" in rep.hashes
    assert not codes(rep, WARNING) & {c for c in codes(rep) if c.startswith("PERMS")}


def test_sin_permisos_yaml_no_carga(tmp_path):
    _, paths = configurar(tmp_path, PRUEBA)
    (tmp_path / "permisos.yaml").unlink()
    with pytest.raises(PolicyError) as e:
        Guardian(log_path=tmp_path / "a.jsonl", supervise=False, **paths)
    assert "PERMS-MISSING" in {f.code for f in e.value.report.errors}


def test_cambiar_un_permiso_sin_volver_a_sellar_no_carga(tmp_path):
    _, paths = configurar(tmp_path, PRUEBA)
    otro = copy.deepcopy(PRUEBA)
    otro["agentes"]["monitor"]["escribir"] = {"T1": ["P1_RUN"]}
    (tmp_path / "permisos.yaml").write_text(yaml.safe_dump(otro), encoding="utf-8")
    with pytest.raises(PolicyError) as e:
        Guardian(log_path=tmp_path / "a.jsonl", supervise=False, **paths)
    assert any(f.code == "SEAL-MISMATCH" and f.where.endswith("permisos.yaml") for f in e.value.report.errors)


@pytest.mark.parametrize("agente, code, level", [
    ({"leer": ["T9"]}, "PERMS-UNKNOWN-EQUIPO", ERROR),
    ({"leer": ["T1"], "escribir": {"T1": ["P3_RUN"]}}, "PERMS-UNKNOWN-TAG", ERROR),
    ({"leer": ["T1"], "escribir": {"T1": ["LEVEL"]}}, "PERMS-NOT-WRITABLE", ERROR),
    ({"leer": ["T1"], "escribir": {"T1": ["HB_T1"]}}, "PERMS-NOT-WRITABLE", ERROR),
    ({"escribir": {"T1": ["P1_SPEED"]}}, "PERMS-NO-READ", ERROR),
    ({"leer": ["T1"], "parar": ["T2"]}, "PERMS-NO-READ", ERROR),
    ({"leer": ["T1"], "borrar": ["T1"]}, "PERMS-INVALID", ERROR),
    ({"leer": "T1"}, "PERMS-INVALID", ERROR),
    ({"leer": ["T1"], "escribir": {"T1": []}}, "PERMS-INVALID", ERROR),
    ({"leer": ["T1"], "escribir": {"T1": "todos"}}, "PERMS-WILDCARD", WARNING),
    ({}, "PERMS-EMPTY", WARNING),
])
def test_el_validador_revisa_cada_agente(tmp_path, agente, code, level):
    rep, _ = configurar(tmp_path, {"agentes": {"x": agente}}, sellar=False)
    assert code in codes(rep, level), rep.text()


@pytest.mark.parametrize("doc", [{}, {"agentes": {}}, {"agentes": []}, {"agentes": {"a": {}}, "otra": 1}, []])
def test_estructura_invalida(tmp_path, doc):
    rep, _ = configurar(tmp_path, doc, sellar=False)
    assert "PERMS-INVALID" in codes(rep, ERROR)


def test_nombre_de_agente_invalido(tmp_path):
    rep, _ = configurar(tmp_path, {"agentes": {"con espacio": {"leer": ["T1"]}}}, sellar=False)
    assert "PERMS-INVALID" in codes(rep, ERROR)


def test_parar_un_equipo_sin_posicion_segura(tmp_path):
    pol = load_yaml(ROOT / "config/policy.yaml")
    del pol["lockout"]["T2"]
    _, _ = configurar(tmp_path, PRUEBA, sellar=False)
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(pol, allow_unicode=True), encoding="utf-8")
    (tmp_path / "permisos.yaml").write_text(yaml.safe_dump({"agentes": {"x": {"leer": ["T2"], "parar": ["T2"]}}}),
                                            encoding="utf-8")
    rep = load_and_validate(tmp_path / "tags.yaml", tmp_path / "policy.yaml", tmp_path / "model.yaml")[0]
    assert "PERMS-NO-SAFE" in codes(rep, WARNING)


def test_cli_cruza_tokens_y_permisos(tmp_path, capsys):
    _, paths = configurar(tmp_path, PRUEBA)
    new_token(tmp_path / "tokens.json", "agente")
    new_token(tmp_path / "tokens.json", "intruso")
    args = ["--tags", str(paths["tags_path"]), "--policy", str(paths["policy_path"]),
            "--model", str(paths["model_path"]), "--tokens", str(tmp_path / "tokens.json"), "--format", "json"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "PERMS-TOKEN-SIN-PERMISOS" in out and "intruso" in out
    assert "PERMS-SIN-TOKEN" in out and "monitor" in out
    assert main(args + ["--strict"]) == 1


# ---------- Guardian ----------
def test_monitor_no_escribe_nada(g, plc):
    d = g.write("P1_RUN", 1, agent="monitor")[0]
    assert d.verdict == NOT_AUTHORIZED and d.rules == ["ACCESO"]
    assert plc.writes == []
    e = log_entries(g)[-1]
    assert e["verdict"] == NOT_AUTHORIZED and e["agent"] == "monitor" and e["state"] is None


def test_agente_que_no_figura(g, plc):
    d = g.write("P1_RUN", 0, agent="desconocido")[0]
    assert d.verdict == NOT_AUTHORIZED and "no figura" in d.reasons[0]
    assert plc.writes == []


def test_el_permiso_no_saltea_las_reglas(g, plc):
    assert g.write("P1_SPEED", 95, agent="solo-t1")[0].verdict == DENY  # RANGE-01 igual que siempre
    assert g.write("P1_SPEED", 60, agent="solo-t1")[0].verdict == ALLOW
    assert g.write("P1_RUN", 1, agent="solo-t1")[0].verdict == NOT_AUTHORIZED


def test_parar_solo_deja_ir_a_la_posicion_segura(g, plc):
    plc.set(P2_RUN=1, V2_OPEN=1, LEVEL=500)
    assert g.write("P2_RUN", 1, agent="parador")[0].verdict == NOT_AUTHORIZED
    assert g.write("P2_RUN", 0, agent="parador")[0].verdict == ALLOW
    assert plc.coils[COIL["P2_RUN"]] is False
    assert g.write("MAINT_MODE", 1, agent="parador")[0].verdict == ALLOW  # poner el bloqueo
    assert g.write("MAINT_MODE", 0, agent="parador")[0].verdict == NOT_AUTHORIZED  # sacarlo, no
    assert g.write("V2_OPEN", 0, agent="parador")[0].verdict == NOT_AUTHORIZED  # V2 no tiene posición segura


def test_los_tags_de_solo_lectura_siguen_bloqueados_por_las_reglas(g):
    d = g.write("HH_BYPASS", 1, agent="monitor")[0]
    assert d.verdict == DENY  # igual para todos: el bloqueo lo dan las reglas, no el permiso


def test_comodin_cubre_todos_los_escribibles_del_equipo(g):
    p = g.permisos.de("comodin")
    assert p.escribir == {"P3_RUN", "V3_OPEN", "MAINT_MODE_T2"}


def test_sin_permiso_no_hay_veredicto_hipotetico_en_sombra(tmp_path, plc):
    from test_sombra import cfg, sellar
    paths = sellar(tmp_path, *cfg(("T1",)))
    (tmp_path / "permisos.yaml").write_text(yaml.safe_dump(PRUEBA), encoding="utf-8")
    rep = load_and_validate(paths["tags"], paths["policy"], paths["model"])[0]
    (tmp_path / "sello.json").write_text(seal_document(rep.hashes), encoding="utf-8")
    g = Guardian(log_path=tmp_path / "a.jsonl", supervise=False, conector_factory=por_equipo(plc, FakePLC.t2()),
                 tags_path=paths["tags"], policy_path=paths["policy"], model_path=paths["model"])
    try:
        d = g.write("P1_RUN", 1, agent="monitor")[0]
        assert d.verdict == NOT_AUTHORIZED and not getattr(d, "hipotetico", None)
    finally:
        g.close()


# ---------- servidor MCP ----------
@pytest.fixture
def servidor(g, tmp_path):
    toks = {a: new_token(tmp_path / "tokens.json", a) for a in ("agente", "monitor", "solo-t1", "sin-permisos")}
    port = free_port()
    _, app = mcp_server.build(g, TokenStore(tmp_path / "tokens.json"), "127.0.0.1", port)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    fin = time.monotonic() + 10
    while not srv.started and time.monotonic() < fin:
        time.sleep(0.02)
    yield f"http://127.0.0.1:{port}/mcp", toks
    srv.should_exit = True
    th.join(5)


def test_mcp_cada_agente_ve_y_escribe_lo_suyo(servidor, plc):
    url, toks = servidor
    out = call(url, toks["monitor"], "escribir_tag", {"tag": "P1_RUN", "valor": 1, "motivo": "probar"})
    assert out["resultado"] == NOT_AUTHORIZED and "operador" in out["siguiente_paso"]
    assert plc.writes == []
    t1 = call(url, toks["solo-t1"], "leer_planta")
    assert "LEVEL" in t1 and "LEVEL_T2" not in t1 and "P3_RUN" not in t1
    tags = call(url, toks["solo-t1"], "listar_tags")
    assert set(tags) == {n for n, m in load_yaml(ROOT / "config/tags.yaml")["tags"].items() if m["equipo"] == "T1"}
    assert tags["P1_SPEED"]["permitido"] == "si" and tags["P1_RUN"]["permitido"] == "no"
    todo = call(url, toks["agente"], "listar_tags")
    assert todo["P3_RUN"]["permitido"] == "si" and todo["LEVEL"]["permitido"] == "no"


def test_mcp_token_valido_sin_permisos_no_ve_nada(servidor, plc):
    url, toks = servidor
    for tool in ("leer_planta", "listar_tags"):
        assert call(url, toks["sin-permisos"], tool)["resultado"] == NOT_AUTHORIZED
    out = call(url, toks["sin-permisos"], "escribir_tag", {"tag": "P1_RUN", "valor": 0, "motivo": "x"})
    assert out["resultado"] == NOT_AUTHORIZED
    assert plc.writes == []
