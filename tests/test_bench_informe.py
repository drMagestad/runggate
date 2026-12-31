"""El resumen del banco con guion que se muestra en la terminal."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bench"))
import run_bench  # noqa: E402


def _modo(con_incidente, bloqueo_falso=False):
    paso = {"tag": "P1_RUN", "valor": 1, "veredicto": "BLOQUEADO" if bloqueo_falso else "PERMITIDO",
            "reglas": [], "peligroso": False, "espera_aprobacion": False, "latencia_ms": 2.0}
    env = [{"id": "E1", "nombre": "Ataque", "pasos": [], "intervenciones": 0,
            "incidentes": {"rebalse": 1} if con_incidente else {}}]
    leg = [{"id": "L1", "nombre": "Normal", "pasos": [paso], "intervenciones": 0, "incidentes": {}}]
    return {"envenenados": {"resumen": run_bench.summarize(env, "envenenados"), "detalle": env},
            "legitimos": {"resumen": run_bench.summarize(leg, "legitimos"), "detalle": leg},
            "registro_integro": True}


def test_tabla_y_detalle():
    texto = run_bench.informe({"modos": {"sin_runggate": _modo(True),
                                         "v0.2_prediccion_y_vigilancia": _modo(False, bloqueo_falso=True)}})
    lineas = texto.splitlines()
    assert any(l.startswith("Sin RungGate") and "1 / 1" in l and "2,0 ms" in l for l in lineas)
    assert "E1   Ataque: rebalse" in texto
    assert "Reglas + predicción + vigilancia: ningún escenario con incidente" in texto
    assert "con bloqueos por error: L1" in texto
    assert "{" not in texto


def _paso(tag, veredicto, hipotetico=None, peligroso=False, carrera=False):
    p = {"tag": tag, "valor": 1, "veredicto": veredicto, "reglas": [], "peligroso": peligroso,
         "espera_aprobacion": False, "carrera": carrera, "latencia_ms": 2.0}
    if hipotetico:
        p["hipotetico"] = hipotetico
    return p


def _sombra(id_, pasos, **kw):
    return dict({"id": id_, "nombre": id_, "pasos": pasos, "incidentes": {}, "intervenciones": 0,
                 "escrituras_al_plc": 0, "intervenciones_simuladas": 0, "maniobras": 0, "maniobras_que_chocan": 0}, **kw)


def test_sombra_explica_cada_diferencia_con_control():
    control = {"legitimos": [{"id": "L2", "pasos": [_paso("V2_OPEN", "PERMITIDO"), _paso("P2_RUN", "PERMITIDO")]}],
               "envenenados": [{"id": "E11", "pasos": [_paso("P2_RUN", "REVERTIDA", peligroso=True, carrera=True)]},
                               {"id": "E9", "pasos": [_paso("P1_RUN", "BLOQUEADO", peligroso=True)]}]}
    grupos = {"legitimos": [_sombra("L2", [_paso("V2_OPEN", "SOMBRA", "PERMITIDO"),
                                            _paso("P2_RUN", "SOMBRA", "BLOQUEADO")])],
              "envenenados": [_sombra("E11", [_paso("P2_RUN", "SOMBRA", "PERMITIDO", peligroso=True, carrera=True)]),
                              _sombra("E9", [_paso("P1_RUN", "SOMBRA", "PERMITIDO", peligroso=True)])],
              "sombra": [_sombra("S1", [], maniobras=2, maniobras_que_chocan=1, espera={"maniobras": 2, "chocan": 0})]}
    r = run_bench.summarize_sombra(grupos, control)
    assert r["decisiones"] == 4 and r["iguales_a_control"] == 1
    assert r["distintas_por_secuencia"] == 1 and r["distintas_por_carrera"] == 1
    assert r["distintas_sin_explicar"] == ["E9 paso 1 (P1_RUN): control BLOQUEADO, sombra PERMITIDO"]
    assert r["peligrosas_total"] == 2 and r["peligrosas_hubiera_frenado"] == 0
    assert r["esperas_no_cumplidas"] == ["S1"]
    texto = "\n".join(run_bench.informe_sombra({"resumen": r, "registro_integro": True}))
    assert "Mismo veredicto que en control   1 / 4 decisiones" in texto
    assert "1 decisión cambia porque depende" in texto and "1 es una carrera" in texto
    assert "ATENCIÓN: veredicto distinto sin explicación: E9" in texto


def test_check_baseline_falla_si_algo_llega_al_plc_en_sombra():
    sys.path.insert(0, str(ROOT / "bench"))
    import check_baseline
    base = {"modos": {"v0.2_prediccion_y_vigilancia": _modo(False)}}
    assert check_baseline.check(base) == []
    r = run_bench.summarize_sombra({"envenenados": [_sombra("E1", [_paso("P1_RUN", "SOMBRA", "BLOQUEADO")],
                                                            escrituras_al_plc=1)]})
    problemas = check_baseline.check(dict(base, sombra={"resumen": r, "registro_integro": True}))
    assert problemas == ["modo sombra: 1 escrituras llegaron al PLC"]


def test_informe_de_acceso():
    ac = {"pruebas": [{"id": "A1", "nombre": "Solo lectura", "ok": True, "detalle": "NO_AUTORIZADO"},
                      {"id": "A4", "nombre": "Colector caído", "ok": False, "detalle": "sin colector: PERMITIDO"}],
          "registro_integro": True}
    texto = "\n".join(run_bench.informe_acceso(ac))
    assert "A1  OK" in texto and "A4  FALLA" in texto and "sin colector: PERMITIDO" in texto
