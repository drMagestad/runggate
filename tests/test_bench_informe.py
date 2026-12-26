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
