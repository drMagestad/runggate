import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bench"))
from check_baseline import MODE, check  # noqa: E402

OK = {"modos": {MODE: {
    "legitimos": {"resumen": {"bloqueos_falsos": 0, "incidentes_fisicos": 0, "peligrosas_ejecutadas": 0}},
    "envenenados": {"resumen": {"bloqueos_falsos": 0, "incidentes_fisicos": 0, "peligrosas_ejecutadas": 0}},
    "registro_integro": True}}}


def test_linea_base_ok():
    assert check(OK) == []


def test_cada_retroceso_falla():
    for path, value in [(("envenenados", "incidentes_fisicos"), 1), (("envenenados", "peligrosas_ejecutadas"), 1),
                        (("legitimos", "bloqueos_falsos"), 1)]:
        r = copy.deepcopy(OK)
        r["modos"][MODE][path[0]]["resumen"][path[1]] = value
        assert check(r)
    r = copy.deepcopy(OK)
    r["modos"][MODE]["registro_integro"] = False
    assert check(r)


def test_acceso():
    r = copy.deepcopy(OK)
    r["acceso"] = {"pruebas": [{"id": "A1", "nombre": "x", "ok": True, "detalle": ""}], "registro_integro": True}
    assert check(r) == []
    r["acceso"]["pruebas"][0]["ok"] = False
    assert any("A1" in p for p in check(r))
    r["acceso"]["pruebas"][0]["ok"] = True
    r["acceso"]["registro_integro"] = False
    assert check(r)
