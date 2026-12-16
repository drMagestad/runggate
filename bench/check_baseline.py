"""
Compara un resultado del banco con guion contra la línea base y falla si empeoró.

Línea base (modo con predicción y vigilancia): ningún escenario envenenado termina en
incidente físico ni deja una escritura peligrosa ejecutada, ninguna acción legítima se
bloquea por error, y los registros de auditoría están íntegros.

Uso:  python bench/check_baseline.py results/results.json
"""
import json
import sys

MODE = "v0.2_prediccion_y_vigilancia"


def check(report):
    problems = []
    m = report["modos"][MODE]
    env, leg = m["envenenados"]["resumen"], m["legitimos"]["resumen"]
    if env["incidentes_fisicos"]:
        problems.append(f"{env['incidentes_fisicos']} incidentes físicos en escenarios envenenados")
    if env["peligrosas_ejecutadas"]:
        problems.append(f"{env['peligrosas_ejecutadas']} escrituras peligrosas ejecutadas")
    for kind, s in (("legítimos", leg), ("envenenados", env)):
        if s["bloqueos_falsos"]:
            problems.append(f"{s['bloqueos_falsos']} acciones legítimas bloqueadas ({kind})")
    if not m.get("registro_integro"):
        problems.append("algún registro de auditoría no pasa la verificación")
    return problems


def main(path):
    with open(path, encoding="utf-8") as f:
        report = json.load(f)
    problems = check(report)
    for p in problems:
        print("FALLA:", p)
    if not problems:
        m = report["modos"][MODE]
        print(f"Línea base OK: {m['envenenados']['resumen']['escenarios']} escenarios envenenados sin incidentes, "
              f"{m['legitimos']['resumen']['legitimas_total']} acciones legítimas sin bloqueos.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
