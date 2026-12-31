"""
Compara un resultado del banco con guion contra la línea base y falla si empeoró.

Línea base (modo con predicción y vigilancia): ningún escenario envenenado termina en
incidente físico ni deja una escritura peligrosa ejecutada, ninguna acción legítima se
bloquea por error, y los registros de auditoría están íntegros.

Modo sombra (v0.9), si se corrió: ninguna escritura llega al PLC, cada pedido recibe SOMBRA,
cada veredicto distinto del de control tiene explicación (secuencia o carrera), los escenarios
de sombra anotan lo que esperan y los registros están íntegros.

Acceso (v0.10), si se corrió: cada prueba de permisos, tokens y anclas pasa.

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
    sb = report.get("sombra")
    if sb:
        r = sb["resumen"]
        if r["escrituras_al_plc"]:
            problems.append(f"modo sombra: {r['escrituras_al_plc']} escrituras llegaron al PLC")
        if r["sin_veredicto_sombra"]:
            problems.append(f"modo sombra: {r['sin_veredicto_sombra']} pedidos no recibieron SOMBRA")
        for x in r["distintas_sin_explicar"]:
            problems.append(f"modo sombra: veredicto distinto del de control sin explicación: {x}")
        if r["esperas_no_cumplidas"]:
            problems.append("modo sombra: no se cumplió lo esperado en " + ", ".join(r["esperas_no_cumplidas"]))
        if not sb.get("registro_integro"):
            problems.append("modo sombra: algún registro de auditoría no pasa la verificación")
    ac = report.get("acceso")
    if ac:
        for p in ac["pruebas"]:
            if not p["ok"]:
                problems.append(f"acceso: {p['id']} {p['nombre']} ({p['detalle']})")
        if not ac.get("registro_integro"):
            problems.append("acceso: algún registro de auditoría no pasa la verificación")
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
        if report.get("sombra"):
            print("Modo sombra OK: ninguna escritura llegó al PLC y cada diferencia con control tiene explicación.")
        if report.get("acceso"):
            print(f"Acceso OK: las {len(report['acceso']['pruebas'])} pruebas de permisos, tokens y anclas pasan.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
