"""
Informe del modo sombra: qué hubiera hecho RungGate en un período, leído del registro.

En modo sombra RungGate no escribe nada en el equipo, pero anota en el registro de auditoría
qué hubiera hecho con cada pedido del agente (SOMBRA), cada intervención de la vigilancia que
no hizo (INTERVENCION_SIMULADA) y cada maniobra que vio en la planta (MANIOBRA_OBSERVADA). Este
informe lo resume para decidir si las reglas están bien antes de pasar un equipo a modo control.

Uso:
  python -m runggate.sombra informe audit.jsonl
  python -m runggate.sombra informe audit.jsonl --desde 2026-12-01 --hasta "2026-12-31 18:00"
  python -m runggate.sombra informe audit.jsonl --json
"""
import argparse
import json
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from .audit import scan
from .engine import ALLOW, APPROVAL, DENY

SHADOW, SIM_INTERVENTION, OBSERVED = "SOMBRA", "INTERVENCION_SIMULADA", "MANIOBRA_OBSERVADA"
NOMBRE = {ALLOW: "Hubiera permitido", DENY: "Hubiera bloqueado", APPROVAL: "Hubiera pedido aprobación"}


def _fecha(texto):
    """Fecha local "AAAA-MM-DD" o "AAAA-MM-DD HH:MM" a segundos epoch."""
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(texto, fmt).timestamp()
        except ValueError:
            continue
    raise argparse.ArgumentTypeError(f"fecha no válida {texto!r}: usá AAAA-MM-DD o AAAA-MM-DD HH:MM")


def _hora(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _fmt(v):
    return str(v).lower() if isinstance(v, bool) else f"{v:g}" if isinstance(v, float) else str(v)


def leer(path):
    """Entradas válidas del registro y, si la cadena está rota, dónde."""
    lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    entries, problem = scan(lines)
    return entries, problem


def resumir(entries, desde=None, hasta=None):
    """Arma el resumen del período a partir de las entradas del registro."""
    def dentro(e):
        ts = e.get("ts")
        return isinstance(ts, (int, float)) and (desde is None or ts >= desde) and (hasta is None or ts < hasta)

    sel = [e for e in entries if dentro(e)]
    pedidos = [e for e in sel if e.get("verdict") == SHADOW and e.get("fase") != "intento"]
    simuladas = [e for e in sel if e.get("verdict") == SIM_INTERVENTION]
    maniobras = [e for e in sel if e.get("verdict") == OBSERVED]
    equipos = sorted({eq for e in sel if e.get("verdict") == "MODO_SOMBRA" for eq in e.get("equipos", [])})

    reglas, motivo = Counter(), {}
    for e in pedidos:
        if e.get("hipotetico") != ALLOW:
            for r, why in zip(e.get("rules", []), e.get("reasons", [])[1:] or [""] * len(e.get("rules", []))):
                reglas[r] += 1
                motivo.setdefault(r, why)
    sup, sup_motivo = Counter(), {}
    for e in simuladas:
        for r in e.get("rules", []):
            sup[r] += 1
            sup_motivo.setdefault(r, (e.get("reasons") or [""])[0])
    chocan = [e for e in maniobras if e.get("hipotetico") != ALLOW]
    ts = [e["ts"] for e in sel]
    return {
        "periodo": {"desde": min(ts) if ts else None, "hasta": max(ts) if ts else None},
        "equipos_en_sombra": equipos,
        "pedidos": {"total": len(pedidos), "por_veredicto": dict(Counter(e.get("hipotetico") for e in pedidos))},
        "reglas_que_hubieran_frenado": [{"regla": r, "veces": n, "motivo": motivo.get(r, "")} for r, n in reglas.most_common()],
        "intervenciones_simuladas": [{"regla": r, "veces": n, "motivo": sup_motivo[r]} for r, n in sup.most_common()],
        "maniobras": {"total": len(maniobras), "chocan_con_las_reglas": [
            {"ts": e["ts"], "equipo": e.get("equipo"), "tag": e.get("tag"), "anterior": e.get("anterior"),
             "valor": e.get("value"), "hipotetico": e.get("hipotetico"), "reglas": e.get("rules", []),
             "motivo": (e.get("reasons") or [""])[0]} for e in chocan]},
    }


def texto(res, path, problem, n_entradas):
    """El resumen para leer en la terminal."""
    out = ["Informe de modo sombra", ""]
    estado = (f"cadena íntegra, {n_entradas} entradas" if problem is None
              else f"CADENA ROTA en la línea {problem[0]} ({problem[1]}): el informe usa solo las {n_entradas} entradas anteriores")
    out.append(f"Registro: {path} ({estado})")
    p = res["periodo"]
    out.append(f"Período: {_hora(p['desde'])} a {_hora(p['hasta'])}" if p["desde"] else "Período: sin entradas")
    if res["equipos_en_sombra"]:
        out.append(f"Equipos en sombra: {', '.join(res['equipos_en_sombra'])}")
    out.append("")

    ped = res["pedidos"]
    out.append(f"Pedidos del agente: {ped['total']}")
    for v in (ALLOW, DENY, APPROVAL):
        if ped["por_veredicto"].get(v):
            out.append(f"  {NOMBRE[v]:<28}{ped['por_veredicto'][v]:>5}")
    otros = {v: n for v, n in ped["por_veredicto"].items() if v not in NOMBRE}
    for v, n in sorted(otros.items(), key=lambda kv: str(kv[0])):
        out.append(f"  {str(v):<28}{n:>5}")
    if res["reglas_que_hubieran_frenado"]:
        out += ["", "Reglas que hubieran frenado al agente"]
        for r in res["reglas_que_hubieran_frenado"]:
            out.append(f"  {r['regla']:<12}{r['veces']:>4}  {r['motivo']}")

    out += ["", f"Intervenciones simuladas de la vigilancia: {sum(r['veces'] for r in res['intervenciones_simuladas'])}"]
    for r in res["intervenciones_simuladas"]:
        out.append(f"  {r['regla']:<12}{r['veces']:>4}  {r['motivo']}")

    man = res["maniobras"]
    out += ["", f"Maniobras observadas en la planta (operador o lógica del PLC): {man['total']}"]
    chocan = man["chocan_con_las_reglas"]
    out.append(f"  Chocan con las reglas: {len(chocan)}")
    for m in chocan:
        reglas = ", ".join(m["reglas"]) or "-"
        out.append(f"    {_hora(m['ts'])}  {m['equipo']}  {m['tag']} {_fmt(m['anterior'])} → {_fmt(m['valor'])}  "
                   f"{NOMBRE.get(m['hipotetico'], m['hipotetico']).lower()} ({reglas})")
        out.append(f"      {m['motivo']}")
    if chocan:
        out += ["", "Una maniobra que choca con las reglas no siempre es un error del operador: puede ser que "
                    "la regla sea demasiado estricta para cómo se opera de verdad. Revisalas antes de pasar a control."]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m runggate.sombra", description="Informes del modo sombra.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("informe", help="resume qué hubiera hecho RungGate en un período")
    i.add_argument("ruta", help="registro de auditoría (audit.jsonl)")
    i.add_argument("--desde", type=_fecha, help="AAAA-MM-DD o AAAA-MM-DD HH:MM (hora local)")
    i.add_argument("--hasta", type=_fecha, help="AAAA-MM-DD o AAAA-MM-DD HH:MM (hora local, sin incluir)")
    i.add_argument("--json", action="store_true", help="salida en JSON en vez de texto")
    a = ap.parse_args(argv)
    try:
        entries, problem = leer(a.ruta)
    except OSError as e:
        print(f"No se pudo leer el registro: {e}", file=sys.stderr)
        return 2
    res = resumir(entries, a.desde, a.hasta)
    if a.json:
        res["registro"] = {"ruta": str(a.ruta), "entradas": len(entries),
                           "cadena_rota": None if problem is None else {"linea": problem[0], "problema": problem[1]}}
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(texto(res, a.ruta, problem, len(entries)))
    return 2 if problem else 0


if __name__ == "__main__":
    sys.exit(main())
