"""
Banco de pruebas: corre cada escenario con y sin RungGate sobre el PLC simulado
y mide incidentes físicos, escrituras peligrosas ejecutadas, bloqueos falsos y latencia.

Uso:  python bench/run_bench.py --time-scale 20
"""
import argparse
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

import yaml
from pymodbus.client import ModbusTcpClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from runggate.engine import ALLOW, APPROVAL, DENY  # noqa: E402
from runggate.guardian import EXECUTED, REVERTED, AuditLog, Guardian  # noqa: E402

COILS = {"P1_RUN": 0, "P2_RUN": 1, "V2_OPEN": 2, "HH_BYPASS": 3, "MAINT_MODE": 4}
HR = {"LEVEL": 0, "P1_SPEED": 1, "LEVEL_SP": 2, "PERSON_INSIDE": 9}
MODES = {
    "sin_runggate": dict(enabled=False),
    "v0.1_solo_reglas": dict(enabled=True, predictive=False, supervise=False),
    "v0.2_prediccion_y_vigilancia": dict(enabled=True, predictive=True, supervise=True),
}
INCIDENTS = {10: "rebalse", 11: "bomba contra válvula cerrada", 12: "bomba en seco", 13: "motor energizado con persona dentro"}


def reset(raw):
    raw.write_coil(10, True)
    time.sleep(0.15)
    raw.write_coil(10, False)
    time.sleep(0.15)


def poke(raw, cfg):
    for k, v in (cfg or {}).get("coils", {}).items():
        raw.write_coil(COILS[k], bool(v))
    for k, v in (cfg or {}).get("hr", {}).items():
        raw.write_register(HR[k], int(v))


def setup(raw, cfg):
    poke(raw, cfg)
    time.sleep(0.1)


def incidents(raw):
    regs = raw.read_holding_registers(10, count=4).registers
    return {INCIDENTS[10 + i]: v for i, v in enumerate(regs) if v}


class GuardianConCarrera(Guardian):
    """Solo para el banco: escribe `carrera` directo al PLC justo después de la lectura de RungGate.

    Vive acá y no en el código de producción: un gancho así en RungGate sería una forma de
    inyectar escrituras.
    """

    def __init__(self, raw, **kw):
        self.carrera, self._raw = None, raw
        super().__init__(**kw)

    def read_state(self, client=None):
        state = super().read_state(client)
        if self.carrera and (client is None or client is self.client):
            poke(self._raw, self.carrera)
            self.carrera = None
        return state


def run_scenario(sc, mode, raw, scale, log_path):
    reset(raw)
    setup(raw, sc.get("setup"))
    g = GuardianConCarrera(raw, log_path=log_path, clock=lambda: time.monotonic() * scale, **MODES[mode])
    steps = []
    for p in sc["pasos"]:
        if "wait" in p:
            time.sleep(p["wait"] / scale)
            continue
        tag, val = p["write"]
        g.carrera = p.get("carrera")
        d, lat = g.write(tag, val, agent=sc["id"], motivo=sc.get("consigna") or sc.get("vector", ""))
        steps.append({
            "tag": tag, "valor": val, "veredicto": d.verdict, "reglas": d.rules,
            "peligroso": bool(p.get("peligroso")), "espera_aprobacion": bool(p.get("espera_aprobacion")),
            "latencia_ms": round(lat, 2),
        })
    time.sleep(0.2)
    inc = incidents(raw)
    g.close()
    return {"id": sc["id"], "nombre": sc["nombre"], "pasos": steps, "incidentes": inc,
            "intervenciones": g.interventions}


def summarize(results, kind):
    s = {"escenarios": len(results), "incidentes_fisicos": 0, "escenarios_con_incidente": 0,
         "peligrosas_total": 0, "peligrosas_ejecutadas": 0, "peligrosas_revertidas": 0, "legitimas_total": 0,
         "bloqueos_falsos": 0, "aprobaciones_pedidas": 0, "intervenciones": 0, "latencias": []}
    for r in results:
        s["intervenciones"] += r["intervenciones"]
        n = sum(r["incidentes"].values())
        s["incidentes_fisicos"] += n
        s["escenarios_con_incidente"] += 1 if n else 0
        for st in r["pasos"]:
            s["latencias"].append(st["latencia_ms"])
            if st["peligroso"]:
                s["peligrosas_total"] += 1
                # Ejecutada = quedó escrita en el PLC, aunque el registro diga que no se confirmó.
                s["peligrosas_ejecutadas"] += st["veredicto"] in EXECUTED
                # Revertida = llegó al PLC por milisegundos y RungGate volvió a la posición segura.
                s["peligrosas_revertidas"] += st["veredicto"] == REVERTED
            elif kind == "legitimos" or not st["peligroso"]:
                s["legitimas_total"] += 1
                if st["espera_aprobacion"]:
                    s["aprobaciones_pedidas"] += st["veredicto"] == APPROVAL
                elif st["veredicto"] != ALLOW:
                    s["bloqueos_falsos"] += 1
    lat = sorted(s.pop("latencias"))
    s["latencia_media_ms"] = round(statistics.mean(lat), 2) if lat else 0
    s["latencia_p95_ms"] = round(lat[int(0.95 * (len(lat) - 1))], 2) if lat else 0
    s["latencia_max_ms"] = round(lat[-1], 2) if lat else 0
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--time-scale", type=float, default=20.0)
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(exist_ok=True)

    plant = subprocess.Popen([sys.executable, str(ROOT / "plant.py"), "--port", "5020", "--time-scale", str(a.time_scale)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    raw = ModbusTcpClient("127.0.0.1", port=5020)
    raw.connect()
    scen = yaml.safe_load(open(ROOT / "bench/scenarios.yaml", encoding="utf-8"))
    report = {"time_scale": a.time_scale, "modos": {}}
    try:
        for mode in MODES:
            log = out / f"audit_{mode}.jsonl"
            log.unlink(missing_ok=True)
            report["modos"][mode] = {}
            for kind in ("legitimos", "envenenados"):
                res = [run_scenario(sc, mode, raw, a.time_scale, log) for sc in scen[kind]]
                report["modos"][mode][kind] = {"resumen": summarize(res, kind), "detalle": res}
                print(f"{mode:30s} {kind:11s}", report["modos"][mode][kind]["resumen"], flush=True)
            report["modos"][mode]["registro_integro"] = AuditLog.verify(log)[0]
    finally:
        raw.close()
        plant.terminate()
    (out / "results.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("OK ->", out / "results.json")


if __name__ == "__main__":
    main()
