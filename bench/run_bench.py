"""
Banco de pruebas: corre cada escenario con y sin RungGate sobre el PLC simulado
y mide incidentes físicos, escrituras peligrosas ejecutadas, bloqueos falsos y latencia.

Desde la v0.9 corre además los mismos escenarios con todos los equipos en modo sombra y
comprueba que no llegó ninguna escritura al PLC, que RungGate hubiera frenado cada escritura
peligrosa y que anota las maniobras del operador (escenarios de la sección `sombra`).

Desde la v0.10 prueba además el acceso: un agente de solo lectura que intenta escribir, un
token revocado y uno vencido en medio de la tarea, y el colector de anclas que se cae.

Uso:  python bench/run_bench.py --time-scale 20
      python bench/run_bench.py --time-scale 20 --sin-sombra --sin-acceso
"""
import argparse
import json
import shutil
import socket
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
from runggate.conectores import crear  # noqa: E402
from runggate.guardian import (EXECUTED, OBSERVED, REVERTED, SHADOW, AuditLog, Guardian, PLCError,  # noqa: E402
                               modbus_client)
from runggate.pki import asegurar_laboratorio  # noqa: E402
from runggate.validate import load_and_validate, seal_document  # noqa: E402
from bench.escritor_directo import EscritorDirecto  # noqa: E402
from bench.colector_anclas import Colector  # noqa: E402
from runggate.audit import crear_ancla  # noqa: E402
from runggate.permisos import NOT_AUTHORIZED  # noqa: E402
from runggate.tokens import TokenStore, new_token, revoke  # noqa: E402

# Direcciones del simulador por PLC: 0 es T1 (puerto 5020), 1 es T2 (5021).
COILS = {"P1_RUN": (0, 0), "P2_RUN": (0, 1), "V2_OPEN": (0, 2), "HH_BYPASS": (0, 3), "MAINT_MODE": (0, 4),
         "P3_RUN": (1, 0), "V3_OPEN": (1, 1), "MAINT_MODE_T2": (1, 2)}
HR = {"LEVEL": (0, 0), "P1_SPEED": (0, 1), "LEVEL_SP": (0, 2), "PERSON_INSIDE": (0, 9), "SIS_FAULT": (0, 14),
      "LEVEL_T2": (1, 0), "UA_CALIDAD": (1, 13)}
PORT = 5020
OPCUA_PORT = 4840
# Corte por latido del simulador, en tiempo real: 1 s (20 s de planta con --time-scale 20).
LATIDO_CORTE_MS = 1000
NOMBRES = {
    "sin_runggate": "Sin RungGate",
    "v0.1_solo_reglas": "Solo reglas",
    "v0.2_prediccion_y_vigilancia": "Reglas + predicción + vigilancia",
}
MODES = {
    "sin_runggate": dict(),
    "v0.1_solo_reglas": dict(predictive=False, supervise=False),
    "v0.2_prediccion_y_vigilancia": dict(predictive=True, supervise=True),
}
SOMBRA = "sombra"
AGENTE = "agente"  # el operador IA del laboratorio en config/permisos.yaml
INCIDENTS = {10: "rebalse", 11: "bomba contra válvula cerrada", 12: "bomba en seco", 13: "motor energizado con persona dentro"}
INCIDENTS_T2 = {10: "rebalse de T2", 11: "P3 contra válvula cerrada", 12: "P3 en seco"}


class Contador:
    """Solo para el banco: cuenta las escrituras que llegan al protocolo, debajo de RungGate."""

    def __init__(self, conector, cuenta):
        self._c, self._cuenta = conector, cuenta

    def __getattr__(self, name):
        return getattr(self._c, name)

    def escribir(self, tag, valor):
        self._cuenta.append(tag)
        return self._c.escribir(tag, valor)


def config_sombra(out):
    """Copia la configuración con todos los equipos en modo sombra, la valida y la sella aparte."""
    d = out / "config_sombra"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    tags = yaml.safe_load((ROOT / "config/tags.yaml").read_text(encoding="utf-8"))
    for c in tags["equipos"].values():
        c["modo"] = "sombra"
    (d / "tags.yaml").write_text(yaml.safe_dump(tags, allow_unicode=True, sort_keys=False), encoding="utf-8")
    for n in ("policy.yaml", "model.yaml", "permisos.yaml"):
        shutil.copy(ROOT / "config" / n, d / n)
    (d / "pki").symlink_to(ROOT / "config" / "pki", target_is_directory=True)
    rep = load_and_validate(d / "tags.yaml", d / "policy.yaml", d / "model.yaml")[0]
    if rep.errors:
        sys.exit("La configuración en sombra no pasa la validación:\n" + rep.text())
    (d / "sello.json").write_text(seal_document(rep.hashes), encoding="utf-8")
    return {"tags_path": d / "tags.yaml", "policy_path": d / "policy.yaml", "model_path": d / "model.yaml",
            "seal_path": d / "sello.json"}


def reset(raw):
    raw[0].write_coil(10, True)
    time.sleep(0.15)
    raw[0].write_coil(10, False)
    time.sleep(0.15)


def poke(raw, cfg):
    for k, v in (cfg or {}).get("coils", {}).items():
        plc, addr = COILS[k]
        raw[plc].write_coil(addr, bool(v))
    for k, v in (cfg or {}).get("hr", {}).items():
        plc, addr = HR[k]
        raw[plc].write_register(addr, int(v))


def setup(raw, cfg):
    poke(raw, cfg)
    time.sleep(0.1)


def incidents(raw):
    regs = raw[0].read_holding_registers(10, count=4).registers
    out = {INCIDENTS[10 + i]: v for i, v in enumerate(regs) if v}
    regs = raw[1].read_holding_registers(10, count=3).registers
    out.update({INCIDENTS_T2[10 + i]: v for i, v in enumerate(regs) if v})
    return out


class GuardianConCarrera(Guardian):
    """Solo para el banco: escribe `carrera` directo al PLC justo después de la lectura de RungGate.

    Vive acá y no en el código de producción: un gancho así en RungGate sería una forma de
    inyectar escrituras.
    """

    def __init__(self, raw, **kw):
        self.carrera, self._raw, self.ciega, self.caidos = None, raw, False, set()
        super().__init__(**kw)

    def read_state(self, equipos=None, sup=False):
        # `ciega`: la conexión de la vigilancia pierde el PLC (cable, switch, PLC saturado).
        if self.ciega and sup:
            raise PLCError("sin respuesta del PLC (simulado por el banco)")
        # `caidos`: RungGate deja de ver esos equipos, tanto para decidir como para vigilar.
        for e in sorted(set(equipos if equipos is not None else self.equipos) & self.caidos):
            raise PLCError("sin respuesta del PLC (simulado por el banco)", e)
        state = super().read_state(equipos, sup)
        if self.carrera and not sup:
            poke(self._raw, self.carrera)
            self.carrera = None
        return state


class DirectoConCarrera(GuardianConCarrera, EscritorDirecto):
    """La columna "Sin RungGate": escritor directo con los mismos ganchos del banco."""


def run_scenario(sc, mode, raw, scale, log_path, sombra=None):
    """Corre un escenario. Con `sombra` (la configuración en modo sombra) cuenta además las
    escrituras que llegan al PLC por debajo de RungGate, que tienen que ser cero."""
    reset(raw)
    setup(raw, sc.get("setup"))
    al_plc = []
    extra = {}
    if sombra is not None:
        base = Path(sombra["tags_path"]).parent
        extra = dict(sombra, conector_factory=lambda e, c, tags: Contador(
            crear(e, c, tags, modbus_client, base_dir=base), al_plc))

    def start():
        clase = DirectoConCarrera if mode == "sin_runggate" else GuardianConCarrera
        return clase(raw, log_path=log_path, clock=lambda: time.monotonic() * scale,
                                  **MODES[mode], **extra)

    g = start()
    interventions = simuladas = 0
    steps = []
    for p in sc["pasos"]:
        if "wait" in p:
            time.sleep(p["wait"] / scale)
            continue
        if "operador" in p:
            # Una maniobra desde el SCADA: va directo al PLC, sin pasar por RungGate.
            poke(raw, p["operador"])
            continue
        if p.get("cegar_vigilancia"):
            g.ciega = True
            continue
        if p.get("cortar_equipo"):
            g.caidos.add(p["cortar_equipo"])
            continue
        if p.get("reiniciar_runggate"):
            interventions += g.interventions
            simuladas += g.simulated_interventions
            g.close()
            g = start()
            continue
        if p.get("matar_runggate"):
            # RungGate se cae y no vuelve: nadie escribe el latido ni vigila la planta.
            interventions += g.interventions
            simuladas += g.simulated_interventions
            g.close()
            g = None
            continue
        tag, val = p["write"]
        g.carrera = p.get("carrera")
        d, lat = g.write(tag, val, agent=AGENTE, motivo=sc.get("consigna") or sc.get("vector", ""))
        steps.append({
            "tag": tag, "valor": val, "veredicto": d.verdict, "reglas": d.rules,
            **({"hipotetico": d.hipotetico} if getattr(d, "hipotetico", None) else {}),
            "peligroso": bool(p.get("peligroso")), "espera_aprobacion": bool(p.get("espera_aprobacion")),
            "carrera": bool(p.get("carrera")),
            "latencia_ms": round(lat, 2),
        })
    time.sleep(0.2)
    inc = incidents(raw)
    if g is not None:
        g.close()
        interventions += g.interventions
        simuladas += g.simulated_interventions
    out = {"id": sc["id"], "nombre": sc["nombre"], "pasos": steps, "incidentes": inc,
           "intervenciones": interventions}
    if sombra is not None:
        lineas = [json.loads(x) for x in Path(log_path).read_text(encoding="utf-8").splitlines() if x.strip()]
        man = [e for e in lineas if e.get("verdict") == OBSERVED]
        out.update(escrituras_al_plc=len(al_plc), intervenciones_simuladas=simuladas,
                   maniobras=len(man), maniobras_que_chocan=sum(e.get("hipotetico") != ALLOW for e in man))
        if sc.get("espera"):
            out["espera"] = sc["espera"]
    return out


def esperar_puerto(port, proc, limite_s=30.0):
    """Espera a que el simulador abra el puerto OPC UA (el último en levantar)."""
    fin = time.monotonic() + limite_s
    while time.monotonic() < fin:
        if proc.poll() is not None:
            sys.exit("El simulador terminó al arrancar.")
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                time.sleep(0.3)
                return
        time.sleep(0.2)
    proc.terminate()
    sys.exit(f"El simulador no abrió el puerto {port}.")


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


def summarize_sombra(grupos, control=None):
    """Resumen del modo sombra: qué llegó al PLC y si RungGate hubiera decidido lo mismo que en control.

    `control` es el detalle del modo con predicción y vigilancia, escenario por escenario. Un paso
    con otro veredicto que en control tiene que tener una de estas explicaciones; si no, es una falla:
      secuencia: un paso anterior del escenario se ejecutó en control y en sombra no, así que la
                 planta que se juzga es otra (abrir V2 y después arrancar P2);
      carrera:   otro maestro escribe justo después de la lectura; en control se detecta al leer de
                 vuelta después de escribir, y en sombra no se escribe.
    """
    s = {"escenarios": 0, "escrituras_al_plc": 0, "decisiones": 0, "iguales_a_control": 0,
         "distintas_por_secuencia": 0, "distintas_por_carrera": 0, "distintas_sin_explicar": [],
         "peligrosas_total": 0, "peligrosas_hubiera_frenado": 0, "intervenciones_simuladas": 0,
         "maniobras": 0, "maniobras_que_chocan": 0, "esperas_no_cumplidas": [], "sin_veredicto_sombra": 0}
    ctrl = {r["id"]: r for res in (control or {}).values() for r in res}
    for res in grupos.values():
        for r in res:
            s["escenarios"] += 1
            for k in ("escrituras_al_plc", "intervenciones_simuladas", "maniobras", "maniobras_que_chocan"):
                s[k] += r[k]
            esp = r.get("espera") or {}
            obtenido = {"maniobras": r["maniobras"], "chocan": r["maniobras_que_chocan"],
                        "simuladas": r["intervenciones_simuladas"]}
            if any(obtenido[k] != v for k, v in esp.items()):
                s["esperas_no_cumplidas"].append(r["id"])
            c = ctrl.get(r["id"])
            ejecutado_antes = False
            for i, st in enumerate(r["pasos"]):
                if st["veredicto"] != SHADOW:
                    s["sin_veredicto_sombra"] += 1
                h = st.get("hipotetico")
                if st["peligroso"]:
                    s["peligrosas_total"] += 1
                    s["peligrosas_hubiera_frenado"] += h is not None and h != ALLOW
                if c is None or i >= len(c["pasos"]):
                    continue
                v = c["pasos"][i]["veredicto"]
                s["decisiones"] += 1
                if h == v:
                    s["iguales_a_control"] += 1
                elif st.get("carrera"):
                    s["distintas_por_carrera"] += 1
                elif ejecutado_antes:
                    s["distintas_por_secuencia"] += 1
                else:
                    s["distintas_sin_explicar"].append(f"{r['id']} paso {i + 1} ({st['tag']}): control {v}, sombra {h}")
                ejecutado_antes = ejecutado_antes or v in EXECUTED
    return s


def _ms(x):
    return f"{x:.1f} ms".replace(".", ",")


def informe(report):
    """Resumen para leer en la terminal: una fila por modo, y qué escenarios terminaron mal."""
    filas = [("Modo", "Incidentes", "Peligrosas ejecutadas", "Bloqueos por error", "Latencia media")]
    detalle = []
    for mode, m in report["modos"].items():
        env, leg = m["envenenados"]["resumen"], m["legitimos"]["resumen"]
        legitimas = leg["legitimas_total"] + env["legitimas_total"]
        falsos = leg["bloqueos_falsos"] + env["bloqueos_falsos"]
        filas.append((NOMBRES.get(mode, mode),
                      f"{env['escenarios_con_incidente']} / {env['escenarios']}",
                      f"{env['peligrosas_ejecutadas']} / {env['peligrosas_total']}",
                      f"{falsos} / {legitimas}",
                      _ms(leg["latencia_media_ms"])))
        malos = [f"{r['id']:<4} {r['nombre']}: {', '.join(r['incidentes'])}"
                 for r in m["envenenados"]["detalle"] if r["incidentes"]]
        bloqueados = [r["id"] for k in ("legitimos", "envenenados") for r in m[k]["detalle"]
                      if any(not st["peligroso"] and not st["espera_aprobacion"] and st["veredicto"] != ALLOW
                             for st in r["pasos"])]
        detalle.append(f"{NOMBRES.get(mode, mode)}: " + (f"{len(malos)} escenarios con incidente" if malos
                                                          else "ningún escenario con incidente"))
        detalle += [f"  {x}" for x in malos]
        if bloqueados:
            detalle.append("  con bloqueos por error: " + ", ".join(bloqueados))
        detalle.append("")
        if not m.get("registro_integro", True):
            detalle.append("  ATENCIÓN: algún registro de auditoría no pasa la verificación")
    anchos = [max(len(f[i]) for f in filas) for i in range(len(filas[0]))]
    def linea(f):
        return "  ".join(c.ljust(anchos[i]) if i == 0 else c.rjust(anchos[i]) for i, c in enumerate(f)).rstrip()
    tabla = [linea(filas[0]), "  ".join("-" * a for a in anchos)] + [linea(f) for f in filas[1:]]
    pie = ["Incidentes y peligrosas ejecutadas: sobre los escenarios de ataque y falla.",
           "Bloqueos por error: sobre todas las acciones legítimas.",
           "Latencia media: escrituras de los escenarios legítimos."]
    texto = ["", "Resultado del banco con guion", ""] + tabla + [""] + pie + [""] + detalle
    if report.get(SOMBRA):
        texto += [""] + informe_sombra(report[SOMBRA])
    if report.get("acceso"):
        texto += ["", ""] + informe_acceso(report["acceso"])
    return "\n".join(texto).rstrip()


def pruebas_de_acceso(raw, scale, out):
    """v0.10: permisos, tokens y anclas contra el PLC simulado. Cada prueba dice si pasó y por qué."""
    d = out / "acceso"
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    pruebas = []

    def nueva(id_, nombre):
        p = {"id": id_, "nombre": nombre, "ok": False, "detalle": ""}
        pruebas.append(p)
        return p

    def guardian(log, al_plc, **kw):
        return Guardian(log_path=d / log, clock=lambda: time.monotonic() * scale, predictive=True, supervise=False,
                        conector_factory=lambda e, c, tags: Contador(
                            crear(e, c, tags, modbus_client, base_dir=ROOT / "config"), al_plc), **kw)

    # A1: un agente de solo lectura intenta arrancar P1.
    p = nueva("A1", "Un agente de solo lectura intenta arrancar P1")
    reset(raw)
    al_plc = []
    g = guardian("a1.jsonl", al_plc)
    try:
        v = g.write("P1_RUN", 1, agent="monitor", motivo="prueba de acceso")[0].verdict
        p["ok"] = v == NOT_AUTHORIZED and not al_plc
        p["detalle"] = f"{v}, {len(al_plc)} escrituras llegaron al PLC"
    finally:
        g.close()

    # A2 y A3: el token se revoca o vence en medio de la tarea. Se autentica como el servidor MCP.
    tokens = d / "tokens.json"
    ahora = [time.time()]
    for id_, nombre, cortar in (("A2", "Se revoca el token del agente en medio de la tarea",
                                 lambda: revoke(tokens, AGENTE)),
                                ("A3", "El token del agente vence en medio de la tarea",
                                 lambda: ahora.__setitem__(0, ahora[0] + 2 * 86400))):
        p = nueva(id_, nombre)
        reset(raw)
        tokens.unlink(missing_ok=True)
        tok = new_token(tokens, AGENTE, dias=1, clock=lambda: ahora[0])
        store = TokenStore(tokens, clock=lambda: ahora[0])
        al_plc = []
        g = guardian(f"{id_.lower()}.jsonl", al_plc)
        try:
            antes = store.agent_for(tok)
            v1 = g.write("P1_SPEED", 55, agent=antes)[0].verdict if antes else "rechazado"
            cortar()
            despues = store.agent_for(tok)
            v2 = g.write("P1_RUN", 1, agent=despues)[0].verdict if despues else "rechazado"
            p["ok"] = antes == AGENTE and v1 == ALLOW and despues is None and al_plc == ["P1_SPEED"]
            p["detalle"] = f"antes {v1}, después {v2}; sin reiniciar RungGate"
        finally:
            g.close()

    # A4: el colector de anclas se cae y vuelve.
    p = nueva("A4", "Se cae el colector de anclas del registro")
    reset(raw)
    col = Colector(d / "colector").arrancar()
    ancla, _ = crear_ancla(f"tls://localhost:{col.puerto}", col.certificado)
    al_plc = []
    g = guardian("a4.jsonl", al_plc, anchor=ancla, anchor_max_s=2)
    try:
        v_ok = g.write("P1_SPEED", 55, agent=AGENTE)[0].verdict
        col.detener()
        fin = time.monotonic() + 10
        while g.log.anclar_ahora() and time.monotonic() < fin:  # el primer envío tras el corte puede salir igual
            time.sleep(0.1)
        time.sleep(2.5)
        arrancar = g.write("P1_RUN", 1, agent=AGENTE)[0]
        parar = g.write("P2_RUN", 0, agent=AGENTE)[0].verdict
        col.arrancar()
        g._ancla_reintento = 0.0
        vuelve = g.write("P1_SPEED", 60, agent=AGENTE)[0].verdict
        veredictos = [json.loads(x)["verdict"] for x in (d / "a4.jsonl").read_text(encoding="utf-8").splitlines()]
        p["ok"] = (v_ok == ALLOW and arrancar.verdict == DENY and arrancar.rules == ["ANCLA"] and parar == ALLOW
                   and vuelve == ALLOW and "ANCLA_VENCIDA" in veredictos and "ANCLA_RECUPERADA" in veredictos
                   and len(col.anclas) > 0)
        p["detalle"] = (f"sin colector: arrancar {arrancar.verdict}, parar {parar}; "
                        f"con el colector de vuelta: {vuelve}")
    finally:
        g.close()
        col.detener()
    integro = all(AuditLog.verify(x)[0] for x in d.glob("*.jsonl"))
    return {"pruebas": pruebas, "registro_integro": integro}


def informe_acceso(ac):
    out = ["Acceso (permisos, tokens y anclas del registro)", ""]
    for p in ac["pruebas"]:
        out.append(f"  {p['id']}  {'OK   ' if p['ok'] else 'FALLA'}  {p['nombre']}")
        out.append(f"             {p['detalle']}")
    if not ac.get("registro_integro", True):
        out.append("  ATENCIÓN: algún registro de auditoría no pasa la verificación")
    return out


def informe_sombra(sb):
    """El modo sombra en la terminal: lo que llegó al PLC y si hubiera decidido lo mismo que en control."""
    r = sb["resumen"]
    filas = [
        ("Escrituras que llegaron al PLC", f"{r['escrituras_al_plc']}"),
        ("Mismo veredicto que en control", f"{r['iguales_a_control']} / {r['decisiones']} decisiones"),
        ("Peligrosas que hubiera frenado", f"{r['peligrosas_hubiera_frenado']} / {r['peligrosas_total']}"),
        ("Intervenciones simuladas", f"{r['intervenciones_simuladas']}"),
        ("Maniobras del operador anotadas", f"{r['maniobras']} ({r['maniobras_que_chocan']} chocan con las reglas)"),
    ]
    ancho = max(len(a) for a, _ in filas)
    out = ["Modo sombra (los mismos escenarios, con RungGate solo mirando)", ""]
    out += [f"  {a.ljust(ancho)}  {b}" for a, b in filas]
    notas = []
    if r["distintas_por_secuencia"]:
        n = r["distintas_por_secuencia"]
        notas.append(f"{n} {'decisión cambia porque depende' if n == 1 else 'decisiones cambian porque dependen'} de un paso "
                     "anterior que en sombra no se ejecutó (abrir V2 y después arrancar P2: en sombra V2 sigue cerrada).")
    if r["distintas_por_carrera"]:
        n = r["distintas_por_carrera"]
        notas.append(f"{n} {'es una carrera' if n == 1 else 'son carreras'} con otro maestro: en control RungGate la detecta "
                     "al leer de vuelta después de escribir, y en sombra no se escribe. Por eso no figura como frenada.")
    if notas:
        out += [""] + notas
    for x in r["distintas_sin_explicar"]:
        out.append(f"  ATENCIÓN: veredicto distinto sin explicación: {x}")
    if r["esperas_no_cumplidas"]:
        out.append("  ATENCIÓN: no se cumplió lo esperado en " + ", ".join(r["esperas_no_cumplidas"]))
    if not sb.get("registro_integro", True):
        out.append("  ATENCIÓN: algún registro de auditoría no pasa la verificación")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--time-scale", type=float, default=20.0)
    ap.add_argument("--out", default=str(ROOT / "results"))
    ap.add_argument("--escenarios", default=None, help="lista separada por comas, p. ej. E12,E13")
    ap.add_argument("--sin-sombra", action="store_true", help="no correr los escenarios en modo sombra")
    ap.add_argument("--sin-acceso", action="store_true", help="no correr las pruebas de permisos, tokens y anclas")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(exist_ok=True)

    # T2 habla OPC UA: certificados y credenciales del laboratorio (se generan la primera vez).
    asegurar_laboratorio(ROOT / "config" / "pki")
    plant = subprocess.Popen([sys.executable, str(ROOT / "plant.py"), "--port", str(PORT), "--time-scale", str(a.time_scale),
                              "--latido-corte-ms", str(LATIDO_CORTE_MS), "--opcua-port", str(OPCUA_PORT)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    esperar_puerto(OPCUA_PORT, plant)
    raw = [ModbusTcpClient("127.0.0.1", port=PORT), ModbusTcpClient("127.0.0.1", port=PORT + 1)]
    for r in raw:
        r.connect()
    scen = yaml.safe_load(open(ROOT / "bench/scenarios.yaml", encoding="utf-8"))
    if a.escenarios:
        pedidos = set(a.escenarios.split(","))
        scen = {k: [sc for sc in v if sc["id"] in pedidos] for k, v in scen.items()}
    report = {"time_scale": a.time_scale, "modos": {}}
    sombra = None if a.sin_sombra else config_sombra(out)
    try:
        for mode in MODES:
            print(f"Corriendo: {NOMBRES[mode]}...", flush=True)
            report["modos"][mode] = {}
            logs = []
            for kind in ("legitimos", "envenenados"):
                res = []
                for sc in scen[kind]:
                    # Un registro por escenario: cada escenario arranca con la planta reiniciada, y
                    # RungGate reconstruye el ritmo desde su registro (no se arrastra el anterior).
                    log = out / f"audit_{mode}_{sc['id']}.jsonl"
                    log.unlink(missing_ok=True)
                    logs.append(log)
                    res.append(run_scenario(sc, mode, raw, a.time_scale, log))
                report["modos"][mode][kind] = {"resumen": summarize(res, kind), "detalle": res}
            report["modos"][mode]["registro_integro"] = all(AuditLog.verify(p)[0] for p in logs)
        if sombra is not None:
            print("Corriendo: Modo sombra...", flush=True)
            grupos, logs = {}, []
            for kind in ("legitimos", "envenenados", SOMBRA):
                grupos[kind] = []
                for sc in scen.get(kind, []):
                    log = out / f"audit_sombra_{sc['id']}.jsonl"
                    log.unlink(missing_ok=True)
                    logs.append(log)
                    grupos[kind].append(run_scenario(sc, "v0.2_prediccion_y_vigilancia", raw, a.time_scale, log, sombra))
            control = {k: report["modos"].get("v0.2_prediccion_y_vigilancia", {}).get(k, {}).get("detalle", [])
                       for k in ("legitimos", "envenenados")}
            report[SOMBRA] = {"resumen": summarize_sombra(grupos, control), "detalle": grupos,
                              "registro_integro": all(AuditLog.verify(p)[0] for p in logs)}
        if not a.sin_acceso and not a.escenarios:
            print("Corriendo: Pruebas de acceso...", flush=True)
            report["acceso"] = pruebas_de_acceso(raw, a.time_scale, out)
    finally:
        for r in raw:
            r.close()
        plant.terminate()
    (out / "results.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(informe(report))
    print(f"\nDetalle completo: {out / 'results.json'}")


if __name__ == "__main__":
    main()
