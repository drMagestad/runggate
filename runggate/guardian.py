"""
RungGate: lee el estado del PLC, consulta al motor de enclavamientos y, solo si
corresponde, escribe. Cada decisión queda en un registro JSONL encadenado por hash.

Entre leer el estado y escribir pasa tiempo, y en ese tiempo el PLC puede cambiar
(otro maestro Modbus, el HMI, la propia lógica del PLC). Para acotar esa ventana:
  1. el valor pedido se normaliza al que va a quedar en el registro y el motor decide
     sobre ese valor;
  2. si la lectura tiene más de `max_state_age_ms` (del equipo), o hubo una aprobación en el
     medio, se vuelve a leer y a decidir antes de escribir;
  3. se revisa la respuesta del PLC y se lee de vuelta: el registro dice lo que pasó,
     no lo que se intentó;
  4. si otro tag escribible cambió entre la lectura y la escritura, se re-evalúan las
     reglas; si la escritura ya no habría pasado, se vuelve a la posición segura que
     declara `lockout.allow` o, si el tag no tiene una, se registra una alerta.
La ventana no queda en cero: el cierre real es un permisivo en la lógica del PLC.

Desde la v0.7 puede haber varios equipos (PLC). Cada escritura lee solo los equipos de los
que depende (su equipo y los de los tags que miran sus reglas) y toma sus candados en orden
alfabético. La vigilancia va por equipo y, al completar un ciclo, escribe en cada equipo que
lo declare un contador de latido: si el contador se congela, el PLC para lo que el agente
pudo arrancar (ver plant.py).

Desde la v0.8 un equipo puede hablar OPC UA, y la política puede declarar el estado del SIS de
cada equipo (sección `sis:`). Si el SIS de un equipo no está sano, o no se puede leer, solo se
permiten las escrituras que llevan ese equipo a su estado seguro. Un equipo que el conector deja
inutilizable (certificado que no es el fijado, tipo de dato que no coincide) se registra como
EQUIPO_INUTILIZABLE y todo lo que dependa de él se bloquea, con el motivo a la vista.

Desde la v0.9 cada equipo puede estar en modo control (el de siempre) o en modo sombra. En
sombra, RungGate lee y decide igual, pero no escribe nada en ese equipo: ni lo que pide el
agente, ni las paradas de la vigilancia, ni el latido. El agente recibe SOMBRA con el veredicto
que hubiera tenido; la vigilancia anota INTERVENCION_SIMULADA; y cada cambio que se ve en un tag
escribible (lo hizo el operador o la lógica del PLC, porque RungGate no fue) queda como
MANIOBRA_OBSERVADA con lo que RungGate hubiera dicho. `python -m runggate.sombra informe` lo resume.
"""
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .audit import AuditLog, ChainError, LogBusy  # noqa: F401  (se re-exportan)
from .conectores import PLCError, SoloLectura, crear
from .conectores.modbus import _eng, modbus_client  # noqa: F401  (se re-exportan)
from .engine import ALLOW, APPROVAL, DENY, Decision, InterlockEngine
from .equipos import ModeloAcotado, bloqueos, dependencias, dependencias_vigilancia, equipos_y_tags
from .permisos import NOT_AUTHORIZED, Permisos
from .validate import ERROR, config_digest, load_and_validate

ROOT = Path(__file__).resolve().parent.parent

# Resultados de una escritura además de los del motor (PERMITIDO, BLOQUEADO, REQUIERE_APROBACION).
WRITE_FAILED = "ESCRITURA_FALLIDA"       # el PLC rechazó la escritura: no se escribió
WRITE_UNCERTAIN = "ESCRITURA_INCIERTA"   # timeout o conexión caída: no se sabe si se escribió
NOT_CONFIRMED = "NO_CONFIRMADA"          # se escribió, pero el valor leído de vuelta es otro
REVERTED = "REVERTIDA"                   # otro escritor cambió el estado en la ventana: se volvió a la posición segura
WINDOW_ALERT = "ALERTA_VENTANA"          # igual que REVERTIDA, pero sin posición segura declarada o sin poder volver
# Resultados en los que la escritura llegó (o pudo llegar) al PLC y quedó escrita.
EXECUTED = {ALLOW, WRITE_UNCERTAIN, NOT_CONFIRMED, WINDOW_ALERT}
# Modo sombra (v0.9): no se escribió nada; el veredicto que hubiera tenido va en `hipotetico`.
SHADOW = "SOMBRA"
SIM_INTERVENTION = "INTERVENCION_SIMULADA"
OBSERVED = "MANIOBRA_OBSERVADA"
CONTROL, SOMBRA_MODO = "control", "sombra"

DEFAULT_MAX_STATE_AGE_MS = 250
MAX_MOTIVO_LEN = 500   # lo que escribe el agente entra al registro, pero acotado
MAX_TAG_LEN = 64
DEFAULT_TIMEOUT_S = 1.0
DEFAULT_SUPERVISE_STALE_MS = 1000
DEFAULT_ANCHOR_MAX_S = 60      # sin poder anclar el registro más que esto, el agente solo puede parar
ANCHOR_RETRY_S = 5             # entre reintentos de anclar mientras el colector no responde
LATIDO_MAX = 65536  # el contador de latido vuelve a 0 después de 65535


def _fmt(v):
    return str(v).lower() if isinstance(v, bool) else f"{v:g}" if isinstance(v, float) else str(v)


@dataclass
class Runtime:
    tags_cfg: dict
    rules: list
    supervise: list
    model: object
    lockout: dict
    hashes: dict
    config_hash: str
    model_cfg: dict = None
    sis: dict = None
    base_dir: Path = None
    permisos: dict = None


def load_runtime(tags_path=None, policy_path=None, model_path=None, seal_path=None, permisos_path=None):
    """Carga la configuración validada y sellada. Si no pasa la validación o el sello, lanza PolicyError."""
    report, tags_cfg, policy, model_cfg = load_and_validate(tags_path, policy_path, model_path,
                                                            seal_path=seal_path, seal_level=ERROR,
                                                            permisos_path=permisos_path)
    if report.errors:
        raise PolicyError("La configuración no pasó la validación o el sello; RungGate no arranca.\n" + report.text(), report)
    model = ModeloAcotado(model_cfg) if model_cfg is not None else None
    return Runtime(tags_cfg, policy["rules"], policy.get("supervise", []), model, policy.get("lockout") or {},
                   report.hashes, config_digest(report.hashes), model_cfg, policy.get("sis") or {},
                   Path(tags_path or ROOT / "config/tags.yaml").resolve().parent, report.permisos)


def load_config(tags_path=None, policy_path=None, model_path=None, full=False, seal_path=None):
    """Carga la configuración validada y sellada. Si no pasa, lanza PolicyError."""
    rt = load_runtime(tags_path, policy_path, model_path, seal_path)
    if not full:
        return rt.tags_cfg, rt.rules
    return rt.tags_cfg, rt.rules, rt.supervise, rt.model


class PolicyError(RuntimeError):
    """La política no pasó la validación: RungGate no arranca (fail-closed)."""

    def __init__(self, message, report=None):
        super().__init__(message)
        self.report = report


class _Candados:
    """Toma los candados de varios equipos, siempre en el mismo orden, para que no se trabe."""

    def __init__(self, locks, equipos):
        self._locks = [locks[e] for e in sorted(equipos)]

    def __enter__(self):
        for lk in self._locks:
            lk.acquire()

    def __exit__(self, *exc):
        for lk in reversed(self._locks):
            lk.release()


class Guardian:
    # Este Guardian siempre decide: no tiene modo apagado. El banco mide "sin RungGate" con un
    # escritor directo aparte (bench/escritor_directo.py), que no forma parte del paquete.
    PROTEGE = True

    def __init__(self, log_path=None, clock=time.monotonic, approver=None,
                 tags_path=None, policy_path=None, predictive=True, supervise=True, supervise_period=0.1,
                 client_factory=modbus_client, anchor=None, seal_path=None, model_path=None, conector_factory=None,
                 permisos_path=None, anchor_max_s=DEFAULT_ANCHOR_MAX_S):
        try:
            rt = load_runtime(tags_path, policy_path, model_path, seal_path=seal_path, permisos_path=permisos_path)
        except PolicyError as e:
            errors = e.report.errors if e.report else []
            log = AuditLog(log_path or ROOT / "audit.jsonl", anchor=anchor)
            try:
                log.append({
                    "ts": time.time(), "agent": "runggate/validacion", "verdict": "POLITICA_INVALIDA",
                    "rules": sorted({f.code for f in errors}), "reasons": [f.line() for f in errors],
                    "runggate": self.PROTEGE,
                }, sync=True)
            finally:
                log.close()
            raise
        cfg, model, sup_rules = rt.tags_cfg, rt.model, rt.supervise
        self.equipos, self.tags = equipos_y_tags(cfg)
        self.model = model
        self.sup_rules = sup_rules
        self.engine = InterlockEngine(self.tags, rt.rules, model=model, predictive=predictive)
        self.engine._check_rules()
        # El registro se abre antes que el PLC: si está roto u ocupado, no se llega a conectar.
        self.log = AuditLog(log_path or ROOT / "audit.jsonl", anchor=anchor)
        self.config_hash = rt.config_hash
        self.log_failures = 0
        # Si ni siquiera se puede registrar el arranque, no se arranca.
        self.log.append({"ts": time.time(), "agent": "runggate", "verdict": "ARRANQUE", "rules": [],
                         "reasons": ["RungGate arranca con la configuración sellada."],
                         "config": rt.config_hash, "archivos": rt.hashes, "runggate": self.PROTEGE}, sync=True)
        # Posición segura de cada tag: la que el bloqueo de mantenimiento de su equipo permite (des-energizar).
        lks = bloqueos(rt.lockout, self.tags)
        self.safe_positions = {t: v for lk in lks for t, v in lk["allow"].items()}
        self.lockout_tags = {lk["tag"] for lk in lks}
        # Permisos por agente, y lo que `parar` deja escribir: la posición segura y poner el bloqueo.
        self.permisos = Permisos.desde(rt.permisos, self.tags)
        self.paradas = dict(self.safe_positions, **{t: True for t in self.lockout_tags})
        # Estado del SIS por equipo: qué tag dice que está sano y qué se permite si no lo está
        # (por defecto, lo que permite el bloqueo de mantenimiento de ese equipo).
        self.sis = {}
        for eq, c in sorted(rt.sis.items()):
            lk = next((x for x in lks if x["equipo"] == eq), None)
            permitido = dict(c.get("permitido") if c.get("permitido") is not None else (lk["allow"] if lk else {}))
            if lk:
                permitido.setdefault(lk["tag"], True)
            self.sis[eq] = {"sano": c["sano"], "motivo": c.get("motivo", ""), "permitido": permitido}
        self._sis_estado = {}
        self._sis_lock = threading.Lock()
        self._inutilizables = set()
        self.max_state_age_s = {e: c.get("max_state_age_ms", DEFAULT_MAX_STATE_AGE_MS) / 1000.0 for e, c in self.equipos.items()}
        self.supervise_stale_s = {e: c.get("supervise_stale_ms", DEFAULT_SUPERVISE_STALE_MS) / 1000.0
                                  for e, c in self.equipos.items()}
        # Modo de cada equipo. En sombra no se escribe nada, tampoco el latido.
        self.modos = {e: c.get("modo", CONTROL) for e, c in self.equipos.items()}
        self.en_sombra = {e for e, m in self.modos.items() if m == SOMBRA_MODO}
        self.latidos = {e: c["latido"]["tag"] for e, c in self.equipos.items()
                        if c.get("latido") and e not in self.en_sombra}
        self.simulated_interventions = 0
        self._simuladas = set()   # reglas de vigilancia con una intervención simulada en curso
        self._foto_sombra = {}    # último valor visto de cada tag escribible de un equipo en sombra
        if self.en_sombra:
            cuales = ", ".join(sorted(self.en_sombra))
            self.log.append({"ts": time.time(), "agent": "runggate", "verdict": "MODO_SOMBRA", "rules": [],
                             "equipos": sorted(self.en_sombra),
                             "reasons": [f"Equipos en modo sombra: {cuales}. RungGate lee y anota qué hubiera hecho, "
                                         "pero no escribe nada en ellos."], "runggate": self.PROTEGE}, sync=True)
        self.deps = dependencias(self.tags, rt.rules, rt.model_cfg, predictive=predictive)
        self.enabled = self.PROTEGE  # solo informativo
        self.clock = clock
        self._age_clock = time.monotonic  # antigüedad de una lectura: siempre tiempo real
        self.approver = approver or (lambda decision, motivo: False)  # sin humano: no se aprueba
        self.locks = {e: threading.Lock() for e in self.equipos}
        self._call = threading.local()  # por hilo: si la escritura en curso ya salió al PLC
        self.interventions = 0
        # Anclas del registro: si no se puede anclar por más de anchor_max_s, solo paradas.
        self.anchor_max_s = anchor_max_s
        self._ancla_estado = "ok"       # ok, fallando (envíos que no salen) o vencida (solo paradas)
        self._ancla_reintento = 0.0
        self._ancla_lock = threading.Lock()
        self._stop = threading.Event()
        self._watchdog = None
        self._beat = {}        # equipo -> último ciclo completo de la vigilancia (reloj real)
        self._blind = {}       # equipo -> True/False (ciega o viendo); sin entrada: todavía no hubo ciclo
        self.heartbeat_failures = 0
        self._restore_rate_history(self.log.entries_at_open())
        self._base_dir = rt.base_dir
        self._conector_factory = conector_factory
        self.conn = self._conectores(client_factory)
        for e, c in sorted(self.conn.items()):
            if not c.conectar():
                if self._inutilizable(e, c):
                    continue
                # Se arranca igual: sin lectura no se escribe nada, y el cliente reintenta en cada pedido.
                motivo = f" ({c.motivo})" if getattr(c, "motivo", None) else ""
                self._log_safe(self._equipo_entry({"ts": time.time(), "agent": "runggate", "verdict": "PLC_SIN_CONEXION",
                                "rules": ["PLC"], "reasons": ["El PLC no respondió al arrancar: toda escritura queda "
                                                              f"bloqueada hasta que conteste.{motivo}"[:MAX_MOTIVO_LEN]],
                                "runggate": self.PROTEGE}, e))
        self.supervising = bool(self.PROTEGE and supervise and model is not None and sup_rules)
        if self.supervising:
            self.sup_deps = dependencias_vigilancia(self.tags, sup_rules, rt.model_cfg)
            self._sup_conn = self._conectores(client_factory)
            for e, c in sorted(self._sup_conn.items()):
                if not c.conectar():
                    self._inutilizable(e, c)
            self._supervise_once()  # el primer latido antes de aceptar escrituras
            self._watchdog = threading.Thread(target=self._supervise, args=(supervise_period,), daemon=True)
            self._watchdog.start()

    # ---- historial de ritmo ----
    def _restore_rate_history(self, entries):
        """Reconstruye el historial de ritmo desde el registro, para que reiniciar no lo borre.

        Toma las escrituras que llegaron al PLC dentro de la ventana de ritmo de cada tag. El
        registro guarda hora de pared; al motor se le pasa la edad de cada escritura. Una
        entrada con hora futura (reloj atrasado) se toma como recién hecha: ante la duda, cuenta.
        Con un reloj acelerado (banco) la edad queda subestimada, que también es el lado seguro.
        """
        now_wall, now = time.time(), self.clock()
        restored = 0
        for e in entries:
            if e.get("fase") == "intento" or e.get("runggate") is not True:
                continue
            if str(e.get("agent", "")).startswith("runggate/") or e.get("verdict") not in EXECUTED | {REVERTED}:
                continue
            tag = e.get("tag")
            meta = self.tags.get(tag) if isinstance(tag, str) else None
            keep = self.engine.rate_window(tag) if meta and meta["tipo"] != "bool" else None
            state = e.get("state") or {}
            if keep is None or tag not in state:
                continue
            try:
                age = max(0.0, now_wall - float(e["ts"]))
                if age > keep:
                    continue
                self.engine.record(tag, float(state[tag]), float(e.get("value_written", e.get("value"))), now - age)
            except (KeyError, TypeError, ValueError):
                continue
            restored += 1
        if restored:
            self._log_safe({"ts": time.time(), "agent": "runggate", "verdict": "RITMO_RESTAURADO",
                            "rules": ["RATE"], "reasons": [f"{restored} escrituras recientes recuperadas del registro."],
                            "runggate": True})

    # ---- vigilancia continua ----
    def _supervise(self, period):
        while not self._stop.wait(period):
            self._supervise_once()
            try:
                self._ancla_vencida()  # mantiene el ancla al día y anota si se pierde, aunque nadie escriba
            except Exception:
                pass

    def _supervise_once(self):
        """Un ciclo: leer, predecir y, si hace falta, parar. Renueva el latido de cada equipo que vio.

        Las reglas se agrupan por los equipos que necesitan; cada grupo toma sus candados, lee
        y actúa. Nada de lo que pase acá mata el hilo: un error deja ciego al equipo que falló
        (y lo registra una vez), y mientras está ciego, las escrituras que dependen de él solo
        pueden ir a la posición segura. Al final, cada equipo que se vio entero recibe su
        latido: si RungGate se cae o la vigilancia queda ciega, el contador se congela y el
        PLC actúa por su cuenta.
        """
        vistos, fallas, estados = set(), {}, {}
        grupos = {}
        for r in self.sup_rules:
            grupos.setdefault(self.sup_deps[r["id"]], []).append(r)
        # Los equipos sin reglas de vigilancia también se leen: su latido dice que RungGate los ve.
        for e in sorted(set(self.equipos) - {e for g in grupos for e in g}):
            grupos.setdefault(frozenset({e}), [])
        for eqs, reglas in sorted(grupos.items(), key=lambda kv: sorted(kv[0])):
            caidos = sorted(eqs & set(fallas))
            if caidos:
                # Sus reglas necesitan un equipo que no se pudo leer: los demás tampoco quedan vigilados.
                for eq in sorted(eqs - set(fallas)):
                    fallas[eq] = PLCError(f"la vigilancia de {eq} necesita {', '.join(caidos)}, que no se pudo leer", eq)
                continue
            try:
                with _Candados(self.locks, eqs):
                    state = self.read_state(eqs, sup=True)
                    for r in reglas:
                        self._supervise_rule(r, state)
            except Exception as e:
                culpables = [e.equipo] if isinstance(e, PLCError) and e.equipo in eqs else sorted(eqs)
                for eq in culpables:
                    fallas.setdefault(eq, e)
                continue
            vistos |= eqs
            estados.update(state)
        if self.en_sombra:
            self._maniobras(estados)
        now = self._age_clock()
        for eq in sorted(self.equipos):
            if eq in fallas:
                if self._blind.get(eq) is not True:
                    self._blind[eq] = True
                    e = fallas[eq]
                    self._log_safe(self._equipo_entry({"ts": time.time(), "agent": "runggate/supervision", "verdict": "VIGILANCIA_CIEGA",
                                    "rules": ["VIGILANCIA"], "reasons": [f"{type(e).__name__}: {e}"[:MAX_MOTIVO_LEN]],
                                    "runggate": True}, eq))
                continue
            if eq not in vistos:
                continue
            self._beat[eq] = now
            if self._blind.get(eq):
                self._log_safe(self._equipo_entry({"ts": time.time(), "agent": "runggate/supervision", "verdict": "VIGILANCIA_RECUPERADA",
                                "rules": ["VIGILANCIA"], "reasons": ["La vigilancia vuelve a ver la planta."], "runggate": True}, eq))
            self._blind[eq] = False
            self._heartbeat(eq, estados)

    def _supervise_rule(self, r, state):
        eta = self.model.time_to_hazard(state, r["hazard"], r["horizon_s"])
        acts = {t: v for t, v in r["safe_action"].items() if state.get(t) != bool(v)} if eta is not None else {}
        simuladas = {t: v for t, v in acts.items() if self.tags[t]["equipo"] in self.en_sombra}
        reales = {t: v for t, v in acts.items() if t not in simuladas}
        if reales:
            # Las paradas no esperan al registro: se escriben primero y se anotan después.
            results = {t: self._raw_write(t, v, sup=True)[0] for t, v in reales.items()}
            self.interventions += 1
            self._log_safe({
                "ts": time.time(), "agent": "runggate/supervision", "tag": list(reales), "value": list(reales.values()),
                "verdict": "INTERVENCION", "rules": [r["id"]], "reasons": [f"{r['reason']} (peligro previsto en ~{eta:.0f} s)"],
                "write_result": results, "state": state, "runggate": True,
            })
        if not simuladas:
            self._simuladas.discard(r["id"])
            return
        # En sombra la planta sigue igual en el ciclo siguiente: se anota una vez mientras dure el peligro.
        if r["id"] in self._simuladas:
            return
        self._simuladas.add(r["id"])
        self.simulated_interventions += 1
        self._log_safe({
            "ts": time.time(), "agent": "runggate/supervision", "tag": list(simuladas), "value": list(simuladas.values()),
            "verdict": SIM_INTERVENTION, "rules": [r["id"]],
            "reasons": [f"{r['reason']} (peligro previsto en ~{eta:.0f} s). Modo sombra: no se tocó nada; "
                        f"en control RungGate hubiera puesto {', '.join(f'{t}={_fmt(self._valor(t, v))}' for t, v in simuladas.items())}."],
            "state": state, "runggate": True,
        })

    def _valor(self, tag, v):
        """Un valor de la política (0/1 en una acción segura) como lo ve el agente: booleano si el tag lo es."""
        return bool(v) if self.tags[tag]["tipo"] == "bool" else v

    def _maniobras(self, estados):
        """Anota cada cambio en un tag escribible de un equipo en sombra, con lo que RungGate hubiera dicho.

        En sombra RungGate no escribe, así que el cambio lo hizo otro: el operador desde el SCADA o
        la lógica del PLC. Se decide como si alguien lo hubiera pedido con la planta como estaba:
        los tags que cambiaron, con su valor anterior; el resto, como se leyó ahora.
        """
        cambios = {}
        for t, m in self.tags.items():
            if m["equipo"] not in self.en_sombra or m.get("writable", True) is False or t not in estados:
                continue
            antes = self._foto_sombra.get(t)
            if antes is not None and antes != estados[t]:
                cambios[t] = antes
            self._foto_sombra[t] = estados[t]
        if not cambios:
            return
        previo = dict(estados, **cambios)
        for t, antes in sorted(cambios.items()):
            nuevo = estados[t]
            try:
                d = self._sis_block(t, nuevo, previo) or self.engine.decide(t, nuevo, previo, self.clock())
            except Exception as e:  # una regla que mira un tag que no se leyó, por ejemplo
                d = Decision("SIN_EVALUAR", t, nuevo, ["INTERNO"], [f"No se pudo evaluar: {type(e).__name__}: {e}"[:MAX_MOTIVO_LEN]])
            self._log_safe({
                "ts": time.time(), "agent": "runggate/sombra", "verdict": OBSERVED, "equipo": self.tags[t]["equipo"],
                "tag": t, "value": nuevo, "anterior": antes, "hipotetico": d.verdict, "rules": d.rules,
                "reasons": d.reasons or ["RungGate lo hubiera permitido."], "state": previo, "runggate": True,
            })

    def _heartbeat(self, eq, estados):
        """Suma 1 al contador de latido del equipo. Si no se puede escribir, el PLC va a actuar: se cuenta y se sigue."""
        tag = self.latidos.get(eq)
        if tag is None:
            return
        try:
            valor = (int(estados.get(tag, 0)) + 1) % LATIDO_MAX
            with _Candados(self.locks, {eq}):
                result, _ = self._sup_conn[eq].escribir(tag, valor)
        except Exception:
            result = "error"
        if result != "ok":
            self.heartbeat_failures += 1

    def _equipo_entry(self, entry, eq):
        """En configuraciones con varios equipos, el registro dice de qué equipo se trata."""
        if len(self.equipos) > 1:
            entry["equipo"] = eq
        return entry

    def _inutilizable(self, eq, conector):
        """Si el conector dejó el equipo fuera de servicio, lo registra (una vez) y lo avisa al arrancar."""
        motivo = getattr(conector, "inutilizable", None)
        if not motivo:
            return False
        if eq not in self._inutilizables:
            self._inutilizables.add(eq)
            self._log_safe({"ts": time.time(), "agent": "runggate", "verdict": "EQUIPO_INUTILIZABLE", "equipo": eq,
                            "rules": ["PLC"], "reasons": [f"{eq}: {motivo}. Todo lo que dependa de este equipo queda "
                                                          "bloqueado hasta que una persona lo revise y reinicie RungGate."[:MAX_MOTIVO_LEN]],
                            "runggate": self.enabled})
            print(f"RungGate: el equipo {eq} quedó inutilizable: {motivo}", file=sys.stderr, flush=True)
        return True

    def equipos_status(self):
        """Estado de cada equipo para mostrarle al agente o al operador: ok, sin_conexion o inutilizable."""
        out = {}
        for e, c in sorted(self.conn.items()):
            if getattr(c, "inutilizable", None):
                out[e] = {"estado": "inutilizable", "motivo": c.inutilizable}
            else:
                with _Candados(self.locks, {e}):
                    leido = self._read_or_none({e})[0]
                out[e] = {"estado": "ok" if leido is not None else "sin_conexion"}
            out[e]["modo"] = self.modos[e]
            if e in self.sis:
                out[e]["sis"] = {True: "sano", False: "no_sano"}.get(self._sis_estado.get(e), "desconocido")
        return out

    # ---- estado del SIS ----
    def _sis_nota(self, state):
        """Registra cada cambio de estado del SIS que se ve en una lectura (SIS_DEGRADADO / SIS_NORMAL)."""
        for eq, c in self.sis.items():
            if c["sano"] not in state:
                continue
            sano = state[c["sano"]] is True
            with self._sis_lock:
                antes = self._sis_estado.get(eq)
                if antes == sano:
                    continue
                self._sis_estado[eq] = sano
            if antes is None and sano:
                continue  # el primer "sano" al arrancar no es noticia
            self._log_safe({"ts": time.time(), "agent": "runggate", "verdict": "SIS_NORMAL" if sano else "SIS_DEGRADADO",
                            "equipo": eq, "rules": ["SIS"],
                            "reasons": [f"El SIS de {eq} vuelve a estar sano." if sano else
                                        f"El SIS de {eq} no está sano ({c['motivo']}): el agente solo puede llevar "
                                        f"{eq} a su estado seguro."],
                            "runggate": True})

    def _sis_block(self, tag, new, state):
        """Con el SIS del equipo del tag no sano (o ilegible), solo pasa lo declarado como seguro."""
        meta = self.tags.get(tag)
        c = self.sis.get(meta["equipo"]) if meta else None
        if c is None or state.get(c["sano"]) is True:
            return None
        safe = c["permitido"].get(tag)
        try:
            if safe is not None and self._to_raw(tag, safe) == self._to_raw(tag, new):
                return None
        except (ValueError, OverflowError, TypeError):
            pass
        eq = meta["equipo"]
        que = ", ".join(f"{t}={_fmt(v)}" for t, v in sorted(c["permitido"].items())) or "nada"
        estado = "no se pudo leer" if c["sano"] not in state else "no está sano"
        return Decision(DENY, tag, new, ["SIS"],
                        [f"El SIS de {eq} {estado} ({c['motivo']}): mientras tanto solo se permite {que}."])

    def supervision_status(self):
        if not self.supervising:
            return "apagada"
        return "ok" if all(self._supervision_ok(e) for e in self.equipos) else "ciega"

    def _supervision_ok(self, eq):
        beat = self._beat.get(eq)
        return beat is not None and self._age_clock() - beat <= self.supervise_stale_s[eq]

    def _deps_of(self, tag):
        """Equipos que hay que leer para decidir sobre `tag`. Un tag desconocido se decide con la planta entera."""
        return self.deps.get(tag) or set(self.equipos)

    def _blind_block(self, tag, value):
        """Con la vigilancia ciega solo se permite ir a la posición segura. Devuelve la decisión o None."""
        if not self.supervising:
            return None
        ciegos = sorted(e for e in self._deps_of(tag) if not self._supervision_ok(e))
        if not ciegos:
            return None
        try:
            new = self.normalize(tag, value) if tag in self.tags else value
        except ValueError:
            new = value
        if tag in self.lockout_tags and new is True:
            return None
        safe = self.safe_positions.get(tag)
        try:
            if safe is not None and isinstance(new, (bool, int, float)) and self._to_raw(tag, safe) == self._to_raw(tag, new):
                return None
        except (ValueError, OverflowError):
            pass
        ms = int(max(self.supervise_stale_s[e] for e in ciegos) * 1000)
        cuales = f" (equipos: {', '.join(ciegos)})" if len(self.equipos) > 1 else ""
        return Decision(DENY, tag, value, ["VIGILANCIA"],
                        [f"La vigilancia de RungGate no ve la planta hace más de {ms} ms{cuales}: mientras tanto solo "
                         "se permite parar equipos o poner el bloqueo de mantenimiento."])

    def _log_safe(self, entry):
        try:
            self.log.append(entry)
        except Exception:
            self.log_failures += 1

    def close(self):
        self._stop.set()
        if self._watchdog:
            self._watchdog.join(timeout=1)
        if self.supervising:
            for c in self._sup_conn.values():
                c.cerrar()
        for c in self.conn.values():
            c.cerrar()
        self.log.close()

    # ---- I/O ----
    def _conectores(self, client_factory):
        def uno(e, c):
            tags = {n: m for n, m in self.tags.items() if m["equipo"] == e}
            if self._conector_factory is not None:
                con = self._conector_factory(e, c, tags)
            else:
                con = crear(e, c, tags, client_factory, base_dir=self._base_dir)
            return SoloLectura(con) if c.get("modo", CONTROL) == SOMBRA_MODO else con
        return {e: uno(e, c) for e, c in self.equipos.items()}

    def read_state(self, equipos=None, sup=False):
        """Lee todos los tags de los equipos pedidos (por defecto, todos). Si uno no responde, lanza PLCError."""
        conns = self._sup_conn if sup else self.conn
        state = {}
        for e in sorted(equipos if equipos is not None else self.equipos):
            try:
                state.update(conns[e].leer())
            except PLCError:
                self._inutilizable(e, conns[e])
                raise
        if self.sis:
            self._sis_nota(state)
        return state

    def read_available(self):
        """Lo que se pueda leer de cada equipo; los que no responden se listan aparte."""
        state, missing = {}, []
        for e in sorted(self.equipos):
            try:
                state.update(self.read_state({e}))
            except PLCError:
                missing.append(e)
        return state, missing

    def _to_raw(self, tag, value):
        return self.conn[self.tags[tag]["equipo"]].crudo(tag, value)

    def _raw_write(self, tag, value, sup=False):
        """Escribe al PLC. Devuelve (resultado, detalle); resultado es "ok", "fallida" o "incierta"."""
        conns = self._sup_conn if sup else self.conn
        return conns[self.tags[tag]["equipo"]].escribir(tag, value)

    def normalize(self, tag, value):
        """Devuelve el valor que va a quedar en el PLC. Lanza ValueError si no es representable."""
        return self.conn[self.tags[tag]["equipo"]].normalizar(tag, value)

    # ---- API para el agente ----
    def write(self, tag, value, agent="agente", motivo=""):
        """Decide y, si corresponde, escribe. Nunca lanza: un error interno termina bloqueado y registrado."""
        t0 = time.perf_counter()
        tag = tag if isinstance(tag, str) else str(tag)
        if tag not in self.tags:
            tag = tag[:MAX_TAG_LEN]
        motivo = motivo if isinstance(motivo, str) else str(motivo)
        if len(motivo) > MAX_MOTIVO_LEN:
            motivo = motivo[:MAX_MOTIVO_LEN] + " [recortado]"
        entry = {"agent": agent, "tag": tag, "value": value, "motivo": motivo, "runggate": self.enabled}
        self._call.sent = False
        try:
            negado = self._autorizar(agent, tag, value)
            if negado is not None:
                return self._finish(negado, entry, t0)
            return self._write_guarded(tag, value, motivo, entry, t0)
        except Exception as e:  # fail-closed: lo inesperado no deja escrituras sin decidir ni sin registrar
            return self._internal_error(tag, value, entry, t0, e)

    def _autorizar(self, agent, tag, value):
        """Permiso del agente (permisos.yaml), antes que cualquier lectura o regla. None si puede."""
        p = self.permisos.de(agent)
        if p is None:
            return Decision(NOT_AUTHORIZED, tag, value, ["ACCESO"],
                            [f"El agente {str(agent)[:64]!r} no figura en permisos.yaml: no puede hacer nada."])
        meta = self.tags.get(tag)
        if tag in p.escribir or meta is None or meta.get("writable", True) is False:
            return None  # los tags inexistentes o de solo lectura los bloquean las reglas, para todos igual
        if meta is not None and meta["equipo"] in p.parar and tag in self.paradas:
            try:
                if self._to_raw(tag, self.normalize(tag, value)) == self._to_raw(tag, self.paradas[tag]):
                    return None
            except (ValueError, TypeError):
                pass
            return Decision(NOT_AUTHORIZED, tag, value, ["ACCESO"],
                            [f"En {meta['equipo']} este agente solo puede llevar los equipos a su posición segura "
                             f"({tag}={_fmt(self.paradas[tag])})."])
        return Decision(NOT_AUTHORIZED, tag, value, ["ACCESO"], [f"Este agente no tiene permiso para escribir {tag}."])

    def _ancla_vencida(self):
        """True si hace más de anchor_max_s que no se puede anclar el registro. Reintenta, anota los cambios."""
        if self.log.anchor is None:
            return False
        with self._ancla_lock:
            ahora = time.monotonic()
            edad = ahora - self.log.ultima_ancla_ok
            if (edad > self.anchor_max_s / 2 or self.log.anchor_error) and ahora - self._ancla_reintento >= ANCHOR_RETRY_S:
                self._ancla_reintento = ahora
                self.log.anclar_ahora()
                edad = time.monotonic() - self.log.ultima_ancla_ok
            error = self.log.anchor_error
            nuevo = "vencida" if edad > self.anchor_max_s else ("fallando" if error else "ok")
            viejo, self._ancla_estado = self._ancla_estado, nuevo
        if nuevo != viejo:
            if nuevo == "ok":
                v, why = "ANCLA_RECUPERADA", "El colector de anclas responde otra vez: el agente vuelve a operar normalmente."
            elif nuevo == "fallando":
                v, why = "ANCLA_FALLIDA", (f"No se pudo mandar el ancla del registro ({error}). Si sigue así "
                                           f"{self.anchor_max_s:g} s, el agente solo va a poder parar equipos.")
            else:
                v, why = "ANCLA_VENCIDA", (f"Hace más de {self.anchor_max_s:g} s que no se puede anclar el registro "
                                           f"({error or 'sin respuesta'}): el agente solo puede parar equipos.")
            self._log_safe({"ts": time.time(), "agent": "runggate", "verdict": v, "rules": ["ANCLA"],
                            "reasons": [why[:MAX_MOTIVO_LEN]], "anchor_errors": self.log.anchor_errors,
                            "runggate": self.PROTEGE})
        return nuevo == "vencida"

    def _ancla_block(self, tag, value):
        """Sin ancla reciente del registro, solo la posición segura (como con la vigilancia ciega)."""
        if not self._ancla_vencida():
            return None
        if tag in self.paradas:
            try:
                if self._to_raw(tag, self.normalize(tag, value)) == self._to_raw(tag, self.paradas[tag]):
                    return None
            except (ValueError, TypeError):
                pass
        return Decision(DENY, tag, value, ["ANCLA"],
                        [f"Hace más de {self.anchor_max_s:g} s que el registro no se puede anclar en el colector "
                         "externo: mientras tanto solo se permite llevar los equipos a su posición segura."])

    def _write_guarded(self, tag, value, motivo, entry, t0):
        eqs = self._deps_of(tag)
        if tag in self.tags and self.tags[tag]["equipo"] in self.en_sombra:
            return self._write_shadow(tag, value, eqs, entry, t0)
        ancla = self._ancla_block(tag, value)
        if ancla is not None:
            return self._finish(ancla, entry, t0)
        with _Candados(self.locks, eqs):
            blind = self._blind_block(tag, value)
            if blind is not None:
                return self._finish(blind, entry, t0)
            state, read_at = self._read_or_none(eqs)
            if state is None:
                return self._finish(Decision(DENY, tag, value, ["PLC"],
                                             [self._read_reason("No se pudo leer el PLC: sin estado no se escribe.")]), entry, t0)
            d, new = self._decide(tag, value, state)
            if d.verdict == DENY:
                return self._finish(d, entry, t0, state=state)
            if d.verdict == ALLOW:
                return self._commit(d, new, state, read_at, set(), entry, t0)

        # Aprobación humana fuera del candado: la vigilancia sigue andando mientras el operador decide.
        if not self.approver(d, motivo):
            return self._finish(d, entry, t0, state=state)
        with _Candados(self.locks, eqs):
            return self._commit(d, new, state, read_at, set(d.rules), entry, t0)

    def _write_shadow(self, tag, value, eqs, entry, t0):
        """Modo sombra: decide como en control, pero no escribe ni pide aprobación. Devuelve SOMBRA."""
        state = None
        with _Candados(self.locks, eqs):
            d = self._blind_block(tag, value)
            if d is None:
                state, _ = self._read_or_none(eqs)
                if state is None:
                    d = Decision(DENY, tag, value, ["PLC"], [self._read_reason("No se pudo leer el PLC: sin estado no se escribe.")])
                else:
                    d, _ = self._decide(tag, value, state)
        eq = self.tags[tag]["equipo"]
        dicho = {ALLOW: "lo hubiera permitido", DENY: "lo hubiera bloqueado",
                 APPROVAL: "hubiera pedido la aprobación de un operador"}.get(d.verdict, f"hubiera respondido {d.verdict}")
        out = Decision(SHADOW, tag, d.value, d.rules,
                       [f"{eq} está en modo sombra: no se escribió nada en la planta. En modo control, RungGate {dicho}."]
                       + d.reasons)
        out.hipotetico = d.verdict
        return self._finish(out, dict(entry, hipotetico=d.verdict), t0, state=state)

    def _internal_error(self, tag, value, entry, t0, exc):
        detail = f"{type(exc).__name__}: {exc}"[:MAX_MOTIVO_LEN]
        if self._call.sent:
            d = Decision(WRITE_UNCERTAIN, tag, value, ["INTERNO"],
                         ["Error interno de RungGate después de mandar la escritura: no se sabe cómo quedó. "
                          "Leé la planta antes de seguir."])
        else:
            d = Decision(DENY, tag, value, ["INTERNO"], ["Error interno de RungGate: no se escribió nada."])
        return self._finish(d, dict(entry, error=detail), t0)

    def _read_or_none(self, equipos=None):
        """Lee los equipos pedidos. La foto vale desde que terminó la primera lectura: la más vieja."""
        state, read_at = {}, None
        self._call.read_error = None
        try:
            for e in sorted(equipos if equipos is not None else self.equipos):
                state.update(self.read_state({e}))
                if read_at is None:
                    read_at = self._age_clock()
        except PLCError as err:
            self._call.read_error = err
            return None, None
        return state, read_at

    def _read_reason(self, base):
        """El motivo de un bloqueo por falta de lectura, con el detalle si el equipo está inutilizable o sin calidad."""
        err = getattr(self._call, "read_error", None)
        if err is None:
            return base
        quien = f"{err.equipo}: " if getattr(err, "equipo", None) and len(self.equipos) > 1 else ""
        return f"{base} ({quien}{err})"[:MAX_MOTIVO_LEN]

    def _decide(self, tag, value, state):
        meta = self.tags.get(tag)
        if meta is not None and meta.get("writable", True) is not False:
            try:
                value = self.normalize(tag, value)
            except ValueError as e:
                return Decision(DENY, tag, value, ["VALOR"], [f"Valor inválido: {e}."]), value
            sis = self._sis_block(tag, value, state)
            if sis is not None:
                return sis, value
        return self.engine.decide(tag, value, state, self.clock()), value

    def _commit(self, d, new, state, read_at, approved, entry, t0):
        """Con el candado tomado: re-decide si hace falta, escribe, verifica y registra."""
        tag = d.tag
        blind = self._blind_block(tag, new)  # la vigilancia pudo quedar ciega durante una aprobación
        if blind is not None:
            return self._finish(blind, entry, t0, state=state)
        eqs = self._deps_of(tag)
        if approved or self._age_clock() - read_at > min(self.max_state_age_s[e] for e in eqs):
            state, _ = self._read_or_none(eqs)
            if state is None:
                return self._finish(Decision(DENY, tag, new, ["PLC"],
                                             [self._read_reason("No se pudo volver a leer el PLC antes de escribir.")]), entry, t0)
            d, new = self._decide(tag, new, state)
            if d.verdict == DENY:
                d.reasons = [f"El estado del PLC cambió desde la primera lectura. {r}" for r in d.reasons]
                return self._finish(d, entry, t0, state=state)
            if d.verdict == APPROVAL:
                if not set(d.rules) <= approved:
                    return self._finish(Decision(DENY, tag, new, ["TOCTOU"] + d.rules,
                                                 ["El estado cambió y ahora hace falta otra aprobación: la anterior no se reutiliza."]
                                                 + d.reasons), entry, t0, state=state)
                d.verdict = ALLOW
                d.reasons.append("Aprobado por operador.")

        now = self.clock()
        old = state[tag]
        # Primero se registra el intento, sincronizado a disco: sin registro no se escribe.
        try:
            self.log.append(dict(entry, ts=time.time(), fase="intento", verdict=d.verdict, rules=d.rules,
                                 value_written=new, state=state), sync=True)
        except Exception as e:
            return self._finish(Decision(DENY, tag, new, ["LOG"],
                                         [f"No se pudo registrar el intento ({type(e).__name__}): sin registro no se escribe."]),
                                entry, t0, state=state)
        self._call.sent = True
        result, detail = self._raw_write(tag, new)
        if result == "fallida":
            return self._finish(Decision(WRITE_FAILED, tag, new, ["PLC"], [f"No se ejecutó: {detail}."]),
                                entry, t0, state=state)
        if result == "incierta":
            self.engine.record(tag, old, new, now)  # fail-closed: para el ritmo se asume que se escribió
            return self._finish(Decision(WRITE_UNCERTAIN, tag, new, ["PLC"],
                                         [f"No confirmada: {detail}. Leé la planta antes de reintentar."]),
                                entry, t0, state=state)

        post, _ = self._read_or_none(eqs)
        if post is None:
            self.engine.record(tag, old, new, now)
            return self._finish(Decision(WRITE_UNCERTAIN, tag, new, ["PLC"],
                                         ["Se escribió, pero no se pudo leer de vuelta. Leé la planta antes de reintentar."]),
                                entry, t0, state=state)
        window = self._window_check(tag, new, state, post, approved, now)
        self.engine.record(tag, old, new, now)
        if window is not None:
            return self._finish(window, entry, t0, state=state, post=post)
        if post[tag] != new:
            return self._finish(Decision(NOT_CONFIRMED, tag, new, ["PLC"],
                                         [f"Se escribió {new}, pero el PLC tiene {post[tag]}: su lógica lo cambió."]),
                                entry, t0, state=state, post=post)
        return self._finish(d, entry, t0, state=state, post=post)

    def _window_check(self, tag, new, state, post, approved, now):
        """Si otro tag escribible cambió entre la lectura y la escritura, re-evalúa con esos valores.

        Los tags medidos (como el nivel) se dejan como estaban: se mueven todo el tiempo y su
        evolución la cubren las reglas predictivas y la vigilancia. Re-evaluarlos revertiría
        arranques legítimos por una décima de diferencia en un umbral.
        """
        sis = self._sis_block(tag, new, post)
        if sis is not None:
            # El SIS dejó de estar sano entre la lectura y la escritura.
            d, why = sis, [f"El estado del SIS cambió mientras se escribía. {r}" for r in sis.reasons]
        else:
            changed = sorted(t for t in post
                             if t != tag and self.tags[t].get("writable", True) is not False and post[t] != state.get(t))
            if not changed:
                return None
            mixed = dict(state, **{t: post[t] for t in changed})
            d = self.engine.decide(tag, new, mixed, now)
            if d.verdict == ALLOW or (d.verdict == APPROVAL and set(d.rules) <= approved):
                return None
            what = ", ".join(f"{t} {state[t]} → {post[t]}" for t in changed)
            why = [f"Otro escritor cambió {what} mientras se escribía. {r}" for r in d.reasons]
        safe = self.safe_positions.get(tag)
        if safe is None or self._to_raw(tag, safe) == self._to_raw(tag, new):
            return Decision(WINDOW_ALERT, tag, new, d.rules, why + ["El tag no tiene posición segura declarada: no se tocó nada."])
        result, detail = self._raw_write(tag, safe)
        if result != "ok":
            return Decision(WINDOW_ALERT, tag, new, d.rules, why + [f"No se pudo volver {tag} a {safe}: {detail}."])
        return Decision(REVERTED, tag, new, d.rules, why + [f"Se volvió {tag} a {safe} (posición segura declarada)."])

    def _finish(self, d, entry, t0, state=None, post=None):
        latency_ms = (time.perf_counter() - t0) * 1000
        rec = dict(entry, ts=time.time(), verdict=d.verdict, rules=d.rules, reasons=d.reasons,
                   state=state, latency_ms=round(latency_ms, 2), config=self.config_hash[:16])
        if d.value != entry["value"]:
            rec["value_written"] = d.value
        if post is not None:
            rec["state_after"] = post
        try:
            self.log.append(rec)
        except Exception:
            # Si se llegó a escribir, el intento ya quedó en disco. La decisión se devuelve igual.
            self.log_failures += 1
        return d, latency_ms
