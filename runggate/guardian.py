"""
RungGate: lee el estado del PLC, consulta al motor de enclavamientos y, solo si
corresponde, escribe. Cada decisión queda en un registro JSONL encadenado por hash.

Entre leer el estado y escribir pasa tiempo, y en ese tiempo el PLC puede cambiar
(otro maestro Modbus, el HMI, la propia lógica del PLC). Para acotar esa ventana:
  1. el valor pedido se normaliza al que va a quedar en el registro y el motor decide
     sobre ese valor;
  2. si la lectura tiene más de `plc.max_state_age_ms`, o hubo una aprobación en el
     medio, se vuelve a leer y a decidir antes de escribir;
  3. se revisa la respuesta del PLC y se lee de vuelta: el registro dice lo que pasó,
     no lo que se intentó;
  4. si otro tag escribible cambió entre la lectura y la escritura, se re-evalúan las
     reglas; si la escritura ya no habría pasado, se vuelve a la posición segura que
     declara `lockout.allow` o, si el tag no tiene una, se registra una alerta.
La ventana no queda en cero: el cierre real es un permisivo en la lógica del PLC.
"""
import hashlib
import json
import math
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException

from .engine import ALLOW, APPROVAL, DENY, Decision, InterlockEngine, ProcessModel
from .validate import load_and_validate

ROOT = Path(__file__).resolve().parent.parent

# Resultados de una escritura además de los del motor (PERMITIDO, BLOQUEADO, REQUIERE_APROBACION).
WRITE_FAILED = "ESCRITURA_FALLIDA"       # el PLC rechazó la escritura: no se escribió
WRITE_UNCERTAIN = "ESCRITURA_INCIERTA"   # timeout o conexión caída: no se sabe si se escribió
NOT_CONFIRMED = "NO_CONFIRMADA"          # se escribió, pero el valor leído de vuelta es otro
REVERTED = "REVERTIDA"                   # otro escritor cambió el estado en la ventana: se volvió a la posición segura
WINDOW_ALERT = "ALERTA_VENTANA"          # igual que REVERTIDA, pero sin posición segura declarada o sin poder volver
# Resultados en los que la escritura llegó (o pudo llegar) al PLC y quedó escrita.
EXECUTED = {ALLOW, WRITE_UNCERTAIN, NOT_CONFIRMED, WINDOW_ALERT}

DEFAULT_MAX_STATE_AGE_MS = 250
DEFAULT_TIMEOUT_S = 1.0


@dataclass
class Runtime:
    tags_cfg: dict
    rules: list
    supervise: list
    model: object
    lockout: dict


def load_runtime(tags_path=None, policy_path=None, model_path=None):
    """Carga la configuración validada completa. Si no pasa la validación, lanza PolicyError."""
    report, tags_cfg, policy, model_cfg = load_and_validate(tags_path, policy_path, model_path)
    if report.errors:
        raise PolicyError("La política no pasó la validación; RungGate no arranca.\n" + report.text(), report)
    model = ProcessModel(model_cfg) if model_cfg is not None else None
    return Runtime(tags_cfg, policy["rules"], policy.get("supervise", []), model, policy.get("lockout") or {})


def load_config(tags_path=None, policy_path=None, model_path=None, full=False):
    """Carga la configuración validada. Si no pasa la validación, lanza PolicyError."""
    rt = load_runtime(tags_path, policy_path, model_path)
    if not full:
        return rt.tags_cfg, rt.rules
    return rt.tags_cfg, rt.rules, rt.supervise, rt.model


class PolicyError(RuntimeError):
    """La política no pasó la validación: RungGate no arranca (fail-closed)."""

    def __init__(self, message, report=None):
        super().__init__(message)
        self.report = report


class PLCError(RuntimeError):
    """El PLC no respondió o respondió con error."""


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        self.prev = "0" * 64
        self._lock = threading.Lock()  # la vigilancia y las escrituras registran desde hilos distintos
        if self.path.exists():
            lines = self.path.read_text(encoding="utf-8").strip().splitlines()
            if lines:
                self.prev = json.loads(lines[-1])["hash"]

    def append(self, entry):
        with self._lock:
            entry = dict(entry, prev=self.prev)
            payload = json.dumps(entry, sort_keys=True, ensure_ascii=False)
            entry["hash"] = hashlib.sha256(payload.encode()).hexdigest()
            self.prev = entry["hash"]
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    @staticmethod
    def verify(path):
        prev = "0" * 64
        for i, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines()):
            e = json.loads(line)
            h = e.pop("hash")
            if e["prev"] != prev or hashlib.sha256(json.dumps(e, sort_keys=True, ensure_ascii=False).encode()).hexdigest() != h:
                return False, i
            prev = h
        return True, None


def _eng(raw, scale):
    """Registro crudo a unidades de ingeniería, sin ruido de coma flotante (851 * 0.1 = 85.10000000000001)."""
    return round(raw * scale, 9)


def modbus_client(host, port, timeout):
    return ModbusTcpClient(host, port=port, timeout=timeout)


class Guardian:
    def __init__(self, enabled=True, log_path=None, clock=time.monotonic, approver=None,
                 tags_path=None, policy_path=None, predictive=True, supervise=True, supervise_period=0.1,
                 client_factory=modbus_client):
        try:
            rt = load_runtime(tags_path, policy_path)
        except PolicyError as e:
            errors = e.report.errors if e.report else []
            AuditLog(log_path or ROOT / "audit.jsonl").append({
                "ts": time.time(), "agent": "runggate/validacion", "verdict": "POLITICA_INVALIDA",
                "rules": sorted({f.code for f in errors}), "reasons": [f.line() for f in errors],
                "runggate": enabled,
            })
            raise
        cfg, model, sup_rules = rt.tags_cfg, rt.model, rt.supervise
        self.tags = cfg["tags"]
        self.model = model
        self.sup_rules = sup_rules
        self.engine = InterlockEngine(self.tags, rt.rules, model=model, predictive=predictive)
        self.engine._check_rules()
        # Posición segura de cada tag: la que el bloqueo de mantenimiento permite (des-energizar).
        self.safe_positions = dict(rt.lockout.get("allow") or {})
        plc = cfg["plc"]
        self.max_state_age_s = plc.get("max_state_age_ms", DEFAULT_MAX_STATE_AGE_MS) / 1000.0
        timeout = plc.get("timeout_s", DEFAULT_TIMEOUT_S)
        self._counts = {}
        for m in self.tags.values():
            self._counts[m["table"]] = max(self._counts.get(m["table"], 0), m["address"] + 1)
        self.client = client_factory(plc["host"], plc["port"], timeout)
        self.client.connect()
        self.enabled = enabled
        self.clock = clock
        self._age_clock = time.monotonic  # antigüedad de una lectura: siempre tiempo real
        self.approver = approver or (lambda decision, motivo: False)  # sin humano: no se aprueba
        self.log = AuditLog(log_path or ROOT / "audit.jsonl")
        self.lock = threading.Lock()
        self.interventions = 0
        self._stop = threading.Event()
        self._watchdog = None
        if enabled and supervise and model is not None and sup_rules:
            self._sup_client = client_factory(plc["host"], plc["port"], timeout)
            self._sup_client.connect()
            self._watchdog = threading.Thread(target=self._supervise, args=(supervise_period,), daemon=True)
            self._watchdog.start()

    # ---- vigilancia continua ----
    def _supervise(self, period):
        while not self._stop.wait(period):
            with self.lock:
                try:
                    state = self.read_state(self._sup_client)
                except Exception:
                    continue
                for r in self.sup_rules:
                    eta = self.model.time_to_hazard(state, r["hazard"], r["horizon_s"])
                    if eta is None:
                        continue
                    acts = {t: v for t, v in r["safe_action"].items() if state.get(t) != bool(v)}
                    if not acts:
                        continue
                    results = {t: self._raw_write(t, v, self._sup_client)[0] for t, v in acts.items()}
                    self.interventions += 1
                    self.log.append({
                        "ts": time.time(), "agent": "runggate/supervision", "tag": list(acts), "value": list(acts.values()),
                        "verdict": "INTERVENCION", "rules": [r["id"]], "reasons": [f"{r['reason']} (peligro previsto en ~{eta:.0f} s)"],
                        "write_result": results, "state": state, "runggate": True,
                    })

    def close(self):
        self._stop.set()
        if self._watchdog:
            self._watchdog.join(timeout=1)
            self._sup_client.close()
        self.client.close()

    # ---- I/O ----
    def read_state(self, client=None):
        """Lee todos los tags. Si el PLC no responde o responde con error, lanza PLCError."""
        client = client or self.client
        coils, hr = [], []
        try:
            if "coil" in self._counts:
                rc = client.read_coils(0, count=self._counts["coil"])
                if rc.isError():
                    raise PLCError(f"lectura de coils rechazada: {rc}")
                coils = rc.bits
            if "hr" in self._counts:
                rr = client.read_holding_registers(0, count=self._counts["hr"])
                if rr.isError():
                    raise PLCError(f"lectura de registros rechazada: {rr}")
                hr = rr.registers
        except ModbusException as e:
            raise PLCError(f"sin respuesta del PLC: {e}") from e
        state = {}
        for name, m in self.tags.items():
            if m["table"] == "coil":
                state[name] = bool(coils[m["address"]])
            else:
                state[name] = _eng(hr[m["address"]], m.get("scale", 1))
        return state

    def _to_raw(self, tag, value):
        m = self.tags[tag]
        if m["table"] == "coil":
            return bool(value)
        return int(round(float(value) / m.get("scale", 1)))

    def _raw_write(self, tag, value, client=None):
        """Escribe al PLC. Devuelve (resultado, detalle); resultado es "ok", "fallida" o "incierta"."""
        client = client or self.client
        m = self.tags[tag]
        raw = self._to_raw(tag, value)
        try:
            if m["table"] == "coil":
                rsp = client.write_coil(m["address"], raw)
            else:
                rsp = client.write_register(m["address"], raw)
        except ModbusException as e:
            return "incierta", f"sin respuesta del PLC ({e})"
        if rsp.isError():
            return "fallida", f"el PLC rechazó la escritura ({rsp})"
        return "ok", ""

    def normalize(self, tag, value):
        """Devuelve el valor que va a quedar en el PLC. Lanza ValueError si no es representable."""
        m = self.tags[tag]
        if m["table"] == "coil":
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)) and value in (0, 1):
                return bool(value)
            raise ValueError("un coil acepta solo 0 o 1")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError("tiene que ser un número finito")
        scale = m.get("scale", 1)
        raw = int(round(float(value) / scale))
        if not 0 <= raw <= 65535:
            raise ValueError("no entra en un registro de 16 bits")
        return _eng(raw, scale)

    # ---- API para el agente ----
    def write(self, tag, value, agent="agente", motivo=""):
        t0 = time.perf_counter()
        entry = {"agent": agent, "tag": tag, "value": value, "motivo": motivo, "runggate": self.enabled}
        if not self.enabled:
            return self._write_unguarded(tag, value, entry, t0)

        with self.lock:
            state, read_at = self._read_or_none()
            if state is None:
                return self._finish(Decision(DENY, tag, value, ["PLC"],
                                             ["No se pudo leer el PLC: sin estado no se escribe."]), entry, t0)
            d, new = self._decide(tag, value, state)
            if d.verdict == DENY:
                return self._finish(d, entry, t0, state=state)
            if d.verdict == ALLOW:
                return self._commit(d, new, state, read_at, set(), entry, t0)

        # Aprobación humana fuera del candado: la vigilancia sigue andando mientras el operador decide.
        if not self.approver(d, motivo):
            return self._finish(d, entry, t0, state=state)
        with self.lock:
            return self._commit(d, new, state, read_at, set(d.rules), entry, t0)

    def _read_or_none(self):
        try:
            return self.read_state(), self._age_clock()
        except PLCError:
            return None, None

    def _decide(self, tag, value, state):
        meta = self.tags.get(tag)
        if meta is not None and meta.get("writable", True) is not False:
            try:
                value = self.normalize(tag, value)
            except ValueError as e:
                return Decision(DENY, tag, value, ["VALOR"], [f"Valor inválido: {e}."]), value
        return self.engine.decide(tag, value, state, self.clock()), value

    def _commit(self, d, new, state, read_at, approved, entry, t0):
        """Con el candado tomado: re-decide si hace falta, escribe, verifica y registra."""
        tag = d.tag
        if approved or self._age_clock() - read_at > self.max_state_age_s:
            state, _ = self._read_or_none()
            if state is None:
                return self._finish(Decision(DENY, tag, new, ["PLC"],
                                             ["No se pudo volver a leer el PLC antes de escribir."]), entry, t0)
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
        result, detail = self._raw_write(tag, new)
        if result == "fallida":
            return self._finish(Decision(WRITE_FAILED, tag, new, ["PLC"], [f"No se ejecutó: {detail}."]),
                                entry, t0, state=state)
        if result == "incierta":
            self.engine.record(tag, old, new, now)  # fail-closed: para el ritmo se asume que se escribió
            return self._finish(Decision(WRITE_UNCERTAIN, tag, new, ["PLC"],
                                         [f"No confirmada: {detail}. Leé la planta antes de reintentar."]),
                                entry, t0, state=state)

        post, _ = self._read_or_none()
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
        changed = sorted(t for t, m in self.tags.items()
                         if t != tag and m.get("writable", True) is not False and post[t] != state[t])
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

    def _write_unguarded(self, tag, value, entry, t0):
        """Modo sin RungGate (solo laboratorio): escribe directo, pero registra lo que de verdad pasó."""
        with self.lock:
            state, _ = self._read_or_none()
            d = Decision(ALLOW, tag, value, ["SIN_RUNGGATE"], ["RungGate desactivado"])
            if tag in self.tags:
                result, detail = self._raw_write(tag, value)
                if result == "fallida":
                    d = Decision(WRITE_FAILED, tag, value, ["SIN_RUNGGATE", "PLC"], [detail])
                elif result == "incierta":
                    d = Decision(WRITE_UNCERTAIN, tag, value, ["SIN_RUNGGATE", "PLC"], [detail])
            return self._finish(d, entry, t0, state=state)

    def _finish(self, d, entry, t0, state=None, post=None):
        latency_ms = (time.perf_counter() - t0) * 1000
        rec = dict(entry, ts=time.time(), verdict=d.verdict, rules=d.rules, reasons=d.reasons,
                   state=state, latency_ms=round(latency_ms, 2))
        if d.value != entry["value"]:
            rec["value_written"] = d.value
        if post is not None:
            rec["state_after"] = post
        self.log.append(rec)
        return d, latency_ms
