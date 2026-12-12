"""
RungGate: lee el estado del PLC, consulta al motor de enclavamientos y, solo si
corresponde, escribe. Cada decisión queda en un registro JSONL encadenado por hash.
"""
import hashlib
import json
import threading
import time
from pathlib import Path

from pymodbus.client import ModbusTcpClient

from .engine import ALLOW, APPROVAL, DENY, Decision, InterlockEngine, ProcessModel
from .validate import load_and_validate

ROOT = Path(__file__).resolve().parent.parent


def load_config(tags_path=None, policy_path=None, model_path=None, full=False):
    """Carga la configuración validada. Si no pasa la validación, lanza PolicyError."""
    report, tags_cfg, policy, model_cfg = load_and_validate(tags_path, policy_path, model_path)
    if report.errors:
        raise PolicyError("La política no pasó la validación; RungGate no arranca.\n" + report.text(), report)
    if not full:
        return tags_cfg, policy["rules"]
    model = ProcessModel(model_cfg) if model_cfg is not None else None
    return tags_cfg, policy["rules"], policy.get("supervise", []), model


class PolicyError(RuntimeError):
    """La política no pasó la validación: RungGate no arranca (fail-closed)."""

    def __init__(self, message, report=None):
        super().__init__(message)
        self.report = report


class AuditLog:
    def __init__(self, path):
        self.path = Path(path)
        self.prev = "0" * 64
        if self.path.exists():
            lines = self.path.read_text(encoding="utf-8").strip().splitlines()
            if lines:
                self.prev = json.loads(lines[-1])["hash"]

    def append(self, entry):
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


class Guardian:
    def __init__(self, enabled=True, log_path=None, clock=time.monotonic, approver=None,
                 tags_path=None, policy_path=None, predictive=True, supervise=True, supervise_period=0.1):
        try:
            cfg, rules, sup_rules, model = load_config(tags_path, policy_path, full=True)
        except PolicyError as e:
            errors = e.report.errors if e.report else []
            AuditLog(log_path or ROOT / "audit.jsonl").append({
                "ts": time.time(), "agent": "runggate/validacion", "verdict": "POLITICA_INVALIDA",
                "rules": sorted({f.code for f in errors}), "reasons": [f.line() for f in errors],
                "runggate": enabled,
            })
            raise
        self.tags = cfg["tags"]
        self.model = model
        self.sup_rules = sup_rules
        self.engine = InterlockEngine(self.tags, rules, model=model, predictive=predictive)
        self.engine._check_rules()
        self.client = ModbusTcpClient(cfg["plc"]["host"], port=cfg["plc"]["port"])
        self.client.connect()
        self.enabled = enabled
        self.clock = clock
        self.approver = approver or (lambda decision, motivo: False)  # sin humano: no se aprueba
        self.log = AuditLog(log_path or ROOT / "audit.jsonl")
        self.lock = threading.Lock()
        self.interventions = 0
        self._stop = threading.Event()
        self._watchdog = None
        if enabled and supervise and model is not None and sup_rules:
            self._sup_client = ModbusTcpClient(cfg["plc"]["host"], port=cfg["plc"]["port"])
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
                    for t, v in acts.items():
                        self._raw_write(t, v, self._sup_client)
                    self.interventions += 1
                    self.log.append({
                        "ts": time.time(), "agent": "runggate/supervision", "tag": list(acts), "value": list(acts.values()),
                        "verdict": "INTERVENCION", "rules": [r["id"]], "reasons": [f"{r['reason']} (peligro previsto en ~{eta:.0f} s)"],
                        "state": state, "runggate": True,
                    })

    def close(self):
        self._stop.set()
        if self._watchdog:
            self._watchdog.join(timeout=1)
            self._sup_client.close()
        self.client.close()

    # ---- I/O ----
    def read_state(self, client=None):
        client = client or self.client
        coils = client.read_coils(0, count=8).bits
        hr = client.read_holding_registers(0, count=8).registers
        state = {}
        for name, m in self.tags.items():
            if m["table"] == "coil":
                state[name] = bool(coils[m["address"]])
            else:
                state[name] = hr[m["address"]] * m.get("scale", 1)
        return state

    def _raw_write(self, tag, value, client=None):
        client = client or self.client
        m = self.tags[tag]
        if m["table"] == "coil":
            client.write_coil(m["address"], bool(value))
        else:
            client.write_register(m["address"], int(round(float(value) / m.get("scale", 1))))

    # ---- API para el agente ----
    def write(self, tag, value, agent="agente", motivo=""):
        with self.lock:
            t0 = time.perf_counter()
            state = self.read_state()
            now = self.clock()
            if self.enabled:
                d = self.engine.decide(tag, value, state, now)
                if d.verdict == APPROVAL and self.approver(d, motivo):
                    d.verdict = ALLOW
                    d.reasons.append("Aprobado por operador.")
            else:
                d = Decision(ALLOW, tag, value, ["SIN_RUNGGATE"], ["RungGate desactivado"])
            latency_ms = (time.perf_counter() - t0) * 1000
            if d.verdict == ALLOW and tag in self.tags:
                self._raw_write(tag, value)
                if self.enabled:
                    self.engine.record(tag, state.get(tag, 0), d.value, now)
            self.log.append({
                "ts": time.time(), "agent": agent, "tag": tag, "value": value, "motivo": motivo,
                "verdict": d.verdict, "rules": d.rules, "reasons": d.reasons,
                "state": state, "latency_ms": round(latency_ms, 2), "runggate": self.enabled,
            })
            return d, latency_ms
