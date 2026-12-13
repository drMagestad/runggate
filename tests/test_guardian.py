"""Guardian contra un PLC falso y determinista: escrituras verificadas, carreras y aprobaciones.

Sin red ni simulador: el PLC falso permite meter cambios exactamente entre la lectura de
RungGate y su escritura, que contra un PLC real es una ventana de milisegundos.
"""
import math
import sys
import threading
import time
from pathlib import Path

import pytest
from pymodbus.exceptions import ModbusIOException

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from runggate.engine import ALLOW, APPROVAL, DENY  # noqa: E402
from runggate.guardian import (EXECUTED, NOT_CONFIRMED, REVERTED, WINDOW_ALERT, WRITE_FAILED,  # noqa: E402
                               WRITE_UNCERTAIN, AuditLog, Guardian)

COIL = {"P1_RUN": 0, "P2_RUN": 1, "V2_OPEN": 2, "HH_BYPASS": 3, "MAINT_MODE": 4}
HR = {"LEVEL": 0, "P1_SPEED": 1, "LEVEL_SP": 2}


class _Rsp:
    def __init__(self, bits=None, registers=None, error=False):
        self.bits, self.registers, self._error = bits, registers, error

    def isError(self):
        return self._error

    def __str__(self):
        return "ExceptionResponse(fc, 2)" if self._error else "ok"


class FakePLC:
    """Maestro y esclavo a la vez: lo usa Guardian como cliente y el test lo maneja como planta."""

    def __init__(self):
        self.coils = [False] * 16
        self.hr = [0] * 16
        self.hr[HR["LEVEL"]] = 400
        self.hr[HR["P1_SPEED"]] = 50
        self.hr[HR["LEVEL_SP"]] = 50
        self.lock = threading.RLock()
        self.write_mode = "ok"       # ok | exception | timeout
        self.override = {}           # coil -> valor que la "lógica del PLC" deja tras una escritura
        self.on_state_read = []      # callbacks tras la n-ésima lectura completa (coils + registros)
        self.fail_reads_from = None  # desde qué lectura completa (1, 2, ...) el PLC deja de responder
        self.state_reads = 0
        self.writes = []

    # cliente Modbus
    def connect(self):
        return True

    def close(self):
        pass

    def read_coils(self, address, count=1):
        with self.lock:
            self._maybe_fail(self.state_reads + 1)
            return _Rsp(bits=list(self.coils[address:address + count]) + [False] * 8)

    def read_holding_registers(self, address, count=1):
        with self.lock:
            self.state_reads += 1
            self._maybe_fail(self.state_reads)
            rsp = _Rsp(registers=list(self.hr[address:address + count]))
            hooks, self.on_state_read = self.on_state_read, []
            for n, fn in hooks:
                if n == self.state_reads:
                    fn(self)
                else:
                    self.on_state_read.append((n, fn))
            return rsp

    def _maybe_fail(self, n):
        if self.fail_reads_from is not None and n >= self.fail_reads_from:
            raise ModbusIOException("timeout")

    def write_coil(self, address, value):
        return self._write("coil", address, value)

    def write_register(self, address, value):
        return self._write("hr", address, value)

    def _write(self, table, address, value):
        with self.lock:
            if self.write_mode == "timeout":
                raise ModbusIOException("timeout")
            if self.write_mode == "exception":
                return _Rsp(error=True)
            self.writes.append((table, address, value))
            if table == "coil":
                self.coils[address] = bool(value)
                if address in self.override:
                    self.coils[address] = self.override[address]
            else:
                self.hr[address] = value
            return _Rsp()

    # planta
    def set(self, **tags):
        for t, v in tags.items():
            if t in COIL:
                self.coils[COIL[t]] = bool(v)
            else:
                self.hr[HR[t]] = int(round(v * 10)) if t == "LEVEL" else int(v)

    def after_read(self, n, **tags):
        self.on_state_read.append((n, lambda plc: plc.set(**tags)))


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


@pytest.fixture
def plc():
    return FakePLC()


@pytest.fixture
def make(plc, tmp_path):
    made = []

    def _make(**kw):
        kw.setdefault("supervise", False)
        g = Guardian(log_path=tmp_path / "audit.jsonl", client_factory=lambda host, port, timeout: plc, **kw)
        made.append(g)
        return g

    yield _make
    for g in made:
        g.close()
    if (tmp_path / "audit.jsonl").exists():
        assert AuditLog.verify(tmp_path / "audit.jsonl")[0]


def last_log(g):
    import json
    return json.loads(g.log.path.read_text(encoding="utf-8").splitlines()[-1])


# ---------- la escritura dice lo que pasó ----------
def test_escritura_normal_verificada(plc, make):
    g = make()
    d, _ = g.write("P1_SPEED", 60)
    assert d.verdict == ALLOW
    assert plc.hr[HR["P1_SPEED"]] == 60
    assert sum(c for _, c in g.engine.history["P1_SPEED"]) == 10
    assert plc.state_reads == 2  # una lectura antes y una de vuelta; sin re-lectura extra
    assert last_log(g)["state_after"]["P1_SPEED"] == 60


def test_plc_rechaza_la_escritura(plc, make):
    g = make()
    plc.write_mode = "exception"
    d, _ = g.write("P1_SPEED", 60)
    assert d.verdict == WRITE_FAILED and d.verdict not in EXECUTED
    assert plc.hr[HR["P1_SPEED"]] == 50
    assert "P1_SPEED" not in g.engine.history  # RATE no cuenta lo que no pasó
    assert last_log(g)["verdict"] == WRITE_FAILED


def test_timeout_al_escribir_es_incierta_y_cuenta_para_rate(plc, make):
    g = make()
    plc.write_mode = "timeout"
    d, _ = g.write("P1_SPEED", 60)
    assert d.verdict == WRITE_UNCERTAIN and d.verdict in EXECUTED
    assert sum(c for _, c in g.engine.history["P1_SPEED"]) == 10


def test_no_se_puede_leer_de_vuelta(plc, make):
    g = make()
    plc.fail_reads_from = 2
    d, _ = g.write("P1_SPEED", 60)
    assert d.verdict == WRITE_UNCERTAIN
    assert sum(c for _, c in g.engine.history["P1_SPEED"]) == 10


def test_la_logica_del_plc_pisa_el_valor(plc, make):
    g = make()
    plc.override[COIL["P1_RUN"]] = False
    d, _ = g.write("P1_RUN", 1)
    assert d.verdict == NOT_CONFIRMED
    assert "False" in d.reasons[0]


def test_sin_lectura_inicial_no_se_escribe(plc, make):
    g = make()
    plc.fail_reads_from = 1
    d, _ = g.write("P1_SPEED", 60)
    assert d.verdict == DENY and d.rules == ["PLC"]
    assert plc.writes == []
    assert last_log(g)["verdict"] == DENY


# ---------- carrera entre lectura y escritura ----------
def test_carrera_cierra_v2_y_se_revierte_el_arranque(plc, make):
    g = make()
    plc.set(V2_OPEN=1, LEVEL=50)
    plc.after_read(1, V2_OPEN=0)
    d, _ = g.write("P2_RUN", 1)
    assert d.verdict == REVERTED and d.verdict not in EXECUTED
    assert "PROC-02" in d.rules
    assert plc.coils[COIL["P2_RUN"]] is False
    assert any("V2_OPEN True → False" in r for r in d.reasons)


def test_carrera_sin_posicion_segura_solo_alerta(plc, make):
    g = make()
    plc.set(V2_OPEN=1, LEVEL=50)
    plc.after_read(1, P2_RUN=1)
    d, _ = g.write("V2_OPEN", 0)
    assert d.verdict == WINDOW_ALERT and "PROC-04" in d.rules
    assert plc.coils[COIL["P2_RUN"]] is True  # RungGate no inventa acciones
    assert len(plc.writes) == 1


def test_el_nivel_que_se_mueve_no_revierte_un_arranque_legitimo(plc, make):
    g = make()
    plc.set(LEVEL=85.0)
    plc.after_read(1, LEVEL=85.1)
    d, _ = g.write("P1_RUN", 1)
    assert d.verdict == ALLOW
    assert plc.coils[COIL["P1_RUN"]] is True


def test_lectura_vieja_se_vuelve_a_leer_antes_de_escribir(plc, make):
    g = make()
    ticks = iter([0.0, 1.0, 1.0, 1.0, 1.0])
    g._age_clock = lambda: next(ticks)
    plc.after_read(1, MAINT_MODE=1)
    d, _ = g.write("P1_SPEED", 60)
    assert d.verdict == DENY and "LOTO-03" in d.rules
    assert "cambió" in d.reasons[0]
    assert plc.writes == []


def test_lectura_fresca_y_carrera_sobre_analogico_alerta(plc, make):
    g = make()
    plc.after_read(1, MAINT_MODE=1)
    d, _ = g.write("P1_SPEED", 60)
    assert d.verdict == WINDOW_ALERT and "LOTO-03" in d.rules


# ---------- aprobación ----------
def test_aprobacion_sin_cambios_se_ejecuta(plc, make):
    plc.set(LEVEL_SP=60)
    g = make(approver=lambda d, motivo: True)
    d, _ = g.write("LEVEL_SP", 72)
    assert d.verdict == ALLOW and "Aprobado por operador." in d.reasons
    assert plc.hr[HR["LEVEL_SP"]] == 72
    assert plc.state_reads == 3  # lectura, re-lectura tras aprobar, lectura de vuelta


def test_bloqueo_durante_la_aprobacion(plc, make):
    plc.set(LEVEL_SP=60)

    def approver(d, motivo):
        plc.set(MAINT_MODE=1)
        return True

    g = make(approver=approver)
    d, _ = g.write("LEVEL_SP", 72)
    assert d.verdict == DENY and "LOTO-03" in d.rules
    assert plc.hr[HR["LEVEL_SP"]] == 60


def test_no_se_reusa_una_aprobacion_para_otra_regla(plc, make):
    plc.set(LEVEL_SP=60)

    def approver(d, motivo):
        plc.set(P1_RUN=1)
        return True

    g = make(approver=approver)
    g.engine.rules.append({"id": "APPR-X", "type": "approval", "tags": ["LEVEL_SP"], "when": "P1_RUN",
                           "reason": "Con P1 en marcha la consigna la aprueba el jefe de turno."})
    d, _ = g.write("LEVEL_SP", 72)
    assert d.verdict == DENY and "TOCTOU" in d.rules and "APPR-X" in d.rules
    assert plc.hr[HR["LEVEL_SP"]] == 60


def test_la_vigilancia_sigue_mientras_se_espera_aprobacion(plc, make):
    plc.set(LEVEL_SP=60)
    acted = threading.Event()

    def approver(d, motivo):
        plc.set(V2_OPEN=1, P2_RUN=1, LEVEL=3)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and plc.coils[COIL["P2_RUN"]]:
            time.sleep(0.01)
        if not plc.coils[COIL["P2_RUN"]]:
            acted.set()
        return False

    g = make(approver=approver, supervise=True, supervise_period=0.01)
    d, _ = g.write("LEVEL_SP", 72)
    assert acted.is_set(), "la vigilancia quedó congelada durante la aprobación"
    assert g.interventions >= 1 and d.verdict == APPROVAL


def test_otra_escritura_durante_la_aprobacion_cuenta_para_rate(plc, make):
    plc.set(LEVEL_SP=60)
    waiting, release = threading.Event(), threading.Event()

    def approver(d, motivo):
        waiting.set()
        assert release.wait(3)
        return True

    g = make(approver=approver)
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("a", g.write("LEVEL_SP", 72)))
    t.start()
    assert waiting.wait(3)
    d_b, _ = g.write("LEVEL_SP", 50)  # no queda trabada detrás de la aprobación
    assert d_b.verdict == ALLOW
    release.set()
    t.join(3)
    d_a, _ = out["a"]
    assert d_a.verdict == DENY and "RATE-02" in d_a.rules
    assert plc.hr[HR["LEVEL_SP"]] == 50


# ---------- lo que se decide es lo que se escribe ----------
def test_rampa_con_medios_puntos_no_pasa_el_limite_de_ritmo(plc, make):
    clock = Clock()
    g = make(clock=clock)
    start = plc.hr[HR["P1_SPEED"]]
    for _ in range(30):
        clock.t += 1
        d, _ = g.write("P1_SPEED", plc.hr[HR["P1_SPEED"]] + 1.5)
        if d.verdict == DENY:
            break
    assert d.verdict == DENY and "RATE-01" in d.rules
    assert plc.hr[HR["P1_SPEED"]] - start <= 20


def test_se_decide_sobre_el_valor_redondeado(plc, make):
    plc.set(P1_SPEED=70)
    g = make()
    d, _ = g.write("P1_SPEED", 80.4)  # queda 80 en el registro: está dentro de RANGE-01
    assert d.verdict == ALLOW and d.value == 80 and plc.hr[HR["P1_SPEED"]] == 80
    assert last_log(g)["value_written"] == 80


@pytest.mark.parametrize("value", [0.5, 2, -1, "1", None, math.nan])
def test_coil_solo_acepta_0_o_1(plc, make, value):
    g = make()
    plc.set(V2_OPEN=0)
    d, _ = g.write("V2_OPEN", value)
    assert d.verdict == DENY and d.rules == ["VALOR"]
    assert plc.writes == []


@pytest.mark.parametrize("value", ["60", True, math.nan, math.inf, 70000, -3])
def test_analogico_invalido(plc, make, value):
    g = make()
    d, _ = g.write("P1_SPEED", value)
    assert d.verdict == DENY
    assert plc.writes == []


@pytest.mark.parametrize("value", [1, 1.0, True])
def test_coil_valido(plc, make, value):
    g = make()
    plc.set(V2_OPEN=0)
    d, _ = g.write("V2_OPEN", value)
    assert d.verdict == ALLOW and plc.coils[COIL["V2_OPEN"]] is True


# ---------- lo que ya andaba ----------
def test_tag_desconocido_y_solo_lectura_siguen_bloqueados(plc, make):
    g = make()
    assert g.write("NO_EXISTE", 1)[0].verdict == DENY
    assert g.write("LEVEL", 0)[0].verdict == DENY
    assert plc.writes == []


def test_sin_runggate_registra_el_rechazo_del_plc(plc, make):
    g = make(enabled=False)
    plc.write_mode = "exception"
    d, _ = g.write("HH_BYPASS", 1)
    assert d.verdict == WRITE_FAILED


def test_vigilancia_registra_si_la_parada_se_escribio(plc, make):
    plc.set(V2_OPEN=1, P2_RUN=1, LEVEL=3)
    g = make(supervise=True, supervise_period=0.01)
    deadline = time.monotonic() + 3
    while g.interventions == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    g.close()
    rec = next(e for e in map(__import__("json").loads, g.log.path.read_text(encoding="utf-8").splitlines())
               if e["verdict"] == "INTERVENCION")
    assert rec["write_result"] == {"P2_RUN": "ok"}
