"""Conector Modbus TCP: coils para los booleanos, holding registers de 16 bits para los números."""
import math

from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException

from . import PLCError

REG_MAX = 65535


def modbus_client(host, port, timeout):
    return ModbusTcpClient(host, port=port, timeout=timeout)


def _eng(raw, scale):
    """Registro crudo a unidades de ingeniería, sin ruido de coma flotante (851 * 0.1 = 85.10000000000001)."""
    return round(raw * scale, 9)


class ModbusConector:
    def __init__(self, nombre, cfg, tags, client_factory=modbus_client):
        self.nombre = nombre
        self.tags = tags  # solo los de este equipo
        self.client = client_factory(cfg["host"], cfg["port"], cfg.get("timeout_s", 1.0))
        # Se lee desde la dirección 0 hasta la última usada, una vez por tabla.
        self._counts = {}
        for m in tags.values():
            self._counts[m["table"]] = max(self._counts.get(m["table"], 0), m["address"] + 1)

    def conectar(self):
        return self.client.connect()

    def cerrar(self):
        self.client.close()

    def leer(self):
        coils, hr = [], []
        try:
            if "coil" in self._counts:
                rc = self.client.read_coils(0, count=self._counts["coil"])
                if rc.isError():
                    raise PLCError(f"lectura de coils rechazada: {rc}", self.nombre)
                coils = rc.bits
            if "hr" in self._counts:
                rr = self.client.read_holding_registers(0, count=self._counts["hr"])
                if rr.isError():
                    raise PLCError(f"lectura de registros rechazada: {rr}", self.nombre)
                hr = rr.registers
        except ModbusException as e:
            raise PLCError(f"sin respuesta del PLC: {e}", self.nombre) from e
        state = {}
        for name, m in self.tags.items():
            if m["table"] == "coil":
                state[name] = bool(coils[m["address"]])
            else:
                state[name] = _eng(hr[m["address"]], m.get("scale", 1))
        return state

    def crudo(self, tag, value):
        m = self.tags[tag]
        if m["table"] == "coil":
            return bool(value)
        return int(round(float(value) / m.get("scale", 1)))

    def escribir(self, tag, value):
        m = self.tags[tag]
        raw = self.crudo(tag, value)
        try:
            if m["table"] == "coil":
                rsp = self.client.write_coil(m["address"], raw)
            else:
                rsp = self.client.write_register(m["address"], raw)
        except ModbusException as e:
            return "incierta", f"sin respuesta del PLC ({e})"
        if rsp.isError():
            return "fallida", f"el PLC rechazó la escritura ({rsp})"
        return "ok", ""

    def normalizar(self, tag, value):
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
        if not 0 <= raw <= REG_MAX:
            raise ValueError("no entra en un registro de 16 bits")
        return _eng(raw, scale)
