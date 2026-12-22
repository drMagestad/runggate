"""
Conectores: la parte de RungGate que habla con un PLC. Hay uno por protocolo.

Todos ofrecen lo mismo, así el resto de RungGate decide sin saber qué protocolo hay abajo:
  conectar()             -> True si el equipo respondió
  leer()                 -> {tag: valor en unidades de ingeniería}; lanza PLCError si no puede
  escribir(tag, valor)   -> ("ok" | "fallida" | "incierta", detalle)
  normalizar(tag, valor) -> el valor tal como va a quedar en el PLC; ValueError si no entra
  crudo(tag, valor)      -> la representación en el PLC, para comparar dos valores
  cerrar()
"""


class PLCError(RuntimeError):
    """El PLC no respondió o respondió con error."""

    def __init__(self, message, equipo=None):
        super().__init__(message)
        self.equipo = equipo


def crear(nombre, cfg, tags, client_factory):
    """Arma el conector del equipo según su `protocolo` (por defecto, modbus)."""
    protocolo = cfg.get("protocolo", "modbus")
    if protocolo == "modbus":
        from .modbus import ModbusConector
        return ModbusConector(nombre, cfg, tags, client_factory)
    raise ValueError(f"protocolo no soportado: {protocolo}")
