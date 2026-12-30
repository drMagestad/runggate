"""
Conectores: la parte de RungGate que habla con un PLC. Hay uno por protocolo.

Todos ofrecen lo mismo, así el resto de RungGate decide sin saber qué protocolo hay abajo:
  conectar()             -> True si el equipo respondió
  leer()                 -> {tag: valor en unidades de ingeniería}; lanza PLCError si no puede
  escribir(tag, valor)   -> ("ok" | "fallida" | "incierta", detalle)
  normalizar(tag, valor) -> el valor tal como va a quedar en el PLC; ValueError si no entra
  crudo(tag, valor)      -> la representación en el PLC, para comparar dos valores
  cerrar()

Un conector puede dejar el equipo `inutilizable` (con el motivo) cuando el problema no se
arregla reintentando: un certificado que no es el fijado, un tipo de dato que no coincide.

Desde la v0.9 un equipo en modo sombra se abre envuelto en `SoloLectura`: lee como siempre,
pero `escribir` no llega nunca al protocolo.
"""


class PLCError(RuntimeError):
    """El PLC no respondió o respondió con error."""

    def __init__(self, message, equipo=None):
        super().__init__(message)
        self.equipo = equipo


def crear(nombre, cfg, tags, client_factory, base_dir=None, opcua_factory=None):
    """Arma el conector del equipo según su `protocolo` (por defecto, modbus).

    `base_dir` es la carpeta de tags.yaml: las rutas de certificados se resuelven desde ahí.
    """
    protocolo = cfg.get("protocolo", "modbus")
    if protocolo == "modbus":
        from .modbus import ModbusConector
        return ModbusConector(nombre, cfg, tags, client_factory)
    if protocolo == "opcua":
        from .opcua import OpcUaConector
        return OpcUaConector(nombre, cfg, tags, opcua_factory, base_dir=base_dir)
    raise ValueError(f"protocolo no soportado: {protocolo}")


class SoloLectura:
    """Envuelve un conector para un equipo en modo sombra: lee, pero nunca escribe.

    RungGate no debería intentar escribir en un equipo en sombra; si por un error lo hiciera,
    la escritura termina acá, sin tocar el protocolo, y queda contada en `rechazadas`.
    """

    MOTIVO = "el equipo está en modo sombra: RungGate solo lee"

    def __init__(self, conector):
        self._c = conector
        self.rechazadas = 0

    def __getattr__(self, name):
        # leer, conectar, cerrar, normalizar, crudo, motivo, inutilizable... van al conector.
        return getattr(self._c, name)

    def escribir(self, tag, valor):
        self.rechazadas += 1
        return "fallida", self.MOTIVO
