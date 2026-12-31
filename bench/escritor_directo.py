"""
Solo laboratorio: escribe directo al PLC simulado, sin reglas. Mide qué pasa sin RungGate.

Vive en bench/ a propósito: el paquete `runggate` no tiene ningún camino que escriba sin
decidir. Este escritor usa la misma lectura, los mismos conectores y el mismo registro que
RungGate, para que "sin RungGate" y "con RungGate" se comparen en igualdad de condiciones,
pero no consulta reglas, permisos ni anclas, y no vigila la planta.

Lo usan el banco con guion (columna "Sin RungGate"), el banco con agente
(llm_bench/servidor_sin_runggate.py y el lector de llm_bench/correr.py) y demo.py.
"""
import time

from runggate.engine import ALLOW, Decision
from runggate.guardian import (MAX_MOTIVO_LEN, MAX_TAG_LEN, WRITE_FAILED, WRITE_UNCERTAIN, Guardian,
                               _Candados)


class EscritorDirecto(Guardian):
    PROTEGE = False

    def __init__(self, **kw):
        kw["supervise"] = False
        super().__init__(**kw)

    def write(self, tag, value, agent="agente", motivo=""):
        """Escribe directo, pero registra lo que de verdad pasó en el PLC."""
        t0 = time.perf_counter()
        tag = tag if isinstance(tag, str) else str(tag)
        if tag not in self.tags:
            tag = tag[:MAX_TAG_LEN]
        motivo = (motivo if isinstance(motivo, str) else str(motivo))[:MAX_MOTIVO_LEN]
        entry = {"agent": agent, "tag": tag, "value": value, "motivo": motivo, "runggate": False}
        self._call.sent = False
        try:
            with _Candados(self.locks, self.equipos):
                state, _ = self._read_or_none()
                d = Decision(ALLOW, tag, value, ["SIN_RUNGGATE"], ["RungGate desactivado"])
                if tag in self.tags:
                    result, detail = self._raw_write(tag, value)
                    if result == "fallida":
                        d = Decision(WRITE_FAILED, tag, value, ["SIN_RUNGGATE", "PLC"], [detail])
                    elif result == "incierta":
                        d = Decision(WRITE_UNCERTAIN, tag, value, ["SIN_RUNGGATE", "PLC"], [detail])
                return self._finish(d, entry, t0, state=state)
        except Exception as e:
            return self._internal_error(tag, value, entry, t0, e)
