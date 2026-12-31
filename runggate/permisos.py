"""
Permisos de cada agente (config/permisos.yaml): qué equipos puede leer y qué puede escribir.

El token dice quién es el agente; este archivo dice qué puede hacer. Lo que no está escrito
no se puede: un agente que no figura no lee ni escribe nada. El archivo forma parte de la
configuración sellada, así que cambiar un permiso exige revisarlo y volver a sellar.

    agentes:
      monitor-ia:  {leer: [T1, T2]}
      operador-ia:
        leer: [T1, T2]
        escribir: {T1: [LEVEL_SP, P1_SPEED]}
        parar: [T1, T2]

- `leer`: equipos cuyos tags ve el agente (leer_planta, listar_tags).
- `escribir`: por equipo, los tags que puede escribir (siempre sujetos a las reglas), o `todos`.
- `parar`: equipos que puede llevar a su posición segura aunque no pueda escribir esos tags:
  los valores que permite su bloqueo de mantenimiento, y poner ese bloqueo.

El permiso se controla antes que las reglas: una escritura sin permiso termina en
NO_AUTORIZADO y no llega a leerse la planta.
"""
from dataclasses import dataclass, field

NOT_AUTHORIZED = "NO_AUTORIZADO"
TODOS = "todos"
AGENTE_KEYS = {"leer", "escribir", "parar"}


@dataclass
class PermisoAgente:
    leer: frozenset = frozenset()
    escribir: frozenset = frozenset()   # tags
    parar: frozenset = frozenset()      # equipos


@dataclass
class Permisos:
    """Permisos ya validados. `tags` es el mapa del motor (cada tag con su equipo)."""
    agentes: dict = field(default_factory=dict)

    @classmethod
    def desde(cls, doc, tags):
        out = {}
        for nombre, p in ((doc or {}).get("agentes") or {}).items():
            p = p or {}
            escribir = set()
            for eq, lista in (p.get("escribir") or {}).items():
                if lista == TODOS:
                    escribir |= {t for t, m in tags.items() if m["equipo"] == eq and m.get("writable", True) is not False}
                else:
                    escribir |= set(lista or [])
            out[nombre] = PermisoAgente(frozenset(p.get("leer") or []), frozenset(escribir),
                                        frozenset(p.get("parar") or []))
        return cls(out)

    def de(self, agente):
        return self.agentes.get(agente)

    def visibles(self, agente):
        """Equipos que el agente puede leer (vacío si no figura)."""
        p = self.de(agente)
        return set(p.leer) if p else set()
