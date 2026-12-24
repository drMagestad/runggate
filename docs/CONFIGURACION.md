# Referencia de la configuración y del validador

*[Read in English](CONFIGURATION.md). Volver al [README](../README.es.md).*

RungGate no sabe nada de una planta en particular: todo lo que sabe del proceso está en tres archivos de `config/`. Esta página describe cada clave de esos archivos y cada código que puede dar el validador. Para el recorrido general (cómo se escribe una política y en qué orden), ver la sección "Configurar una planta" del README.

| Archivo | Qué describe |
| --- | --- |
| `tags.yaml` | Los equipos (PLC) y los tags que ve el agente: dónde está cada uno y si se puede escribir |
| `policy.yaml` | Las reglas, la envolvente segura, el bloqueo de mantenimiento y la vigilancia |
| `model.yaml` | Un modelo simple del proceso, para predecir consecuencias |
| `sello.json` | Los hashes de los tres archivos ya revisados (lo genera el validador, no se edita a mano) |

## `tags.yaml`

### `equipos`

Un mapa `NOMBRE: {...}`, un equipo por PLC. El nombre tiene que ser un identificador (`T1`, `Bomba_Norte`).

| Clave | Obligatoria | Qué es |
| --- | --- | --- |
| `protocolo` | sí | Cómo se habla con el PLC. Hoy solo `modbus` |
| `host`, `port` | sí | Dirección del PLC |
| `max_state_age_ms` | no (250) | Si entre leer el estado y escribir pasa más que esto (por ejemplo, esperando una aprobación), RungGate vuelve a leer y a decidir. Entre 50 y 2000 |
| `timeout_s` | no (1) | Espera máxima de una respuesta. Sin respuesta, la escritura queda como incierta. Entre 0,1 y 10 |
| `supervise_stale_ms` | no (1000) | Si la vigilancia pasa más que esto sin completar un ciclo sobre el equipo, solo se permiten escrituras a la posición segura. Entre 200 y 10000 |
| `latido` | no | `{tag: NOMBRE}`: un registro del equipo, de solo lectura para el agente, donde la vigilancia escribe un contador en cada ciclo |

Un `tags.yaml` anterior a la v0.7, con una sola sección `plc: {host, port, ...}`, se carga como un equipo llamado `plc` (advertencia `CONFIG-LEGACY`).

### `tags`

Un mapa `NOMBRE: {...}`. Los nombres son únicos en todo el archivo y tienen que ser identificadores que no choquen con `new`, `old`, `True`, `False` ni palabras reservadas de Python, porque se usan tal cual en las expresiones de la política.

| Clave | Obligatoria | Qué es |
| --- | --- | --- |
| `equipo` | sí, con `equipos:` | A qué equipo pertenece |
| `table` | sí | `coil` (booleano) o `hr` (registro numérico de 16 bits) |
| `address` | sí | Dirección dentro de la tabla. No se puede repetir en el mismo equipo y tabla |
| `writable` | sí (si falta vale `true`, con advertencia) | Si el agente puede pedir escribirlo. Un tag `writable: false` se bloquea siempre, sin necesidad de reglas |
| `scale` | no (1) | Factor entre el registro y el valor de ingeniería: con `0.1`, el registro 655 es 65,5 |
| `span` | recomendado en tags analógicos | `[mínimo, máximo]` de la escala de ingeniería. El validador lo usa para revisar rangos y envolventes |
| `unit`, `desc` | no | Unidad (hasta 16 caracteres) y descripción (hasta 120). Le llegan al agente, por eso no admiten saltos de línea |

Los tags que no están en `tags.yaml` no existen para RungGate: el agente no los ve y cualquier escritura a un nombre desconocido se bloquea.

## `policy.yaml`

### Expresiones

Las reglas usan expresiones cortas con los nombres de los tags (valor actual), `new` (el valor pedido) y `old` (el valor actual del tag que se escribe). Se admiten números, `True`/`False`, `and`, `or`, `not`, comparaciones (`<`, `<=`, `>`, `>=`, `==`, `!=`, también encadenadas) y aritmética (`+`, `-`, `*`, `/`). Nada más: ni funciones, ni atributos, ni texto. El evaluador es propio y no usa `eval`.

Una regla puede mirar tags de varios equipos (`deny_if: "LEVEL_T2 > 85"` en una regla sobre `P2_RUN`, que es de T1). RungGate lee todos los equipos que necesita antes de decidir.

### `rules`

Toda regla tiene `id` (único), `type`, `tags` (la lista de tags a los que se aplica) y `reason` (el texto que recibe el agente cuando se bloquea). Una escritura se bloquea si **cualquier** regla la bloquea; si ninguna bloquea y alguna pide aprobación, queda pendiente de aprobación.

| Tipo | Claves propias | Bloquea cuando | Ejemplo |
| --- | --- | --- | --- |
| `forbid` | `on_value` (opcional) | Siempre, o solo si el valor pedido es `on_value` | El agente puede poner el bloqueo de mantenimiento pero nunca sacarlo: `tags: [MAINT_MODE]`, `on_value: false` |
| `range` | `min`, `max` | El valor pedido está fuera de `[min, max]` | Velocidad de P1 entre 0 y 80 % |
| `rate` | `max_change`, `window_s` | La suma de los cambios en los últimos `window_s` segundos, más este, supera `max_change` | La velocidad de P1 no cambia más de 20 puntos por minuto |
| `interlock` | `deny_if`, `on_value` (opcional) | `deny_if` es verdadero (y, si está, el valor pedido es `on_value`) | No arrancar P2 con V2 cerrada: `tags: [P2_RUN]`, `on_value: true`, `deny_if: "not V2_OPEN"` |
| `approval` | `when` | No bloquea: si `when` es verdadero, pide aprobación de un operador | Consignas por encima de 70 % |
| `predict` | `hazard`, `horizon_s` | Simulando el proceso con el valor pedido, `hazard` se vuelve verdadero dentro de `horizon_s` segundos | Con esta orden, P2 quedaría en seco antes de 10 s |

`range` y `rate` son para tags analógicos; sobre un coil son un error. Un límite de ritmo no es un tope: sin `range`, subir de a poco llega a cualquier valor (el validador lo detecta).

### `envelope`

Para cada tag analógico escribible, los valores que nunca deberían alcanzarse y de dónde sale el límite. Es la especificación contra la que el validador prueba las reglas.

```yaml
envelope:
  P1_SPEED: {safe_min: 0, safe_max: 80, source: "Curva de la bomba, hoja de datos rev. 3"}
```

Si falta la envolvente de un tag analógico escribible, la política no carga.

### `lockout`

El bloqueo de mantenimiento, uno por equipo: el coil que lo indica y las únicas escrituras permitidas mientras está activo, que tienen que ser paradas.

```yaml
lockout:
  T1: {tag: MAINT_MODE, allow: {P1_RUN: false, P2_RUN: false}}
```

`allow` es también la **posición segura** de cada tag: la que usa RungGate cuando la vigilancia está ciega, cuando tiene que revertir una escritura y la que debería aplicar el PLC si pierde el latido.

### `supervise`

Peligros que la vigilancia sigue mientras los equipos andan, aunque nadie escriba nada.

| Clave | Qué es |
| --- | --- |
| `id`, `reason` | Identificador y texto que queda en el registro |
| `hazard` | Expresión del peligro |
| `horizon_s` | Cuánto hacia adelante se simula en cada ciclo |
| `safe_action` | Qué escribir si el peligro se acerca. Solo coils y solo en el sentido de des-energizar (`P2_RUN: 0`) |

## `model.yaml`

Un modelo simple del proceso. No tiene que ser exacto: tiene que anticipar los peligros con margen.

| Clave | Qué es |
| --- | --- |
| `dt` | Paso de simulación, en segundos de planta |
| `logic` | Lógica del PLC que se repite en cada paso, como asignaciones: `"P1_RUN = P1_RUN and not (LEVEL >= 95 and not HH_BYPASS)"` |
| `derivatives` | Cómo cambia cada variable por segundo: `LEVEL: "2.0 * (P1_SPEED / 100) * P1_RUN - 1.5 * (P2_RUN and V2_OPEN)"` |
| `limits` | Límites físicos de cada variable: `LEVEL: [0, 100]` |

Para cada peligro, RungGate simula solo la parte del modelo que influye en él.

## El validador

```bash
python -m runggate.validate                     # revisa config/ y muestra los hallazgos
python -m runggate.validate --strict            # las advertencias también hacen fallar (así corre el CI)
python -m runggate.validate --format json       # salida para otras herramientas
python -m runggate.validate --sellar            # si no hay errores, escribe config/sello.json
python -m runggate.validate --tags T --policy P --model M   # otros archivos
```

Código de salida: 0 sin errores, 1 advertencias con `--strict`, 2 errores. RungGate corre el mismo validador al arrancar y no arranca con errores ni con un sello que no coincide.

Cada hallazgo tiene un nivel: **ERROR** (la configuración no carga), **ADVERTENCIA** (carga, pero algo está mal o falta; con `--strict` falla) e **INFO** (para tener en cuenta). Si hay errores de estructura, no se hacen los análisis de alcanzabilidad, bloqueo y reglas muertas (`SEMANTIC-SKIPPED`).

### Códigos

**Archivos y estructura**

| Código | Nivel | Qué significa |
| --- | --- | --- |
| `YAML-INVALID` | error | El archivo no es YAML válido, o tiene claves repetidas |
| `TAGS-INVALID`, `TAG-INVALID` | error | Falta la sección de tags, o un tag está mal definido (tabla, dirección, escala, span) |
| `TAG-RESERVED-NAME` | error | El nombre del tag no sirve como nombre en una expresión |
| `TAG-DUP-ADDRESS` | error | Dos tags en la misma dirección del mismo equipo |
| `TAG-TEXT-UNSAFE` | error | `desc` o `unit` demasiado largos o con saltos de línea (le llegan al agente) |
| `SPAN-NOT-REPRESENTABLE` | error | El span no entra en un registro de 16 bits con esa escala |
| `NO-SPAN` | advertencia | Tag analógico escribible sin escala de ingeniería |
| `IMPLICIT-WRITABLE` | advertencia | Tags sin `writable` declarado (valen `true`) |
| `PLC-INVALID`, `EQUIPO-INVALID` | error | Un equipo mal definido: claves desconocidas, puerto, tiempos fuera de rango, protocolo no soportado |
| `EQUIPO-UNKNOWN` | error | Un tag sin equipo, o con un equipo que no existe |
| `CONFIG-LEGACY` | advertencia | Formato anterior a la v0.7 (`plc:` en lugar de `equipos:`) |
| `HEARTBEAT-INVALID` | error | El tag de latido no existe, es de otro equipo o no es un registro numérico sin escala |
| `HEARTBEAT-WRITABLE` | error | El tag de latido es escribible: el agente podría falsificarlo |
| `POLICY-INVALID`, `POLICY-UNKNOWN-KEY` | error | La política no es un mapa, no tiene reglas o tiene secciones desconocidas |
| `RULE-INVALID`, `RULE-MISSING-KEY`, `RULE-UNKNOWN-KEY` | error | Una regla mal formada: falta una clave, sobra una, un valor no tiene el tipo correcto |
| `RULE-UNKNOWN-TYPE` | error | Tipo de regla desconocido (el motor la ignoraría en silencio) |
| `RULE-DUP-ID`, `SUP-DUP-ID` | error | Dos reglas con el mismo `id` |
| `RULE-UNKNOWN-TAG` | error | La regla se aplica a un tag que no existe |
| `RULE-READONLY-TAG` | advertencia | La regla se aplica a un tag de solo lectura: nunca se evalúa |
| `RULE-TYPE-MISMATCH` | error | Una regla `range` o `rate` sobre un coil |
| `RANGE-EMPTY` | error | `min` mayor que `max`: bloquea todo |
| `EXPR-INVALID`, `EXPR-UNKNOWN-NAME` | error | Una expresión con sintaxis inválida, construcciones no permitidas o nombres que no son tags |
| `EXPR-DIV` | advertencia | División por algo que puede ser cero |
| `PREDICT-NO-MODEL`, `SUP-NO-MODEL` | error | Reglas predictivas o vigilancia sin `model.yaml` (el motor las apagaría en silencio) |
| `SUP-INVALID`, `SUP-MISSING-KEY`, `SUP-UNKNOWN-KEY`, `SUP-UNKNOWN-TAG` | error | Una entrada de vigilancia mal formada |
| `SUP-SAFE-ACTION` | error | La acción segura no es una parada: escribe un analógico o energiza algo |
| `MODEL-INVALID`, `MODEL-UNKNOWN-NAME` | error | El modelo mal formado o con variables que no son tags |
| `ENV-INVALID`, `ENV-UNKNOWN-TAG` | error | Una envolvente mal formada o sobre un tag que no existe |
| `ENV-READONLY-TAG` | advertencia | Envolvente para un tag de solo lectura: no se usa |
| `ENV-NO-SOURCE` | advertencia | Falta decir de dónde sale el límite |
| `ENV-OUTSIDE-SPAN` | advertencia | La envolvente sale de la escala del tag |
| `LOTO-INVALID`, `LOCKOUT-EQUIPO` | error | Un bloqueo de mantenimiento mal formado, o que permite escrituras de otro equipo o que no son paradas |

**Huecos y contradicciones** (se buscan con el motor real, recorriendo los estados que importan)

| Código | Nivel | Qué significa |
| --- | --- | --- |
| `ENV-MISSING` | error | Un tag analógico escribible sin envolvente: no hay contra qué probar sus reglas |
| `ENV-REACHABLE` | error | Hay una secuencia de escrituras permitidas (encadenadas en el tiempo o con aprobación) que lleva el tag fuera de la envolvente. Muestra la secuencia |
| `RANGE-MISSING` | error | Un tag con envolvente pero sin regla `range`: solo lo frena el ritmo, que no es un tope |
| `RANGE-FULL-SCALE` | advertencia | Un rango igual a la escala completa del tag: no limita nada |
| `TAG-UNCOVERED` | error | Un tag escribible sin ninguna regla |
| `LOTO-COVERAGE` | error | Con el bloqueo de mantenimiento activo, alguna escritura que no es una parada pasa. Muestra el estado |
| `LOTO-STOP-BLOCKED` | advertencia | Con el bloqueo activo, una parada permitida queda bloqueada por otra regla |
| `LOTO-UNDECLARED` | advertencia | Un equipo sin bloqueo de mantenimiento declarado |
| `RULE-NEVER-FIRES` | advertencia | Una regla que nunca se activa con los valores posibles: no hace nada |
| `RULE-ALWAYS-FIRES` | advertencia | Una regla que se activa siempre: el tag queda bloqueado o siempre pide aprobación |
| `APPROVAL-SHADOWED` | advertencia | Una aprobación que nunca se pide porque otra regla prohíbe siempre el tag |
| `EVAL-ERROR` | error | El motor falla al evaluar una regla en algún estado posible |
| `ANALYSIS-TRUNCATED` | error | Demasiadas combinaciones para demostrar que no hay huecos. Fail-closed: no se da por buena |
| `FORBID-ONLY` | info | Un tag que solo tiene un `forbid` incondicional: conviene declararlo `writable: false` |
| `RATE-VOLATILE` | info | Recordatorio: el ritmo cuenta solo escrituras que pasaron por RungGate, y no es un tope de valor |
| `SEMANTIC-SKIPPED` | info | Con errores de estructura no se hacen los análisis de esta tabla |

**Sello**

| Código | Nivel | Qué significa |
| --- | --- | --- |
| `SEAL-MISSING` | advertencia (error al arrancar) | No hay sello: la configuración no se revisó y selló |
| `SEAL-INVALID` | advertencia (error al arrancar) | El sello no se puede leer |
| `SEAL-MISMATCH` | advertencia (error al arrancar) | Un archivo cambió después de sellarse |
| `SEALED` | info | Con `--sellar`: se escribió el sello de la configuración recién validada |
