# Referencia de la configuración y del validador

*[Read in English](CONFIGURATION.md). Volver al [README](../README.es.md).*

RungGate no sabe nada de una planta en particular: todo lo que sabe del proceso, y lo que puede hacer cada agente, está en cuatro archivos de `config/`. Esta página describe cada clave de esos archivos y cada código que puede dar el validador. Para el recorrido general (cómo se escribe una política y en qué orden), ver la sección "Configurar una planta" del README.

| Archivo | Qué describe |
| --- | --- |
| `tags.yaml` | Los equipos (PLC) y los tags que ve el agente: dónde está cada uno y si se puede escribir |
| `policy.yaml` | Las reglas, la envolvente segura, el bloqueo de mantenimiento y la vigilancia |
| `model.yaml` | Un modelo simple del proceso, para predecir consecuencias |
| `permisos.yaml` | Qué equipos lee, qué tags escribe y qué equipos puede parar cada agente |
| `sello.json` | Los hashes de los cuatro archivos ya revisados (lo genera el validador, no se edita a mano) |

## `tags.yaml`

### `equipos`

Un mapa `NOMBRE: {...}`, un equipo por PLC. El nombre tiene que ser un identificador (`T1`, `Bomba_Norte`).

| Clave | Obligatoria | Qué es |
| --- | --- | --- |
| `protocolo` | sí | Cómo se habla con el PLC: `modbus` u `opcua` |
| `host`, `port` | sí, con Modbus | Dirección del PLC |
| `max_state_age_ms` | no (250) | Si entre leer el estado y escribir pasa más que esto (por ejemplo, esperando una aprobación), RungGate vuelve a leer y a decidir. Entre 50 y 2000 |
| `timeout_s` | no (1) | Espera máxima de una respuesta. Sin respuesta, la escritura queda como incierta. Entre 0,1 y 10 |
| `supervise_stale_ms` | no (1000) | Si la vigilancia pasa más que esto sin completar un ciclo sobre el equipo, solo se permiten escrituras a la posición segura. Entre 200 y 10000 |
| `latido` | no | `{tag: NOMBRE}`: un registro del equipo, de solo lectura para el agente, donde la vigilancia escribe un contador en cada ciclo |
| `modo` | no (`control`) | `control` o `sombra`. En sombra RungGate lee y decide, pero no escribe nada en el equipo, ni el latido (ver el README) |

Con `protocolo: opcua`, en lugar de `host` y `port`:

| Clave | Obligatoria | Qué es |
| --- | --- | --- |
| `url` | sí | Dirección del servidor: `opc.tcp://host:puerto/ruta` |
| `seguridad` | sí | `{politica, modo}`. `modo` tiene que ser `SignAndEncrypt`; `politica`, una de `Aes256_Sha256_RsaPss`, `Aes128_Sha256_RsaOaep` o `Basic256Sha256` |
| `certificado_servidor` | sí | Certificado (DER) del servidor, fijado: RungGate no habla con otro. Ruta relativa a la carpeta de `tags.yaml` |
| `huella_sha256` | recomendada fuera del laboratorio | Huella SHA-256 del certificado del servidor. Así el certificado queda dentro del sello |
| `certificado_cliente`, `clave_cliente` | sí | Certificado (DER) y clave privada (PEM, cifrada) de RungGate. Se generan con `python -m runggate.pki cliente --dir <carpeta>` |
| `clave_cliente_env` | no (`RUNGGATE_OPCUA_CLAVE_CERT`) | Variable de entorno con la contraseña de la clave privada |
| `usuario_env`, `contrasena_env` | sí | Variables de entorno con el usuario y la contraseña de la sesión. Nunca sesión anónima |

`max_state_age_ms`, `timeout_s`, `supervise_stale_ms` y `latido` funcionan igual que con Modbus. Un certificado distinto del fijado, vencido, un nodo que no existe o de otro tipo, o una variable de entorno que falta dejan el equipo **inutilizable** (ver el README).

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

En un equipo OPC UA, `table`, `address` y `scale` se reemplazan por `nodo` (el NodeId, por ejemplo `"ns=2;s=T2.P3_RUN"`) y `ua_tipo` (`Boolean`, `Int16`, `UInt16`, `Int32`, `UInt32`, `Float` o `Double`). RungGate verifica al conectar que cada nodo exista y sea de ese tipo. El latido tiene que ser `UInt16`, `UInt32` o `Int32`.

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

### `sis`

Un mapa `EQUIPO: {...}` con el estado del SIS de cada equipo que lo informa.

| Clave | Obligatoria | Qué es |
| --- | --- | --- |
| `sano` | sí | Tag booleano, de solo lectura, del mismo equipo: verdadero si el SIS está sano (sin bypass y sin falla) |
| `motivo` | sí | Texto que recibe el agente cuando se bloquea por el SIS (hasta 120 caracteres) |
| `permitido` | no (las paradas de `lockout`, más poner el bloqueo) | `TAG: valor`: las únicas escrituras que pasan mientras el SIS no está sano o no se puede leer. Es el estado seguro del equipo, y lo define el ingeniero para cada proceso |

RungGate nunca escribe el tag `sano`: el validador rechaza que lo escriban `permitido`, `lockout`, la vigilancia o el latido.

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

## `permisos.yaml`

Qué puede hacer cada agente. El token dice quién es; este archivo, qué puede hacer. Lo que no está escrito no se puede: un agente que no figura no lee ni escribe nada. Es parte de la configuración sellada.

```yaml
agentes:
  agente:                  # el nombre con que se creó el token
    leer: [T1, T2]
    escribir:
      T1: [P1_RUN, P2_RUN, V2_OPEN, MAINT_MODE, P1_SPEED, LEVEL_SP]
      T2: [P3_RUN, V3_OPEN, MAINT_MODE_T2]
    parar: [T1, T2]
  monitor:
    leer: [T1, T2]
```

| Clave | Qué es |
| --- | --- |
| `agentes` | Un mapa `NOMBRE: {...}`. El nombre es el del token: entre 1 y 64 caracteres, letras, números, `_`, `.` y `-` |
| `leer` | Equipos cuyos tags ve el agente en `leer_planta` y `listar_tags` |
| `escribir` | Por equipo, la lista de tags que puede escribir. Las reglas se aplican igual: el permiso solo dice que puede pedirlo. `todos` vale, pero el validador avisa, porque incluye los tags que se agreguen después |
| `parar` | Equipos que puede llevar a su posición segura (lo que permite su bloqueo de mantenimiento, y poner el bloqueo) aunque no tenga esos tags en `escribir` |

Una escritura sin permiso devuelve `NO_AUTORIZADO`, queda en el registro y no se miran las reglas. Un tag de solo lectura o inexistente sigue el camino de siempre: lo bloquean las reglas. La vigilancia de RungGate para equipos por su cuenta, sin mirar los permisos de ningún agente.

**Tokens.** `python -m runggate.tokens nuevo --agente NOMBRE` crea el token (vence a los 90 días; `--vence-dias N` para otro plazo, hasta 3650). `listar` muestra cada agente con su vencimiento, y `revocar --agente NOMBRE` lo saca. RungGate vuelve a leer el archivo cuando cambia, así que la revocación vale desde el pedido siguiente. Si el archivo no se puede leer, rechaza a todos los agentes hasta que se arregle. 7 días antes del vencimiento queda `TOKEN_POR_VENCER` en el registro, y al vencer, `TOKEN_VENCIDO`.

## El validador

```bash
python -m runggate.validate                     # revisa config/ y muestra los hallazgos
python -m runggate.validate --strict            # las advertencias también hacen fallar (así corre el CI)
python -m runggate.validate --format json       # salida para otras herramientas
python -m runggate.validate --sellar            # si no hay errores, escribe config/sello.json
python -m runggate.validate --conectar          # además se conecta a cada equipo: certificados, credenciales, nodos y tipos
python -m runggate.validate --tags T --policy P --model M --permisos A   # otros archivos
python -m runggate.validate --tokens ~/.config/runggate/tokens.json      # cruza permisos y tokens
python -m runggate.validate --ancla tls://<colector>:6514 --ancla-ca <cert>   # revisa el destino de las anclas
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
| `MODE-INVALID` | error | `modo` no es `control` ni `sombra` |
| `MODE-SHADOW` | info | El equipo está en modo sombra: RungGate no escribe nada en él |
| `SHADOW-HEARTBEAT` | advertencia | Un equipo en sombra con latido declarado: RungGate no lo escribe, así que el corte por latido del PLC tiene que estar desarmado |
| `OPCUA-NODE-INVALID` | error | Un tag OPC UA con un `nodo` que no es un NodeId o un `ua_tipo` desconocido |
| `UA-TYPE-SPAN` | error | El span no entra en el tipo entero declarado |
| `OPCUA-SECURITY` | error | Política de seguridad débil, desconocida o sin cifrado |
| `OPCUA-CERT` | error | Ruta de certificado o clave mal declarada, o una huella que no es SHA-256 |
| `OPCUA-CREDENTIALS` | error | Las credenciales no se declaran como nombres de variables de entorno |
| `OPCUA-CERT-NOT-SEALED` | advertencia | Servidor OPC UA fuera de esta máquina sin `huella_sha256`: el certificado no queda en el sello |
| `PLC-UNENCRYPTED` | advertencia | PLC Modbus fuera de esta máquina: Modbus no cifra ni autentica, y eso lo tiene que resolver la red |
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
| `SIS-INVALID` | error | Una entrada de `sis` mal formada: equipo inexistente, tag que no es booleano o es de otro equipo, `permitido` con tags o valores inválidos |
| `SIS-WRITABLE` | error | El tag del estado del SIS es escribible: el agente podría falsificarlo |
| `SIS-TAG-WRITTEN` | error | Algo de RungGate (`permitido`, bloqueo, vigilancia o latido) escribiría el tag del SIS |
| `SIS-NOTHING-ALLOWED` | advertencia | Con el SIS no sano no se permitiría ninguna escritura, ni siquiera parar |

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

**Permisos y tokens**

| Código | Nivel | Qué significa |
| --- | --- | --- |
| `PERMS-MISSING` | error | No hay `permisos.yaml`: sin él ningún agente puede hacer nada, así que RungGate no arranca |
| `PERMS-INVALID` | error | El archivo no tiene la forma esperada (nombre de agente, claves, listas) |
| `PERMS-UNKNOWN-EQUIPO` | error | Un permiso sobre un equipo que no existe |
| `PERMS-UNKNOWN-TAG` | error | Un permiso de escritura sobre un tag que el equipo no tiene |
| `PERMS-NOT-WRITABLE` | error | Un permiso de escritura sobre un tag de solo lectura |
| `PERMS-NO-READ` | error | Puede escribir o parar un equipo que no puede leer: sin ver la planta no se opera |
| `PERMS-WILDCARD` | advertencia | `escribir: {EQUIPO: todos}`: incluye también los tags que se agreguen después |
| `PERMS-NO-SAFE` | advertencia | `parar` sobre un equipo sin posición segura declarada (`lockout.allow`): no le permite nada |
| `PERMS-EMPTY` | advertencia | Un agente que no puede hacer nada |
| `PERMS-TOKEN-SIN-PERMISOS` | advertencia | Con `--tokens`: un token de un agente que no figura en `permisos.yaml` (se autentica, pero no puede hacer nada) |
| `PERMS-SIN-TOKEN` | info | Con `--tokens`: un agente con permisos que todavía no tiene token |
| `TOKENS-INVALID` | error | Con `--tokens`: el archivo de tokens no se puede leer |

**Anclas del registro** (con `--ancla`, o `RUNGGATE_ANCLA` en el entorno)

| Código | Nivel | Qué significa |
| --- | --- | --- |
| `ANCHOR-INVALID` | error | El destino no se entiende. Para TLS: `tls://host:puerto` |
| `ANCHOR-TLS-NO-CA` | error | Con `tls://` hace falta el certificado del colector (`--ancla-ca` o `RUNGGATE_ANCLA_CA`) |
| `ANCHOR-CA-INVALID` | error | El certificado del colector no se puede leer |
| `ANCHOR-UDP` | advertencia | Anclas por syslog UDP: no se sabe si llegan y no se autentica el origen. Solo para el laboratorio |
| `ANCHOR-LOCAL` | info | Anclas al syslog de la misma máquina: quien la controle puede borrarlas también |
| `ANCHOR-TLS` | info | Anclas por syslog sobre TLS al colector indicado |

**Conexión** (solo con `--conectar`)

| Código | Nivel | Qué significa |
| --- | --- | --- |
| `EQUIPO-UNUSABLE` | error | RungGate dejaría el equipo inutilizable: certificado distinto o vencido, nodo inexistente o de otro tipo, variable de entorno que falta. Dice el motivo |
| `CONNECT-FAILED` | error | El equipo no responde, rechaza la sesión o no se puede leer |
| `CONNECT-OK` | info | El equipo conecta y se leen todos sus tags |
