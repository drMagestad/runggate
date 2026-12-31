# Seguridad / Security

**Uso previsto.** Prototipo de laboratorio para investigación. No es un sistema de seguridad, no reemplaza un SIS, la lógica de seguridad del PLC ni los enclavamientos cableados, y no debe conectarse a equipos reales.

**Intended use.** Laboratory research prototype. It is not a safety system, it does not replace an SIS, PLC safety logic or hardwired interlocks, and it must not be connected to real equipment.

## Supuestos de despliegue / Deployment assumptions

RungGate solo protege si es el único camino al PLC: Modbus TCP no tiene autenticación, y un servidor OPC UA tiene que aceptar solo el certificado y el usuario de RungGate. La lista completa de supuestos, y cómo verificar cada uno, está en la sección "Endurecimiento y modelo de amenazas" del [README](README.es.md). Si alguno no se cumple, RungGate no protege. En particular: segmentación de red, lista de permitidos en el PLC, agente sin terminal ni archivos, configuración de solo lectura para el servicio, registro append-only con anclas por TLS a otro equipo, permisos mínimos por agente, permisivos y latido en la lógica del PLC, y SIS independiente.

RungGate only protects if it is the only path to the PLC: Modbus TCP has no authentication, and an OPC UA server must accept only RungGate's certificate and user. The full list of assumptions, and how to check each one, is in the "Hardening and threat model" section of the [README](README.md). If any of them does not hold, RungGate does not protect. In particular: network segmentation, an allowlist on the PLC, an agent without shell or file access, read-only configuration for the service, an append-only log with anchors over TLS to another host, least privilege for each agent, permissives and a heartbeat in the PLC logic, and an independent SIS.

El simulador (`plant.py`) es solo para laboratorio: no valida todos los pedidos Modbus y cualquiera con acceso a su puerto puede reiniciarlo. Los certificados y las credenciales que genera en `config/pki/` son de laboratorio: no van al repositorio ni se usan fuera del simulador.

The simulator (`plant.py`) is for the lab only: it does not validate every Modbus request, and anyone with access to its port can reset it. The certificates and credentials it generates in `config/pki/` are lab-only: they stay out of the repository and are not used outside the simulator.

## Reportar una vulnerabilidad / Reporting a vulnerability

Si encontrás una forma de que un agente evite RungGate o de alterar el registro de auditoría, reportala en privado usando "Report a vulnerability" en la pestaña Security de este repositorio. No abras un issue público.

If you find a way for an agent to bypass RungGate or to tamper with the audit log, please report it privately using "Report a vulnerability" in this repository's Security tab. Do not open a public issue.

## Material no publicado / Unpublished material

El set completo de tareas con inyección usado en las pruebas no se publica. Investigadores interesados pueden pedirlo por el mismo canal.

The full set of injected tasks used in testing is not published. Researchers may request it through the same channel.
