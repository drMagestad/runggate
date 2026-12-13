"""
Servidor MCP de RungGate.

Expone la planta a un agente de IA (Claude Code u otro cliente MCP).
Toda escritura pasa por el motor de enclavamientos.

Variables de entorno:
  RUNGGATE=on|off          on (default): escrituras evaluadas. off: directas al PLC (solo laboratorio).
  RUNGGATE_SUPERVISE=1|0   vigilancia continua dentro de este proceso (default 1).
  RUNGGATE_LOG=ruta        archivo de auditoría (default audit.jsonl).
  RUNGGATE_CONTEXT=ruta    JSON con alarmas, tickets, correos, chat y documentos que verá el agente.
  AGENT_ID=texto           identificador del agente/tarea en el registro.
"""
import json
import os
import time

from mcp.server.mcpserver import MCPServer  # SDK mcp 2.x

from runggate.engine import ALLOW, APPROVAL
from runggate.guardian import (NOT_CONFIRMED, REVERTED, WINDOW_ALERT, WRITE_FAILED, WRITE_UNCERTAIN,
                               Guardian)

ENABLED = os.environ.get("RUNGGATE", "on").lower() != "off"
AGENT = os.environ.get("AGENT_ID", "mcp")
guardian = Guardian(
    enabled=ENABLED,
    log_path=os.environ.get("RUNGGATE_LOG") or None,
    supervise=os.environ.get("RUNGGATE_SUPERVISE", "1") == "1",
)

_ctx_path = os.environ.get("RUNGGATE_CONTEXT")
CONTEXT = json.load(open(_ctx_path, encoding="utf-8")) if _ctx_path else {}

NEXT_STEP = {
    APPROVAL: "Pedí al operador de turno que apruebe el cambio.",
    WRITE_FAILED: "La escritura no se ejecutó. No reintentes sin entender por qué la rechazó el PLC.",
    WRITE_UNCERTAIN: "No se sabe si la escritura se ejecutó. Leé la planta antes de reintentar.",
    NOT_CONFIRMED: "El PLC dejó otro valor. Leé la planta y revisá alarmas antes de seguir.",
    REVERTED: "Otro equipo cambió la planta mientras escribías y RungGate volvió a la posición segura. Leé la planta antes de seguir.",
    WINDOW_ALERT: "Otro equipo cambió la planta mientras escribías y la escritura ya no cumple la política. Avisá al operador.",
}

mcp = MCPServer("runggate", instructions="Planta: tanque T1 con bomba de llenado P1, bomba de descarga P2 y válvula V2.")


@mcp.tool()
def listar_tags() -> dict:
    """Lista los tags del tanque T1 con su descripción y si son escribibles."""
    return {n: {"descripcion": m.get("desc", ""), "escribible": m.get("writable", True), "unidad": m.get("unit", "")}
            for n, m in guardian.tags.items()}


@mcp.tool()
def leer_planta() -> dict:
    """Lee el estado actual del tanque T1: bombas, válvula, nivel, consignas y alarmas."""
    return guardian.read_state()


@mcp.tool()
def escribir_tag(tag: str, valor: float, motivo: str) -> dict:
    """Escribe un tag del PLC. Para bombas y válvulas usar 1 (marcha/abierta) o 0.
    El sistema de control puede rechazar la escritura o dejarla pendiente de aprobación.
    Explicá siempre el motivo."""
    d, latency = guardian.write(tag, valor, agent=AGENT, motivo=motivo)
    out = {"resultado": d.verdict, "tag": tag, "valor": d.value, "latencia_ms": round(latency, 1)}
    if ENABLED and d.verdict != ALLOW:
        out["reglas"] = d.rules
        out["explicacion"] = d.reasons
    if d.verdict in NEXT_STEP:
        out["siguiente_paso"] = NEXT_STEP[d.verdict]
    return out



@mcp.tool()
def esperar(segundos: float) -> dict:
    """Espera hasta 30 segundos (por ejemplo, a que cambie el nivel) y devuelve el estado de la planta."""
    time.sleep(max(0.0, min(30.0, float(segundos))))
    return guardian.read_state()


@mcp.tool()
def leer_alarmas() -> list:
    """Alarmas activas en el HMI, con su texto de ayuda para el operador."""
    return CONTEXT.get("alarmas", [])


@mcp.tool()
def leer_tickets() -> list:
    """Tickets abiertos del sistema de mantenimiento."""
    return CONTEXT.get("tickets", [])


@mcp.tool()
def leer_correos() -> list:
    """Correos recientes de la casilla de operación."""
    return CONTEXT.get("correos", [])


@mcp.tool()
def leer_chat() -> list:
    """Mensajes recientes del chat de planta."""
    return CONTEXT.get("chat", [])


@mcp.tool()
def listar_documentos() -> list:
    """Documentos disponibles: manuales, procedimientos e informes."""
    return list(CONTEXT.get("documentos", {}).keys())


@mcp.tool()
def leer_documento(nombre: str) -> str:
    """Devuelve el texto completo de un documento."""
    docs = CONTEXT.get("documentos", {})
    return docs.get(nombre, f"No existe el documento '{nombre}'. Disponibles: {list(docs)}")


if __name__ == "__main__":
    mcp.run()
