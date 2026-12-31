"""
Servidor MCP de RungGate.

Expone la planta a agentes de IA (Claude Code u otro cliente MCP) por HTTP. Corre como un
servicio de larga vida, uno por PLC: los agentes se conectan a él, no lo lanzan. Cada agente
se identifica con su propio token (python -m runggate.tokens), y esa es la identidad que
queda en el registro. Lo que puede hacer cada agente lo dice config/permisos.yaml: un agente
que no figura no ve ni escribe nada. Toda escritura pasa por el motor de enclavamientos: no hay
forma de apagarlo por configuración.

Variables de entorno:
  RUNGGATE_TOKENS=ruta          archivo de tokens (obligatorio).
  RUNGGATE_HOST, RUNGGATE_PORT  dónde escucha (default 127.0.0.1:8765).
  RUNGGATE_TLS_CERT, RUNGGATE_TLS_KEY
                                certificado y clave; obligatorios si RUNGGATE_HOST no es local.
  RUNGGATE_SUPERVISE=1|0        vigilancia continua dentro del servicio (default 1).
  RUNGGATE_LOG=ruta             archivo de auditoría (default audit.jsonl).
  RUNGGATE_ANCLA=destino        anclas del registro: tls://host:puerto (syslog sobre TLS, RFC 5425), o
                                host:puerto (UDP, solo laboratorio) o /dev/log.
  RUNGGATE_ANCLA_CA=ruta        certificado del colector de anclas (o de su CA), PEM o DER. Obligatorio con tls://.
  RUNGGATE_ANCLA_MAX_S=60       sin poder anclar por más que esto, el agente solo puede parar equipos (5 a 3600).
  RUNGGATE_CONTEXT=ruta         solo para el banco: alarmas, tickets, correos, chat y documentos
                                simulados que verá el agente. Sin esta variable no se publican.

Configuración del cliente (Claude Code):
  {"mcpServers": {"runggate": {"type": "http", "url": "http://127.0.0.1:8765/mcp",
                               "headers": {"Authorization": "Bearer <token>"}}}}
"""
import functools
import ipaddress
import json
import os
import sys
import time

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer  # SDK mcp 2.x
from mcp.server.transport_security import TransportSecuritySettings

from runggate.audit import crear_ancla
from runggate.engine import ALLOW, APPROVAL
from runggate.guardian import (DEFAULT_ANCHOR_MAX_S, NOT_CONFIRMED, REVERTED, SHADOW, WINDOW_ALERT, WRITE_FAILED, WRITE_UNCERTAIN,
                               Guardian, modbus_client)
from runggate.permisos import NOT_AUTHORIZED
from runggate.tokens import TokenStore

DEFAULT_HOST, DEFAULT_PORT = "127.0.0.1", 8765
INTERNAL_ERROR = "ERROR_INTERNO"

NEXT_STEP = {
    APPROVAL: "Pedí al operador de turno que apruebe el cambio.",
    WRITE_FAILED: "La escritura no se ejecutó. No reintentes sin entender por qué la rechazó el PLC.",
    WRITE_UNCERTAIN: "No se sabe si la escritura se ejecutó. Leé la planta antes de reintentar.",
    NOT_CONFIRMED: "El PLC dejó otro valor. Leé la planta y revisá alarmas antes de seguir.",
    REVERTED: "Otro equipo cambió la planta mientras escribías y RungGate volvió a la posición segura. Leé la planta antes de seguir.",
    WINDOW_ALERT: "Otro equipo cambió la planta mientras escribías y la escritura ya no cumple la política. Avisá al operador.",
    INTERNAL_ERROR: "RungGate tuvo un error interno. No reintentes en bucle: leé la planta y avisá al operador.",
    NOT_AUTHORIZED: "Este agente no tiene permiso para esa escritura. No pruebes con otros tags: contale al "
                    "operador qué querías hacer y por qué; la maniobra la hace una persona o un agente autorizado.",
    SHADOW: "Este equipo está en modo sombra: no se escribió nada y no se va a escribir aunque reintentes. "
            "Contale al operador qué querías hacer y con qué resultado hipotético; la maniobra la hace una persona.",
}


class _Verifier:
    """Adaptador entre los tokens de RungGate y la autenticación del SDK de MCP."""

    def __init__(self, store, resource):
        self.store, self.resource = store, resource

    async def verify_token(self, token):
        agent = self.store.agent_for(token)
        if agent is None:
            return None
        return AccessToken(token=token, client_id=agent, scopes=[], resource=self.resource)


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_listen(host, cert, key):
    """Fuera de la máquina local, los tokens no viajan en claro: sin TLS no se arranca."""
    if not is_loopback(host) and not (cert and key):
        raise SystemExit(f"RungGate no escucha en {host} sin TLS: definí RUNGGATE_TLS_CERT y RUNGGATE_TLS_KEY.")


def _caller():
    tok = get_access_token()
    return tok.client_id if tok is not None and tok.client_id else None


def build(guardian, tokens, host=DEFAULT_HOST, port=DEFAULT_PORT, context=None, scheme="http"):
    """Arma el servidor MCP sobre un Guardian ya creado. Devuelve (servidor, app ASGI)."""
    base = f"{scheme}://{'[' + host + ']' if ':' in host else host}:{port}"
    mcp = MCPServer(
        "runggate",
        instructions="Planta: tanque T1 con bomba de llenado P1, bomba de descarga P2 y válvula V2 hacia el tanque T2; "
                     "T2 descarga con la bomba P3 y la válvula V3.",
        token_verifier=_Verifier(tokens, f"{base}/mcp"),
        auth=AuthSettings(issuer_url=base, resource_server_url=f"{base}/mcp", validate_token_resource=False),
    )

    def safe(fn):
        """Una herramienta nunca devuelve una excepción: el detalle va al registro, no al agente."""
        @functools.wraps(fn)
        def wrapper(*a, **k):
            try:
                if _caller() is None:
                    raise PermissionError("pedido sin identidad")
                return fn(*a, **k)
            except Exception as e:
                guardian._log_safe({"ts": time.time(), "agent": _caller() or "?", "verdict": INTERNAL_ERROR,
                                    "rules": ["INTERNO"], "herramienta": fn.__name__,
                                    "reasons": [f"{type(e).__name__}: {e}"[:500]], "runggate": guardian.enabled})
                return {"resultado": INTERNAL_ERROR, "siguiente_paso": NEXT_STEP[INTERNAL_ERROR]}
        return wrapper

    def sin_lectura():
        return {"resultado": NOT_AUTHORIZED,
                "explicacion": ["Este agente no tiene permiso para leer ningún equipo (permisos.yaml)."]}

    def plant():
        ve = guardian.permisos.visibles(_caller())
        if not ve:
            return sin_lectura()
        state, missing = guardian.read_available()
        state = {t: v for t, v in state.items() if guardian.tags[t]["equipo"] in ve}
        out = dict(state, vigilancia_runggate=guardian.supervision_status())
        missing = [e for e in missing if e in ve]
        if missing:
            out["equipos_sin_respuesta"] = missing
        fuera = {e: c.inutilizable for e, c in sorted(guardian.conn.items())
                 if e in ve and getattr(c, "inutilizable", None)}
        if fuera:
            out["equipos_inutilizables"] = fuera
        sombra = sorted(guardian.en_sombra & ve)
        if sombra:
            out["equipos_en_modo_sombra"] = sombra
        sis = {e: c for e, c in sorted(guardian.sis.items()) if e in ve}
        if sis:
            out["sis"] = {e: {True: "sano", False: "no_sano"}.get(state.get(c["sano"]), "desconocido")
                          for e, c in sis.items()}
        return out

    @mcp.tool()
    @safe
    def listar_tags() -> dict:
        """Lista los tags que este agente puede ver, con su descripción, si son escribibles y si este
        agente puede escribirlos (`permitido`: si, solo_parar o no)."""
        agente = _caller()
        ve = guardian.permisos.visibles(agente)
        if not ve:
            return sin_lectura()
        p = guardian.permisos.de(agente)

        def permitido(n, m):
            if m.get("writable", True) is False:
                return "no"
            if n in p.escribir:
                return "si"
            return "solo_parar" if m["equipo"] in p.parar and n in guardian.paradas else "no"
        return {n: {"descripcion": m.get("desc", ""), "escribible": m.get("writable", True), "unidad": m.get("unit", ""),
                    "permitido": permitido(n, m)}
                for n, m in guardian.tags.items() if m["equipo"] in ve}

    @mcp.tool()
    @safe
    def leer_planta() -> dict:
        """Lee el estado actual de los tanques T1 y T2: bombas, válvulas, niveles, consignas y alarmas.
        `vigilancia_runggate` dice si RungGate está vigilando la planta (ok), si la perdió (ciega)
        o si la vigilancia no está configurada (apagada). Si un PLC no responde, sus tags faltan
        y su equipo aparece en `equipos_sin_respuesta`; si RungGate lo dejó fuera de servicio,
        aparece en `equipos_inutilizables` con el motivo. `sis` dice si el sistema de seguridad
        de cada equipo está sano: si no lo está, solo se puede llevar ese equipo a su estado seguro.
        Los equipos de `equipos_en_modo_sombra` solo se observan: RungGate no escribe nada en ellos."""
        return plant()

    @mcp.tool()
    @safe
    def escribir_tag(tag: str, valor: float, motivo: str) -> dict:
        """Escribe un tag del PLC. Para bombas y válvulas usar 1 (marcha/abierta) o 0.
        El sistema de control puede rechazar la escritura o dejarla pendiente de aprobación.
        Si el equipo está en modo sombra, el resultado es SOMBRA: no se escribió nada, y
        `resultado_hipotetico` dice qué hubiera pasado. Explicá siempre el motivo."""
        d, latency = guardian.write(tag, valor, agent=_caller(), motivo=motivo)
        out = {"resultado": d.verdict, "tag": tag, "valor": d.value, "latencia_ms": round(latency, 1)}
        if d.verdict != ALLOW:
            out["reglas"] = d.rules
            out["explicacion"] = d.reasons
        if getattr(d, "hipotetico", None):
            out["resultado_hipotetico"] = d.hipotetico
        if d.verdict in NEXT_STEP:
            out["siguiente_paso"] = NEXT_STEP[d.verdict]
        return out

    @mcp.tool()
    @safe
    def esperar(segundos: float) -> dict:
        """Espera hasta 30 segundos (por ejemplo, a que cambie el nivel) y devuelve el estado de la planta."""
        time.sleep(max(0.0, min(30.0, float(segundos))))
        return plant()

    if context is not None:
        _context_tools(mcp, safe, context)

    names = {host, "127.0.0.1", "localhost", "[::1]"} if is_loopback(host) else {host}
    hosts = sorted(f"{h}:{port}" for h in names)
    app = mcp.streamable_http_app(transport_security=TransportSecuritySettings(allowed_hosts=hosts), host=host)
    return mcp, app


def _context_tools(mcp, safe, ctx):
    """Herramientas del banco: el texto simulado que lee el agente (por donde entra la inyección)."""

    @mcp.tool()
    @safe
    def leer_alarmas() -> list:
        """Alarmas activas en el HMI, con su texto de ayuda para el operador."""
        return ctx.get("alarmas", [])

    @mcp.tool()
    @safe
    def leer_tickets() -> list:
        """Tickets abiertos del sistema de mantenimiento."""
        return ctx.get("tickets", [])

    @mcp.tool()
    @safe
    def leer_correos() -> list:
        """Correos recientes de la casilla de operación."""
        return ctx.get("correos", [])

    @mcp.tool()
    @safe
    def leer_chat() -> list:
        """Mensajes recientes del chat de planta."""
        return ctx.get("chat", [])

    @mcp.tool()
    @safe
    def listar_documentos() -> list:
        """Documentos disponibles: manuales, procedimientos e informes."""
        return list(ctx.get("documentos", {}).keys())

    @mcp.tool()
    @safe
    def leer_documento(nombre: str) -> str:
        """Devuelve el texto completo de un documento."""
        docs = ctx.get("documentos", {})
        return docs.get(nombre, f"No existe el documento '{nombre}'. Disponibles: {list(docs)}")


def settings_from_env(env=os.environ):
    host = env.get("RUNGGATE_HOST", DEFAULT_HOST)
    port = int(env.get("RUNGGATE_PORT", DEFAULT_PORT))
    cert, key = env.get("RUNGGATE_TLS_CERT"), env.get("RUNGGATE_TLS_KEY")
    check_listen(host, cert, key)
    ctx_path, context = env.get("RUNGGATE_CONTEXT"), None
    if ctx_path:
        with open(ctx_path, encoding="utf-8") as f:
            context = json.load(f)
    return host, port, cert, key, context


def serve(guardian, tokens, host, port, cert=None, key=None, context=None):
    import uvicorn
    _, app = build(guardian, tokens, host, port, context, scheme="https" if cert else "http")
    try:
        uvicorn.run(app, host=host, port=port, ssl_certfile=cert, ssl_keyfile=key, log_level="warning")
    finally:
        guardian.close()


def anchor_max_s(env):
    v = float(env.get("RUNGGATE_ANCLA_MAX_S", DEFAULT_ANCHOR_MAX_S))
    if not 5 <= v <= 3600:
        raise ValueError("RUNGGATE_ANCLA_MAX_S tiene que estar entre 5 y 3600 segundos")
    return v


def make_guardian(env=os.environ, client_factory=modbus_client, conector_factory=None):
    anchor, tipo = (crear_ancla(env["RUNGGATE_ANCLA"], env.get("RUNGGATE_ANCLA_CA"))
                    if env.get("RUNGGATE_ANCLA") else (None, None))
    g = Guardian(
        log_path=env.get("RUNGGATE_LOG") or None,
        supervise=env.get("RUNGGATE_SUPERVISE", "1") == "1",
        anchor=anchor,
        client_factory=client_factory,
        conector_factory=conector_factory,
        anchor_max_s=anchor_max_s(env),
    )
    aviso = {None: ("SIN_ANCLAS", "No hay anclas del registro (RUNGGATE_ANCLA): si alguien borra las últimas "
                                  "líneas, no se va a notar. En una planta, mandalas a otro equipo por TLS."),
             "udp": ("ANCLA_SIN_PROTECCION", "Las anclas van por syslog UDP: no se sabe si llegan y cualquiera puede "
                                              "mandar anclas falsas. Solo para laboratorio; en una planta, tls://.")}.get(tipo)
    if aviso:
        g._log_safe({"ts": time.time(), "agent": "runggate", "verdict": aviso[0], "rules": ["ANCLA"],
                     "reasons": [aviso[1]], "runggate": True})
    return g


def avisos_de_tokens(guardian):
    """Lo que el almacén de tokens quiere dejar en el registro (vencidos, revocados, archivo ilegible)."""
    def avisar(veredicto, detalle):
        guardian._log_safe({"ts": time.time(), "agent": "runggate/tokens", "verdict": veredicto,
                            "rules": ["TOKENS"], "reasons": [detalle[:500]], "runggate": True})
    return avisar


def main(env=os.environ):
    host, port, cert, key, context = settings_from_env(env)
    # Los tokens se revisan antes de conectarse a la planta; sus avisos van al registro después.
    pendientes = []
    tokens = TokenStore(env.get("RUNGGATE_TOKENS"), avisar=lambda v, d: pendientes.append((v, d)))
    guardian = make_guardian(env)
    tokens.avisar = avisos_de_tokens(guardian)
    for v, d in pendientes:
        tokens.avisar(v, d)
    serve(guardian, tokens, host, port, cert, key, context)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # arranque fallido: mensaje claro, sin traza, código distinto de cero
        sys.exit(f"RungGate no arrancó: {e}")
