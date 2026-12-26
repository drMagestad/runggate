"""
Conector OPC UA (cliente), con asyncua.

Qué exige, porque es donde OPC UA tiene trampas:
  - Solo canal firmado y cifrado (SignAndEncrypt) con una política actual. Nunca sin seguridad.
  - El certificado del servidor está fijado: el de la configuración (archivo y/o huella SHA-256).
    Si el servidor presenta otro, o el certificado venció, el equipo queda inutilizable.
  - Nunca sesión anónima: usuario y contraseña por variables de entorno.
  - Cada valor trae su código de estado. Si no es Good (Uncertain o Bad), la lectura falla:
    para RungGate ese equipo no se pudo leer y lo que dependa de él se bloquea.
    Las lecturas piden MaxAge 0 (el valor actual, no uno guardado en caché).
  - Al conectar se compara el tipo de dato real de cada nodo con el `ua_tipo` declarado.
    Si no coincide, el equipo queda inutilizable: decidir sobre un valor mal interpretado
    es peor que no decidir.
  - RungGate nunca recorre el espacio de nombres del servidor: usa solo los nodos declarados.

Un equipo inutilizable no se reintenta: hace falta una persona (otro certificado, otra
configuración) y reiniciar RungGate. Una conexión caída sí se reintenta, como máximo una vez
por segundo.
"""
import asyncio
import datetime
import hashlib
import logging
import math
import os
import struct
import threading
import time
from pathlib import Path

from cryptography import x509

from . import PLCError

UA_TIPOS = {"Boolean": 1, "Int16": 4, "UInt16": 5, "Int32": 6, "UInt32": 7, "Float": 10, "Double": 11}
UA_ENTEROS = {"Int16": (-32768, 32767), "UInt16": (0, 65535), "Int32": (-2**31, 2**31 - 1), "UInt32": (0, 2**32 - 1)}
# Políticas aceptadas, de la más fuerte a la más débil. Todas con SignAndEncrypt.
POLITICAS = ("Aes256_Sha256_RsaPss", "Aes128_Sha256_RsaOaep", "Basic256Sha256")
POLITICAS_DEBILES = ("None", "Basic128Rsa15", "Basic256")
MODO = "SignAndEncrypt"
ENV_CLAVE_CERT = "RUNGGATE_OPCUA_CLAVE_CERT"
APP_URI = "urn:runggate:cliente"
REINTENTO_S = 1.0
# asyncua informa por su cuenta cada rechazo del servidor; RungGate ya los registra en su
# auditoría con el motivo, así que acá solo se dejan pasar los errores graves.
logging.getLogger("asyncua").setLevel(logging.CRITICAL)


class Inutilizable(Exception):
    """El equipo no se puede usar hasta que una persona lo revise."""


def tipo_de_ua(ua_tipo):
    return "bool" if ua_tipo == "Boolean" else "num"


def float32(x):
    """El valor tal como lo guarda un nodo Float, con 7 cifras significativas (lo que float32 representa)."""
    return float(f"{struct.unpack('<f', struct.pack('<f', x))[0]:.7g}")


class _Loop:
    """Un bucle de asyncio en un hilo propio, compartido por todos los conectores OPC UA."""

    _lock = threading.Lock()
    _loop = None

    @classmethod
    def get(cls):
        with cls._lock:
            if cls._loop is None or cls._loop.is_closed():
                loop = asyncio.new_event_loop()
                threading.Thread(target=loop.run_forever, name="runggate-opcua", daemon=True).start()
                cls._loop = loop
            return cls._loop


def _run(coro, timeout):
    fut = asyncio.run_coroutine_threadsafe(coro, _Loop.get())
    try:
        return fut.result(timeout)
    except BaseException:
        fut.cancel()
        raise


def _cargar_cert(path):
    raw = Path(path).read_bytes()
    if raw.lstrip().startswith(b"-----BEGIN"):
        cert = x509.load_pem_x509_certificate(raw)
    else:
        cert = x509.load_der_x509_certificate(raw)
    from cryptography.hazmat.primitives.serialization import Encoding
    return cert, cert.public_bytes(Encoding.DER)


def _vigente(cert, que):
    ahora = datetime.datetime.now(datetime.UTC)
    if cert.not_valid_after_utc <= ahora:
        raise Inutilizable(f"el certificado {que} venció el {cert.not_valid_after_utc:%Y-%m-%d}")
    if cert.not_valid_before_utc > ahora:
        raise Inutilizable(f"el certificado {que} todavía no es válido (desde {cert.not_valid_before_utc:%Y-%m-%d})")


def _primer_cert(chain):
    """El certificado del servidor puede venir con su cadena: el primero es el del servidor."""
    if not chain:
        return b""
    try:
        cert = x509.load_der_x509_certificate(chain)
        from cryptography.hazmat.primitives.serialization import Encoding
        return cert.public_bytes(Encoding.DER)
    except ValueError:
        # Cadena concatenada: el largo del primero sale de su encabezado DER.
        if len(chain) > 4 and chain[0] == 0x30 and chain[1] == 0x82:
            return chain[:4 + int.from_bytes(chain[2:4], "big")]
        return chain


class OpcUaConector:
    def __init__(self, nombre, cfg, tags, client_factory=None, base_dir=None, environ=None):
        self.nombre = nombre
        self.cfg = cfg
        self.tags = tags  # solo los de este equipo
        self.base_dir = Path(base_dir or ".")
        self.environ = os.environ if environ is None else environ
        self.timeout = float(cfg.get("timeout_s", 1.0))
        self.client = None
        self.inutilizable = None     # motivo, si el equipo quedó fuera de servicio
        self.motivo = None           # último problema de conexión
        self._intento = 0.0
        self._nodos = {}
        self._factory = client_factory  # para tests: arma el cliente de asyncua

    # ---- conexión ----
    def _ruta(self, p):
        p = Path(p)
        return p if p.is_absolute() else self.base_dir / p

    def _env(self, clave, defecto=None):
        nombre = self.cfg.get(clave, defecto)
        valor = self.environ.get(nombre) if nombre else None
        if not valor:
            raise Inutilizable(f"falta la variable de entorno {nombre}")
        return valor

    async def _conectar(self):
        from asyncua import Client, ua
        from asyncua.crypto import security_policies as sp

        seg = self.cfg.get("seguridad") or {}
        politica = seg.get("politica")
        if politica not in POLITICAS or seg.get("modo", MODO) != MODO:
            raise Inutilizable(f"seguridad no permitida ({politica}, {seg.get('modo', MODO)})")
        clase = getattr(sp, "SecurityPolicy" + politica.replace("_", ""))
        usuario, contrasena = self._env("usuario_env"), self._env("contrasena_env")
        clave_cert = self._env("clave_cliente_env", ENV_CLAVE_CERT)

        # Certificados: el del servidor tiene que ser el fijado y estar vigente; el propio, vigente.
        try:
            srv_cert, srv_der = _cargar_cert(self._ruta(self.cfg["certificado_servidor"]))
            cli_cert, _ = _cargar_cert(self._ruta(self.cfg["certificado_cliente"]))
        except (OSError, ValueError, KeyError) as e:
            raise Inutilizable(f"no se pudo cargar un certificado ({type(e).__name__}: {e})") from e
        huella = self.cfg.get("huella_sha256")
        if huella and hashlib.sha256(srv_der).hexdigest() != huella.lower():
            raise Inutilizable("el certificado del servidor en disco no coincide con la huella sellada")
        _vigente(srv_cert, "del servidor")
        _vigente(cli_cert, "de RungGate")

        client = self._factory(self.cfg["url"], self.timeout) if self._factory else Client(self.cfg["url"], timeout=self.timeout)
        client.application_uri = APP_URI
        client.session_timeout = 30000
        # Antes de abrir la sesión, se mira qué ofrece el servidor (canal sin seguridad, que el
        # servidor solo usa para esto): así un certificado distinto se informa como tal.
        endpoints = await client.connect_and_get_server_endpoints()
        uri = clase.URI
        ofrecidos = [ep for ep in endpoints
                     if ep.SecurityPolicyUri == uri and ep.SecurityMode == ua.MessageSecurityMode.SignAndEncrypt]
        if not ofrecidos:
            raise Inutilizable(f"el servidor no ofrece {politica} con {MODO}")
        if all(_primer_cert(ep.ServerCertificate) != srv_der for ep in ofrecidos):
            raise Inutilizable("el servidor presenta un certificado distinto del fijado en la configuración")
        await client.set_security(clase, str(self._ruta(self.cfg["certificado_cliente"])),
                                  str(self._ruta(self.cfg["clave_cliente"])), clave_cert, server_certificate=srv_der,
                                  mode=ua.MessageSecurityMode.SignAndEncrypt)
        client.set_user(usuario)
        client.set_password(contrasena)
        try:
            await client.connect()
        except ua.UaError as e:
            if "certificate mismatch" in str(e).lower():
                raise Inutilizable("el servidor presenta un certificado distinto del fijado en la configuración") from e
            raise
        try:
            nodos = {t: ua.NodeId.from_string(m["nodo"]) for t, m in self.tags.items()}
            await self._verificar_tipos(client, nodos)
        except BaseException:
            await client.disconnect()
            raise
        self._nodos = nodos
        return client

    async def _verificar_tipos(self, client, nodos):
        from asyncua import ua
        tags = sorted(nodos)
        ids = [nodos[t] for t in tags]
        tipos = await client.uaclient.read_attributes(ids, ua.AttributeIds.DataType)
        rangos = await client.uaclient.read_attributes(ids, ua.AttributeIds.ValueRank)
        malos = []
        for t, dt, vr in zip(tags, tipos, rangos):
            esperado = UA_TIPOS[self.tags[t]["ua_tipo"]]
            if not dt.StatusCode.is_good():
                malos.append(f"{t}: el nodo {self.tags[t]['nodo']} no existe o no se puede leer ({dt.StatusCode.name})")
                continue
            real = dt.Value.Value
            if not (real.NamespaceIndex == 0 and real.Identifier == esperado):
                nombre = next((n for n, i in UA_TIPOS.items() if real.NamespaceIndex == 0 and real.Identifier == i),
                              real.to_string())
                malos.append(f"{t}: el nodo es de tipo {nombre}, no {self.tags[t]['ua_tipo']}")
            elif vr.StatusCode.is_good() and vr.Value.Value not in (-1, None):
                malos.append(f"{t}: el nodo no es un valor simple (ValueRank {vr.Value.Value})")
        if malos:
            raise Inutilizable("tipos que no coinciden con tags.yaml: " + "; ".join(malos))

    def conectar(self):
        if self.inutilizable:
            return False
        self._intento = time.monotonic()
        try:
            self.client = _run(self._conectar(), self.timeout * 4 + 2)
            self.motivo = None
            return True
        except Inutilizable as e:
            self.inutilizable = str(e)
        except Exception as e:  # sin respuesta, rechazo de sesión, etc.: se reintenta más tarde
            self.motivo = f"{type(e).__name__}: {e}"[:300] or type(e).__name__
        self.client = None
        return False

    def _asegurar(self):
        if self.inutilizable:
            raise PLCError(f"equipo inutilizable: {self.inutilizable}", self.nombre)
        if self.client is not None:
            return
        if time.monotonic() - self._intento < REINTENTO_S or not self.conectar():
            if self.inutilizable:
                raise PLCError(f"equipo inutilizable: {self.inutilizable}", self.nombre)
            raise PLCError(f"sin conexión OPC UA ({self.motivo or 'reintentando'})", self.nombre)

    def _caida(self):
        c, self.client = self.client, None
        if c is not None:
            try:
                _run(c.disconnect(), self.timeout)
            except Exception:
                pass

    def cerrar(self):
        self._caida()

    # ---- lectura y escritura ----
    def _a_python(self, tag, v):
        t = self.tags[tag]["ua_tipo"]
        if t == "Boolean":
            if not isinstance(v, bool):
                raise PLCError(f"{tag}: el servidor devolvió {type(v).__name__}, no Boolean", self.nombre)
            return v
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise PLCError(f"{tag}: el servidor devolvió un valor no numérico", self.nombre)
        if t == "Float":
            return float(f"{v:.7g}")
        return float(v) if t == "Double" else int(v)

    def leer(self):
        from asyncua import ua
        self._asegurar()
        tags = sorted(self.tags)
        params = ua.ReadParameters()
        params.MaxAge = 0
        params.TimestampsToReturn = ua.TimestampsToReturn.Both
        for t in tags:
            rv = ua.ReadValueId()
            rv.NodeId = self._nodos[t]
            rv.AttributeId = ua.AttributeIds.Value
            params.NodesToRead.append(rv)
        try:
            dvs = _run(self.client.uaclient.read(params), self.timeout)
        except Exception as e:
            self._caida()
            raise PLCError(f"sin respuesta del servidor OPC UA ({type(e).__name__})", self.nombre) from e
        state, malos = {}, []
        for t, dv in zip(tags, dvs):
            if not dv.StatusCode.is_good():
                malos.append(f"{t} ({dv.StatusCode.name})")
                continue
            state[t] = self._a_python(t, dv.Value.Value if dv.Value is not None else None)
        if malos:
            raise PLCError("valores sin calidad Good: " + ", ".join(malos), self.nombre)
        return state

    def crudo(self, tag, value):
        return self.normalizar(tag, value)

    def normalizar(self, tag, value):
        t = self.tags[tag]["ua_tipo"]
        if t == "Boolean":
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)) and value in (0, 1):
                return bool(value)
            raise ValueError("un Boolean acepta solo 0 o 1")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError("tiene que ser un número finito")
        if t in UA_ENTEROS:
            if float(value) != int(value):
                raise ValueError(f"un {t} acepta solo enteros")
            lo, hi = UA_ENTEROS[t]
            if not lo <= int(value) <= hi:
                raise ValueError(f"no entra en un {t}")
            return int(value)
        if t == "Float":
            if abs(value) > 3.4e38:
                raise ValueError("no entra en un Float")
            return float32(value)
        return float(value)

    def escribir(self, tag, value):
        from asyncua import ua
        try:
            self._asegurar()
        except PLCError as e:
            return "fallida", str(e)
        t = self.tags[tag]["ua_tipo"]
        v = self.normalizar(tag, value)
        dv = ua.DataValue(ua.Variant(v, ua.VariantType(UA_TIPOS[t])))
        try:
            res = _run(self.client.uaclient.write_attributes([self._nodos[tag]], [dv]), self.timeout)
        except Exception as e:
            self._caida()
            return "incierta", f"sin respuesta del servidor OPC UA ({type(e).__name__})"
        st = res[0]
        if st.is_good():
            return "ok", ""
        return "fallida", f"el servidor rechazó la escritura ({st.name})"
