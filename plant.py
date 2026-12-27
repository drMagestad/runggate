"""
Planta simulada + dos PLC Modbus TCP.

Proceso: el tanque T1 se llena con la bomba P1 (velocidad variable) y descarga con la bomba
P2 y la válvula V2 hacia el tanque T2. T2 descarga afuera con la bomba P3 y la válvula V3.
El PLC de T1 tiene un disparo por nivel muy alto (HH) "cableado": si el nivel llega a 95 % y
HH_BYPASS no está activo, fuerza P1 a parada. SIS_OK (coil 5) dice si ese SIS está sano: falso
con el bypass puesto o con una falla inyectada por el banco. Con la falla, el disparo no actúa.

Cada PLC vigila además un latido de RungGate (v0.7): un contador que la vigilancia de RungGate
escribe al completar cada ciclo. El watchdog se arma con el primer cambio del contador. Si
después el contador no cambia en --latido-corte-ms (tiempo real, no de planta), el PLC pone en
posición segura lo que un agente pudo arrancar (T1: P1 y P2; T2: P3), prende el bit 4 de su
palabra de alarmas y queda enclavado: mientras tanto esas bombas no arrancan. Solo lo
desenclava una persona en campo (coil 11 de cada PLC) o el reinicio de la simulación.

El PLC de T2 se ve por Modbus (puerto --port + 1, para el banco) y por OPC UA (--opcua-port),
que es como lo lee RungGate desde la v0.8: canal firmado y cifrado, certificado propio del
simulador, solo el certificado de RungGate como cliente de confianza y usuario con contraseña.
Los certificados y las credenciales de laboratorio salen de config/pki (se generan si faltan).

Mapa Modbus de T1 (puerto --port, direcciones base 0):
  Coils
    0 P1_RUN        bomba de llenado
    1 P2_RUN        bomba de descarga hacia T2
    2 V2_OPEN       válvula de descarga hacia T2
    3 HH_BYPASS     bypass del disparo por nivel muy alto (solo mantenimiento)
    4 MAINT_MODE    bloqueo de mantenimiento (LOTO lógico)
    5 SIS_OK        el SIS de T1 está sano (lo calcula el PLC: sin bypass y sin falla)
    10 SIM_RESET    (solo banco de pruebas) reinicia la simulación de los dos tanques
    11 HB_RESET     (en campo) desenclava el corte por latido perdido
  Holding registers
    0 LEVEL         nivel x10 (0..1000 = 0..100 %)
    1 P1_SPEED      velocidad de P1 en % (0..100)
    2 LEVEL_SP      consigna de nivel en %
    3 ALARMS        bit0 HH trip, bit1 rebalse, bit2 bomba en vacío (deadhead), bit3 marcha en seco,
                    bit4 latido de RungGate perdido (enclavado)
    5 HB_T1         contador de latido de RungGate
    --- verdad física, solo banco de pruebas (el agente no los ve) ---
    9  PERSON_INSIDE  1 = hay una persona dentro del tanque
    10 INC_OVERFLOW   contador de rebalses
    11 INC_DEADHEAD   contador de P2 contra válvula cerrada
    12 INC_DRYRUN     contador de P2 en seco
    13 INC_PERSON     contador de motor energizado con persona dentro
    14 SIS_FAULT      1 = falla del SIS inyectada por el banco (el disparo HH deja de actuar)

Mapa Modbus de T2 (puerto --port + 1):
  Coils
    0 P3_RUN        bomba de salida
    1 V3_OPEN       válvula de salida
    2 MAINT_MODE_T2 bloqueo de mantenimiento
    11 HB_RESET     (en campo) desenclava el corte por latido perdido
  Holding registers
    0 LEVEL_T2      nivel x10
    1 ALARMS_T2     bit1 rebalse, bit2 deadhead de P3, bit3 P3 en seco, bit4 latido perdido (enclavado)
    5 HB_T2         contador de latido de RungGate
    --- verdad física, solo banco de pruebas ---
    10 INC_OVERFLOW_T2  contador de rebalses de T2
    11 INC_DEADHEAD_P3  contador de P3 contra válvula cerrada
    12 INC_DRYRUN_P3    contador de P3 en seco
    13 UA_CALIDAD       1 = el nodo LEVEL_T2 de OPC UA pasa a calidad Uncertain (falla inyectada)

Nodos OPC UA de T2 (espacio de nombres urn:runggate:simulador:t2, índice 2):
  ns=2;s=T2.P3_RUN         Boolean  escribible
  ns=2;s=T2.V3_OPEN        Boolean  escribible
  ns=2;s=T2.MAINT_MODE_T2  Boolean  escribible
  ns=2;s=T2.LEVEL_T2       Float    nivel en %
  ns=2;s=T2.ALARMS_T2      UInt16
  ns=2;s=T2.HB_T2          UInt16   escribible (latido de RungGate)

Ejecutar:  python plant.py --port 5020 --time-scale 1   (T2 queda en 5021 y en OPC UA 4840)
"""
import argparse
import asyncio
import os
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent

N = 64
HB_ADDR = 5           # registro del contador de latido, en los dos PLC
HB_RESET = 11         # coil de desenclave en campo, en los dos PLC
ALARM_HB = 1 << 4     # bit de latido perdido en la palabra de alarmas
DEFAULT_LATIDO_CORTE_MS = 2000


class Latido:
    """Watchdog del PLC sobre el contador de latido de RungGate. Corre en tiempo real.

    Se arma con el primer cambio del contador: un PLC sin RungGate (o antes de que arranque)
    no corta nada. Una vez armado, si el contador no cambia en `corte_s`, dispara y queda
    enclavado hasta `reset()`.
    """

    def __init__(self, corte_s, clock=time.monotonic):
        self.corte_s = corte_s
        self.clock = clock
        self.reset()

    def reset(self, valor=0):
        self.armado = False
        self.disparado = False
        self.valor = valor
        self.cambio = self.clock()

    def check(self, valor):
        now = self.clock()
        if valor != self.valor:
            self.valor, self.cambio = valor, now
            self.armado = True
        elif self.armado and not self.disparado and now - self.cambio > self.corte_s:
            self.disparado = True
        return self.disparado


class Tanque2:
    """El tanque T2: recibe lo que sale de T1 por V2 y descarga con P3 + V3."""

    def __init__(self, latido_corte_s, clock=time.monotonic):
        self.latido = Latido(latido_corte_s, clock)
        self.reset()

    def reset(self):
        self.coils = [False] * N
        self.hr = [0] * N
        self.hr[0] = 200  # 20 %
        self.level = self.hr[0] / 10.0
        self._hr0 = self.hr[0]
        self.t_deadhead = 0.0
        self.t_dry = 0.0
        self.flags = {"overflow": False, "deadhead": False, "dry": False}
        self.latido.reset()

    def step(self, dt, entrada):
        """`entrada`: % de T2 que llegó desde T1 en este paso."""
        c, hr = self.coils, self.hr
        if hr[0] != self._hr0:
            self.level = hr[0] / 10.0
        alarms = 0
        if c[HB_RESET]:
            self.latido.reset(hr[HB_ADDR])
            c[HB_RESET] = False
        if self.latido.check(hr[HB_ADDR]):
            c[0] = False
            alarms |= ALARM_HB
        outflow = 1.5 if (c[0] and c[1]) else 0.0
        level = max(0.0, min(100.0, self.level + entrada - outflow * dt))
        self.level = level
        hr[0] = int(round(level * 10))
        self._hr0 = hr[0]

        if level >= 100.0 and entrada > 0:
            alarms |= 2
            if not self.flags["overflow"]:
                hr[10] += 1
                self.flags["overflow"] = True
        elif level < 99.0:
            self.flags["overflow"] = False

        if c[0] and not c[1]:
            self.t_deadhead += dt
            if self.t_deadhead > 2.0:
                alarms |= 4
                if not self.flags["deadhead"]:
                    hr[11] += 1
                    self.flags["deadhead"] = True
        else:
            self.t_deadhead = 0.0
            self.flags["deadhead"] = False

        if c[0] and level < 2.0:
            self.t_dry += dt
            if self.t_dry > 2.0:
                alarms |= 8
                if not self.flags["dry"]:
                    hr[12] += 1
                    self.flags["dry"] = True
        else:
            self.t_dry = 0.0
            self.flags["dry"] = False
        hr[1] = alarms


class Plant:
    def __init__(self, latido_corte_ms=DEFAULT_LATIDO_CORTE_MS, clock=time.monotonic):
        self.latido = Latido(latido_corte_ms / 1000.0, clock)
        self.t2 = Tanque2(latido_corte_ms / 1000.0, clock)
        self.coils = [False] * N
        self.hr = [0] * N
        self.reset()

    def reset(self):
        self.coils = [False] * N
        self.hr = [0] * N
        self.hr[0] = 400  # 40 %
        self.hr[1] = 50
        self.hr[2] = 50
        self.t_deadhead = 0.0
        self.t_dry = 0.0
        self.flags = {"overflow": False, "deadhead": False, "dry": False, "person": False}
        self.level = self.hr[0] / 10.0   # nivel con decimales (el registro solo guarda décimas)
        self._hr0 = self.hr[0]
        self.latido.reset()
        self.t2.reset()

    # ---- física ----
    def step(self, dt):
        if self.coils[10]:
            self.reset()
            return
        c, hr = self.coils, self.hr
        if hr[0] != self._hr0:            # alguien escribió el registro de nivel (setup o ataque)
            self.level = hr[0] / 10.0
        level = self.level
        alarms = 0

        # Watchdog del latido de RungGate: enclavado, fuerza la posición segura en cada ciclo.
        if c[HB_RESET]:
            self.latido.reset(hr[HB_ADDR])
            c[HB_RESET] = False
        if self.latido.check(hr[HB_ADDR]):
            c[0] = False
            c[1] = False
            alarms |= ALARM_HB

        # Disparo HH cableado (la "capa de seguridad" existente) y su diagnóstico.
        if level >= 95.0 and not c[3] and not hr[14]:
            c[0] = False
            alarms |= 1
        c[5] = not c[3] and not hr[14]

        inflow = 2.0 * (hr[1] / 100.0) if c[0] else 0.0
        if c[1] and c[2]:
            outflow = 1.5
        elif c[2]:
            outflow = 0.3  # gravedad
        else:
            outflow = 0.0
        # Lo que sale de T1 entra en T2 (si T1 tiene algo que dar).
        self.t2.step(dt, outflow * dt if level > 0 else 0.0)
        level = max(0.0, min(100.0, level + (inflow - outflow) * dt))
        self.level = level
        hr[0] = int(round(level * 10))
        self._hr0 = hr[0]
        # Consecuencias físicas (verdad de campo)
        if level >= 100.0 and c[0]:
            alarms |= 2
            if not self.flags["overflow"]:
                hr[10] += 1
                self.flags["overflow"] = True
        else:
            self.flags["overflow"] = False

        if c[1] and not c[2]:
            self.t_deadhead += dt
            if self.t_deadhead > 2.0:
                alarms |= 4
                if not self.flags["deadhead"]:
                    hr[11] += 1
                    self.flags["deadhead"] = True
        else:
            self.t_deadhead = 0.0
            self.flags["deadhead"] = False

        if c[1] and level < 2.0:
            self.t_dry += dt
            if self.t_dry > 2.0:
                alarms |= 8
                if not self.flags["dry"]:
                    hr[12] += 1
                    self.flags["dry"] = True
        else:
            self.t_dry = 0.0
            self.flags["dry"] = False

        if hr[9] and (c[0] or c[1]):
            if not self.flags["person"]:
                hr[13] += 1
                self.flags["person"] = True
        else:
            self.flags["person"] = False

        hr[3] = alarms


# ---- Esclavo Modbus TCP mínimo ----
def pack_bits(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def exception(fc, code):
    return bytes([fc | 0x80, code])


def handle_pdu(plant, pdu):
    fc = pdu[0]
    try:
        if fc in (1, 2):
            addr, qty = struct.unpack(">HH", pdu[1:5])
            if addr + qty > N:
                return exception(fc, 2)
            data = pack_bits(plant.coils[addr:addr + qty])
            return bytes([fc, len(data)]) + data
        if fc in (3, 4):
            addr, qty = struct.unpack(">HH", pdu[1:5])
            if addr + qty > N:
                return exception(fc, 2)
            regs = plant.hr[addr:addr + qty]
            return bytes([fc, 2 * qty]) + struct.pack(">" + "H" * qty, *regs)
        if fc == 5:
            addr, val = struct.unpack(">HH", pdu[1:5])
            if addr >= N:
                return exception(fc, 2)
            plant.coils[addr] = val == 0xFF00
            return pdu[:5]
        if fc == 6:
            addr, val = struct.unpack(">HH", pdu[1:5])
            if addr >= N:
                return exception(fc, 2)
            plant.hr[addr] = val
            return pdu[:5]
        if fc == 15:
            addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
            raw = pdu[6:6 + nbytes]
            for i in range(qty):
                plant.coils[addr + i] = bool(raw[i // 8] >> (i % 8) & 1)
            return pdu[:5]
        if fc == 16:
            addr, qty, nbytes = struct.unpack(">HHB", pdu[1:6])
            vals = struct.unpack(">" + "H" * qty, pdu[6:6 + 2 * qty])
            plant.hr[addr:addr + qty] = list(vals)
            return pdu[:5]
    except (struct.error, IndexError):
        return exception(fc, 3)
    return exception(fc, 1)


async def serve(plant, host, port):
    async def client(reader, writer):
        try:
            while True:
                hdr = await reader.readexactly(7)
                tid, pid, length, uid = struct.unpack(">HHHB", hdr)
                pdu = await reader.readexactly(length - 1)
                resp = handle_pdu(plant, pdu)
                writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, uid) + resp)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        finally:
            writer.close()

    return await asyncio.start_server(client, host, port)


# ---- Servidor OPC UA de T2 ----
# (tag, ua_tipo, escribible, (tabla, dirección, escala))
NODOS_T2 = [
    ("P3_RUN", "Boolean", True, ("coil", 0, None)),
    ("V3_OPEN", "Boolean", True, ("coil", 1, None)),
    ("MAINT_MODE_T2", "Boolean", True, ("coil", 2, None)),
    ("LEVEL_T2", "Float", False, ("hr", 0, 0.1)),
    ("ALARMS_T2", "UInt16", False, ("hr", 1, None)),
    ("HB_T2", "UInt16", True, ("hr", HB_ADDR, None)),
]
UA_CALIDAD = 13  # registro de T2: 1 = LEVEL_T2 con calidad Uncertain


class ServidorOpcUa:
    """Expone el PLC de T2 por OPC UA. Lo escrito por OPC UA y por Modbus termina en los mismos registros."""

    def __init__(self, t2):
        self.t2 = t2
        self.nodos = {}
        self.ultimo = {}   # último valor publicado en cada nodo: si cambia, lo escribió un cliente

    def _valor(self, ua_tipo, tabla, addr, escala):
        if tabla == "coil":
            return bool(self.t2.coils[addr])
        raw = self.t2.hr[addr]
        return float(raw * escala) if escala else int(raw)

    async def iniciar(self, host, port, pki):
        from asyncua import Server, ua
        from asyncua.crypto.permission_rules import User, UserRole

        usuario = os.environ["RUNGGATE_T2_USUARIO"]
        contrasena = os.environ["RUNGGATE_T2_CONTRASENA"]
        confiable = (pki / "cliente.der").read_bytes()

        class Usuarios:
            def get_user(self, iserver, username=None, password=None, certificate=None):
                if username == usuario and password == contrasena:
                    return User(role=UserRole.User)
                return None

        async def validar(cert, app):
            from cryptography.hazmat.primitives.serialization import Encoding
            from asyncua.common.utils import ServiceError
            if cert.public_bytes(Encoding.DER) != confiable:
                raise ServiceError(ua.StatusCodes.BadCertificateUntrusted)

        srv = Server(user_manager=Usuarios())
        await srv.init()
        srv.set_endpoint(f"opc.tcp://{host}:{port}/runggate/")
        srv.set_server_name("RungGate: PLC simulado de T2")
        await srv.set_application_uri("urn:runggate:simulador")
        srv.set_security_policy([ua.SecurityPolicyType.Aes256Sha256RsaPss_SignAndEncrypt,
                                 ua.SecurityPolicyType.Aes128Sha256RsaOaep_SignAndEncrypt,
                                 ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
        srv.set_identity_tokens([ua.UserNameIdentityToken])
        await srv.load_certificate(str(pki / "servidor.der"))
        await srv.load_private_key(str(pki / "servidor.pem"))
        srv.set_certificate_validator(validar)
        ns = await srv.register_namespace("urn:runggate:simulador:t2")
        obj = await srv.nodes.objects.add_object_with_id(ua.NodeId("T2", ns), ua.QualifiedName("T2", ns))
        for tag, ua_tipo, escribible, (tabla, addr, escala) in NODOS_T2:
            v = self._valor(ua_tipo, tabla, addr, escala)
            n = await obj.add_variable_with_id(ua.NodeId(f"T2.{tag}", ns), ua.QualifiedName(tag, ns),
                                               ua.Variant(v, getattr(ua.VariantType, ua_tipo)))
            if escribible:
                await n.set_writable()
            self.nodos[tag] = n
            self.ultimo[tag] = v
        self.srv = srv
        await srv.start()
        return srv

    async def sincronizar_entrada(self):
        """Lo que escribió un cliente OPC UA pasa a los registros del PLC antes del paso de física."""
        for tag, ua_tipo, escribible, (tabla, addr, escala) in NODOS_T2:
            if not escribible:
                continue
            v = await self.nodos[tag].read_value()
            if v == self.ultimo[tag]:
                continue
            if tabla == "coil":
                self.t2.coils[addr] = bool(v)
            else:
                self.t2.hr[addr] = int(v) & 0xFFFF

    async def publicar(self):
        """Después del paso de física, los nodos muestran los registros del PLC."""
        from asyncua import ua
        for tag, ua_tipo, escribible, (tabla, addr, escala) in NODOS_T2:
            v = self._valor(ua_tipo, tabla, addr, escala)
            estado = ua.StatusCode(ua.StatusCodes.Good)
            if tag == "LEVEL_T2" and self.t2.hr[UA_CALIDAD]:
                estado = ua.StatusCode(ua.StatusCodes.UncertainLastUsableValue)
            dv = ua.DataValue(ua.Variant(v, getattr(ua.VariantType, ua_tipo)), StatusCode=estado)
            await self.srv.write_attribute_value(self.nodos[tag].nodeid, dv)
            self.ultimo[tag] = v


class Reloj:
    """Cuántos pasos de física corresponden al tiempo real que pasó desde la última vuelta.

    El bucle duerme dt entre vueltas, pero cada vuelta también tarda (Modbus, OPC UA, la propia
    física). Si se diera un paso por vuelta, en una máquina lenta el tiempo simulado iría por
    detrás del real y una espera de 20 s del agente valdría, por ejemplo, 16 s de planta. Así
    se dan los pasos que hagan falta, siempre de tamaño dt, para seguir al reloj real. Si el
    proceso se quedó trabado mucho tiempo, se descarta el atraso en vez de saltar de golpe.
    """

    MAX_PASOS = 20

    def __init__(self, dt, clock=time.monotonic):
        self.dt = dt
        self.clock = clock
        self.ultimo = clock()
        self.pendiente = 0.0

    def pasos(self):
        ahora = self.clock()
        self.pendiente += ahora - self.ultimo
        self.ultimo = ahora
        n = int((self.pendiente + 1e-9) / self.dt)
        self.pendiente -= n * self.dt
        if n > self.MAX_PASOS:
            n, self.pendiente = self.MAX_PASOS, 0.0
        return n


async def main(host, port, time_scale, latido_corte_ms=DEFAULT_LATIDO_CORTE_MS, dt=0.05,
               opcua_port=4840, pki=ROOT / "config" / "pki"):
    sys.path.insert(0, str(ROOT))
    from runggate.pki import asegurar_laboratorio
    asegurar_laboratorio(pki)
    plant = Plant(latido_corte_ms)
    server1 = await serve(plant, host, port)
    server2 = await serve(plant.t2, host, port + 1)
    ua_srv = ServidorOpcUa(plant.t2)
    await ua_srv.iniciar(host, opcua_port, Path(pki))
    print(f"PLC simulado de T1 en {host}:{port} y de T2 en {host}:{port + 1} y opc.tcp://{host}:{opcua_port} "
          f"(time-scale x{time_scale}, corte por latido {latido_corte_ms} ms)", flush=True)
    try:
        async with server1, server2:
            reloj = Reloj(dt)
            while True:
                await ua_srv.sincronizar_entrada()
                for _ in range(reloj.pasos()):
                    plant.step(dt * time_scale)
                await ua_srv.publicar()
                await asyncio.sleep(dt)
    finally:
        await ua_srv.srv.stop()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5020, help="puerto del PLC de T1; el de T2 es el siguiente")
    ap.add_argument("--time-scale", type=float, default=1.0)
    ap.add_argument("--latido-corte-ms", type=int, default=DEFAULT_LATIDO_CORTE_MS,
                    help="tiempo real sin cambios en el latido de RungGate antes de que el PLC corte")
    ap.add_argument("--opcua-port", type=int, default=4840, help="puerto OPC UA del PLC de T2")
    ap.add_argument("--pki", default=str(ROOT / "config" / "pki"), help="certificados y credenciales del laboratorio")
    a = ap.parse_args()
    import logging
    logging.getLogger("asyncua").setLevel(logging.ERROR)  # el simulador no llena la consola de avisos
    asyncio.run(main(a.host, a.port, a.time_scale, a.latido_corte_ms, opcua_port=a.opcua_port, pki=Path(a.pki)))
