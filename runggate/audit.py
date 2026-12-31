"""
Registro de auditoría: JSONL encadenado por hash, con número de secuencia.

Cada entrada lleva `seq` (1, 2, 3...), el hash de la anterior (`prev`) y el suyo (`hash`).
Cambiar o sacar una línea del medio rompe la cadena. Borrar las últimas líneas no la rompe:
para eso están las anclas (`seq` y hash publicados en otro lado, por ejemplo un syslog
remoto) y `verificar --ancla`.

Desde la v0.10 las anclas pueden ir por syslog sobre TLS (RFC 5425), con el certificado del
colector fijado: `tls://host:puerto` y RUNGGATE_ANCLA_CA. Por UDP no se sabe si llegan; por
TLS cada envío fallido se cuenta, y RungGate restringe al agente a paradas si pasa demasiado
tiempo sin poder anclar (ver Guardian).

Un solo proceso escribe cada archivo: el candado exclusivo hace que un segundo RungGate
sobre el mismo log no arranque, en vez de bifurcar la cadena.

Uso:  python -m runggate.audit verificar RUTA [--ancla SEQ:HASH]
      python -m runggate.audit cerrar-cadena RUTA --motivo "texto"
"""
import argparse
import fcntl
import hashlib
import json
import logging
import logging.handlers
import os
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

GENESIS = "0" * 64


class ChainError(RuntimeError):
    """El log no pasa la verificación: RungGate no arranca hasta que una persona lo revise."""


class LogBusy(RuntimeError):
    """Otro proceso ya tiene abierto este log."""


def _digest(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def scan(lines):
    """Recorre las líneas y devuelve (entradas válidas, problema o None).

    El problema es (número de línea desde 1, explicación). Las entradas sin `seq` (logs de
    versiones anteriores) se aceptan solo antes de la primera que lo tenga.
    """
    prev, seq, entries = GENESIS, None, []
    for i, line in enumerate(lines, 1):
        try:
            e = json.loads(line)
            if not isinstance(e, dict):
                raise ValueError
        except ValueError:
            return entries, (i, "la línea no es JSON válido (¿quedó cortada?)")
        h = e.pop("hash", None)
        if e.get("prev") != prev:
            return entries, (i, "el hash anterior no coincide: falta o cambió una línea antes de esta")
        if h != _digest(e):
            return entries, (i, "el hash no coincide con el contenido: la línea fue modificada")
        if "seq" in e:
            expected = 1 if seq is None and i == 1 else (seq + 1 if seq is not None else None)
            if expected is not None and e["seq"] != expected:
                return entries, (i, f"secuencia {e['seq']}, se esperaba {expected}")
            seq = e["seq"]
        elif seq is not None:
            return entries, (i, "falta `seq` después de entradas que lo tienen")
        e["hash"] = h
        entries.append(e)
        prev = h
    return entries, None


def syslog_anchor(address):
    """Destino de anclas: un syslog (\"host:puerto\" por UDP, o la ruta de un socket local)."""
    if ":" in address:
        host, port = address.rsplit(":", 1)
        handler = logging.handlers.SysLogHandler(address=(host, int(port)))
    else:
        handler = logging.handlers.SysLogHandler(address=address)
    logger = logging.getLogger(f"runggate.anclas.{address}")
    logger.propagate = False
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        logger.addHandler(handler)
    return lambda a: logger.info("runggate-ancla " + json.dumps(a, sort_keys=True))


class AnclaTLS:
    """Manda anclas a un colector syslog por TLS (RFC 5425: syslog RFC 5424 con largo delante).

    `ca` es el certificado del colector (PEM o DER) o el de la CA que lo emitió: solo se acepta
    un colector que lo presente y cuyo nombre coincida con `host`. Mínimo TLS 1.2. Cada envío
    espera a que el sistema acepte los bytes; un error cierra la conexión y lanza la excepción,
    para que el registro la cuente. La conexión se rehace en el envío siguiente.
    """

    def __init__(self, host, port, ca, timeout=2.0, app="runggate"):
        self.host, self.port, self.timeout, self.app = host, int(port), timeout, app
        raw = Path(ca).read_bytes()
        self.ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if raw.lstrip().startswith(b"-----BEGIN"):
            self.ctx.load_verify_locations(cadata=raw.decode("ascii"))
        else:
            self.ctx.load_verify_locations(cadata=raw)
        self._sock = None
        self._lock = threading.Lock()

    def _conectar(self):
        s = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            self._sock = self.ctx.wrap_socket(s, server_hostname=self.host)
        except Exception:
            s.close()
            raise

    def mensaje(self, anchor):
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(anchor.get("ts", time.time())))
        cuerpo = "runggate-ancla " + json.dumps(anchor, sort_keys=True)
        # PRI 110 = facility log audit (13) * 8 + severidad informativa (6).
        msg = f"<110>1 {ts} {socket.gethostname()[:255] or '-'} {self.app} {os.getpid()} ANCLA - {cuerpo}".encode()
        return str(len(msg)).encode() + b" " + msg

    def __call__(self, anchor):
        data = self.mensaje(anchor)
        with self._lock:
            try:
                if self._sock is None:
                    self._conectar()
                self._sock.sendall(data)
            except Exception:
                self.cerrar()
                raise

    def cerrar(self):
        s, self._sock = self._sock, None
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def crear_ancla(destino, ca=None):
    """El destino de las anclas a partir de RUNGGATE_ANCLA. Devuelve (función, tipo).

    tipo es "tls" (syslog sobre TLS), "udp" (syslog sin protección: solo laboratorio) o "local"
    (socket del syslog de esta máquina, como /dev/log)."""
    if destino.startswith("tls://"):
        u = urlsplit(destino)
        if not u.hostname or not u.port:
            raise ValueError("RUNGGATE_ANCLA: usá tls://host:puerto")
        if not ca:
            raise ValueError("con anclas por TLS hace falta RUNGGATE_ANCLA_CA (el certificado del colector o de su CA)")
        return AnclaTLS(u.hostname, u.port, ca), "tls"
    return syslog_anchor(destino), ("udp" if ":" in destino else "local")


class AuditLog:
    ANCHOR_EVERY = 100
    ANCHOR_PERIOD_S = 60.0

    def __init__(self, path, anchor=None):
        self.path = Path(path)
        self.anchor = anchor
        self.anchor_errors = 0
        self.anchor_error = None              # el último error al anclar (None si el último envío anduvo)
        self.ultima_ancla_ok = time.monotonic()
        self._lock = threading.Lock()  # la vigilancia y las escrituras registran desde hilos distintos
        self._broken = None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self._fd)
            raise LogBusy(f"{self.path}: otro proceso ya escribe este registro; no se arranca un segundo RungGate sobre él.")
        try:
            entries, problem = scan(self._read_lines())
        except Exception:
            self._release()
            raise
        if problem:
            self._release()
            line, why = problem
            raise ChainError(f"{self.path}, línea {line}: {why}. RungGate no arranca con el registro roto. "
                             "Revisalo y, si corresponde, usá `python -m runggate.audit cerrar-cadena`.")
        self.prev = entries[-1]["hash"] if entries else GENESIS
        self.seq = entries[-1].get("seq", len(entries)) if entries else 0
        self._entries_at_open = entries
        self._last_anchor = (self.seq, time.monotonic())
        self._send_anchor("apertura")

    def _read_lines(self):
        with open(self.path, encoding="utf-8") as f:
            return [line for line in f.read().splitlines() if line.strip()]

    def _release(self):
        fd, self._fd = self._fd, None
        if fd is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def entries_at_open(self):
        """Las entradas que había al abrir el registro (ya verificadas). Se entregan una sola vez."""
        entries, self._entries_at_open = self._entries_at_open, []
        return entries

    def append(self, entry, sync=False):
        """Agrega una entrada. Con sync=True no vuelve hasta que está en disco.

        Si la escritura falla, lanza la excepción y el registro queda inutilizable: una línea a
        medias rompería la cadena, así que no se sigue escribiendo encima.
        """
        with self._lock:
            if self._fd is None:
                raise OSError(f"{self.path}: el registro está cerrado")
            if self._broken:
                raise OSError(f"{self.path}: el registro quedó inutilizable ({self._broken})")
            entry = dict(entry, seq=self.seq + 1, prev=self.prev)
            entry["hash"] = _digest(entry)
            data = (json.dumps(entry, ensure_ascii=False) + "\n").encode()
            try:
                written = os.write(self._fd, data)
                if written != len(data):
                    raise OSError(f"escritura parcial: {written} de {len(data)} bytes")
                if sync:
                    os.fsync(self._fd)
            except OSError as e:
                self._broken = str(e)
                raise
            self.prev, self.seq = entry["hash"], entry["seq"]
            seq0, t0 = self._last_anchor
            if self.seq - seq0 >= self.ANCHOR_EVERY or time.monotonic() - t0 >= self.ANCHOR_PERIOD_S:
                self._send_anchor("periodica")
            return entry

    def _send_anchor(self, kind):
        self._last_anchor = (self.seq, time.monotonic())
        if self.anchor is None:
            return
        try:
            self.anchor({"registro": self.path.name, "seq": self.seq, "hash": self.prev, "tipo": kind, "ts": time.time()})
        except Exception as e:
            self.anchor_errors += 1  # un ancla perdida no frena la planta: queda contada y el Guardian decide
            self.anchor_error = f"{type(e).__name__}: {e}"[:200]
            return False
        self.anchor_error = None
        self.ultima_ancla_ok = time.monotonic()
        return True

    def anclar_ahora(self, kind="verificacion"):
        """Manda un ancla ya. Devuelve True si salió (o si no hay destino configurado)."""
        with self._lock:
            if self._fd is None:
                return False
            if self.anchor is None:
                return True
            return self._send_anchor(kind)

    def close(self):
        with self._lock:
            if self._fd is None:
                return
            self._send_anchor("cierre")
            self._release()
        cerrar = getattr(self.anchor, "cerrar", None)
        if cerrar:
            cerrar()

    @staticmethod
    def verify(path):
        """(True, None) si la cadena está sana; si no, (False, índice de la primera línea mala desde 0)."""
        p = Path(path)
        lines = [line for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
        _, problem = scan(lines)
        return (True, None) if problem is None else (False, problem[0] - 1)


# ---------- herramientas para el operador ----------
def verificar(path, ancla=None):
    lines = [line for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    entries, problem = scan(lines)
    if problem:
        return False, f"cadena rota en la línea {problem[0]}: {problem[1]}"
    last = entries[-1] if entries else None
    msg = f"cadena íntegra: {len(entries)} entradas, última seq {last.get('seq') if last else 0}"
    if ancla:
        seq, h = ancla.split(":", 1)
        seq = int(seq)
        hit = next((e for e in entries if e.get("seq") == seq), None)
        if hit is None:
            return False, f"el ancla seq {seq} no está en el registro: borraron el final o es otro registro"
        if hit["hash"] != h:
            return False, f"el ancla seq {seq} no coincide: el registro fue reescrito"
        msg += f"; coincide con el ancla seq {seq}"
    return True, msg


def cerrar_cadena(path, motivo):
    """Archiva un registro roto y abre uno nuevo cuya primera entrada cita lo último válido."""
    if not motivo or not motivo.strip():
        raise ValueError("hace falta un motivo: queda escrito en el registro nuevo")
    p = Path(path)
    lines = [line for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    entries, problem = scan(lines)
    if problem is None:
        raise ValueError("la cadena está íntegra: no hay nada que cerrar")
    archived = p.with_name(f"{p.name}.rota-{time.strftime('%Y%m%d-%H%M%S')}")
    os.rename(p, archived)
    last = entries[-1] if entries else {}
    log = AuditLog(p)
    try:
        log.append({
            "ts": time.time(), "agent": "runggate/auditoria", "verdict": "CADENA_NUEVA",
            "motivo": motivo.strip()[:500],
            "cadena_anterior": {"archivo": archived.name, "ultima_seq_valida": last.get("seq"),
                                "ultimo_hash_valido": last.get("hash"), "linea_rota": problem[0],
                                "problema": problem[1]},
        }, sync=True)
    finally:
        log.close()
    return archived


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m runggate.audit", description="Verificación del registro de auditoría.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verificar")
    v.add_argument("ruta")
    v.add_argument("--ancla", help="SEQ:HASH publicado en otro lado (syslog, SIEM)")
    c = sub.add_parser("cerrar-cadena")
    c.add_argument("ruta")
    c.add_argument("--motivo", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "verificar":
        ok, msg = verificar(a.ruta, a.ancla)
        print(msg)
        return 0 if ok else 2
    try:
        archived = cerrar_cadena(a.ruta, a.motivo)
    except (ValueError, LogBusy) as e:
        print(e)
        return 2
    print(f"Registro roto archivado como {archived.name}; cadena nueva en {a.ruta}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
