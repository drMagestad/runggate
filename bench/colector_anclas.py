"""
Solo laboratorio: un colector de anclas por syslog sobre TLS (RFC 5425), para probar que
RungGate ancla su registro y qué hace cuando el colector se cae. En una planta, el colector
es el syslog o el SIEM de la planta, en otro equipo.

    c = Colector(carpeta)        # genera su certificado (colector.der / colector.pem) si falta
    c.arrancar()                 # escucha en 127.0.0.1, en un puerto libre (c.puerto)
    ... RUNGGATE_ANCLA=tls://localhost:{c.puerto}, RUNGGATE_ANCLA_CA={c.certificado} ...
    c.detener()                  # corta la conexión y deja de escuchar
"""
import json
import socket
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from runggate.pki import generar


class Colector:
    def __init__(self, carpeta, puerto=0):
        self.dir = Path(carpeta)
        self.certificado = self.dir / "colector.der"
        if not self.certificado.exists():
            generar(self.dir, "colector", "urn:runggate:colector", ExtendedKeyUsageOID.SERVER_AUTH, dias=2)
        pem = x509.load_der_x509_certificate(self.certificado.read_bytes()).public_bytes(serialization.Encoding.PEM)
        (self.dir / "colector.crt").write_bytes(pem)
        self.ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self.ctx.load_cert_chain(self.dir / "colector.crt", self.dir / "colector.pem")
        self.puerto = puerto
        self.anclas = []
        self._srv = None
        self._conexiones = []
        self._lock = threading.Lock()

    def arrancar(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.puerto))
        srv.listen()
        self.puerto = srv.getsockname()[1]
        with self._lock:
            self._srv = srv
        threading.Thread(target=self._aceptar, args=(srv,), daemon=True).start()
        return self

    def _aceptar(self, srv):
        while True:
            try:
                s, _ = srv.accept()
            except OSError:
                return
            try:
                s.settimeout(5)
                c = self.ctx.wrap_socket(s, server_side=True)
                c.settimeout(None)
            except (OSError, ssl.SSLError):
                s.close()
                continue
            with self._lock:
                vigente = self._srv is srv
                if vigente:
                    self._conexiones.append(c)
            if not vigente:
                # Se detuvo mientras se negociaba TLS: esta conexión ya no se atiende.
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                c.close()
                return
            threading.Thread(target=self._leer, args=(c,), daemon=True).start()

    def _leer(self, c):
        buf = b""
        while True:
            try:
                data = c.recv(65536)
            except OSError:
                return
            if not data:
                return
            buf += data
            while b" " in buf:
                largo, resto = buf.split(b" ", 1)
                if not largo.isdigit() or len(resto) < int(largo):
                    break
                msg, buf = resto[:int(largo)], resto[int(largo):]
                cuerpo = msg.decode("utf-8", "replace").split("runggate-ancla ", 1)
                if len(cuerpo) == 2:
                    with self._lock:
                        self.anclas.append(json.loads(cuerpo[1]))

    def detener(self):
        with self._lock:
            srv, self._srv = self._srv, None
        if srv is not None:
            try:
                srv.shutdown(socket.SHUT_RDWR)  # despierta al hilo que espera en accept()
            except OSError:
                pass
            srv.close()
        with self._lock:
            conexiones, self._conexiones = self._conexiones, []
        for c in conexiones:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            c.close()
