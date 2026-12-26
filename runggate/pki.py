"""
Certificados para OPC UA.

  python -m runggate.pki cliente --dir config/pki
      Genera el certificado de aplicación de RungGate (cliente OPC UA) y su clave privada,
      cifrada con la contraseña de la variable de entorno RUNGGATE_OPCUA_CLAVE_CERT.
      El certificado (cliente.der) se le entrega al administrador del servidor OPC UA para
      que lo agregue a su lista de confianza. La clave privada no sale de esta máquina.

  python -m runggate.pki laboratorio --dir config/pki
      Solo para el simulador: genera además el certificado del servidor simulado y
      credenciales al azar en lab.env. Nunca usar estos archivos contra una planta.

Los certificados son autofirmados y duran 365 días. En una planta, lo normal es que los
emita la PKI de la planta; RungGate solo necesita el certificado del servidor (o su huella
SHA-256) y el suyo propio.
"""
import argparse
import datetime
import hashlib
import ipaddress
import os
import secrets
import socket
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

APP_URI_CLIENTE = "urn:runggate:cliente"
APP_URI_SERVIDOR = "urn:runggate:simulador"
ENV_CLAVE_CERT = "RUNGGATE_OPCUA_CLAVE_CERT"
DIAS = 365


def huella(der):
    """Huella SHA-256 de un certificado DER, en hexadecimal (la que se declara en tags.yaml)."""
    return hashlib.sha256(der).hexdigest()


def _certificado(key, nombre, uri, uso, dias=DIAS, dns=("localhost",), ips=("127.0.0.1",)):
    sujeto = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre),
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RungGate")])
    ahora = datetime.datetime.now(datetime.UTC)
    alt = [x509.UniformResourceIdentifier(uri)]
    alt += [x509.DNSName(d) for d in dns]
    alt += [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    return (x509.CertificateBuilder()
            .subject_name(sujeto).issuer_name(sujeto)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora - datetime.timedelta(minutes=5))
            .not_valid_after(ahora + datetime.timedelta(days=dias))
            .add_extension(x509.SubjectAlternativeName(alt), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=True,
                                         data_encipherment=True, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([uso]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))


def _escribir(path, data, privado=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if privado:
        # Se crea con permisos solo para el dueño antes de escribir el contenido.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    else:
        path.write_bytes(data)


def generar(dir_, nombre, uri, uso, clave=None, dias=DIAS, dns=None):
    """Genera `nombre`.der y `nombre`.pem en `dir_`. Con `clave`, la privada queda cifrada."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    dns = dns or ("localhost", socket.gethostname())
    cert = _certificado(key, f"RungGate {nombre}", uri, uso, dias, dns=tuple(dict.fromkeys(dns)))
    cifrado = serialization.BestAvailableEncryption(clave.encode()) if clave else serialization.NoEncryption()
    der = cert.public_bytes(serialization.Encoding.DER)
    _escribir(dir_ / f"{nombre}.der", der)
    _escribir(dir_ / f"{nombre}.pem", key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                         cifrado), privado=True)
    return der


def laboratorio(dir_, dias=DIAS):
    """PKI y credenciales del simulador. Devuelve el texto de lab.env."""
    dir_ = Path(dir_)
    clave_cert = secrets.token_urlsafe(24)
    usuario, contrasena = "runggate", secrets.token_urlsafe(24)
    generar(dir_, "cliente", APP_URI_CLIENTE, ExtendedKeyUsageOID.CLIENT_AUTH, clave=clave_cert, dias=dias)
    generar(dir_, "servidor", APP_URI_SERVIDOR, ExtendedKeyUsageOID.SERVER_AUTH, dias=dias)
    env = (
        "# Solo laboratorio: credenciales al azar del simulador OPC UA. No van al repositorio.\n"
        f"{ENV_CLAVE_CERT}={clave_cert}\n"
        f"RUNGGATE_T2_USUARIO={usuario}\n"
        f"RUNGGATE_T2_CONTRASENA={contrasena}\n"
    )
    _escribir(dir_ / "lab.env", env.encode(), privado=True)
    return env


def cargar_env(path, environ=None):
    """Carga un archivo NOMBRE=valor (como lab.env) en el entorno, sin pisar lo que ya está."""
    environ = os.environ if environ is None else environ
    for linea in Path(path).read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        k, v = linea.split("=", 1)
        environ.setdefault(k.strip(), v.strip())


def asegurar_laboratorio(dir_):
    """Si falta la PKI del laboratorio (o algún certificado venció), la genera. Carga lab.env."""
    dir_ = Path(dir_)
    archivos = [dir_ / n for n in ("cliente.der", "cliente.pem", "servidor.der", "servidor.pem", "lab.env")]
    vigente = all(p.exists() for p in archivos)
    if vigente:
        ahora = datetime.datetime.now(datetime.UTC)
        for n in ("cliente.der", "servidor.der"):
            c = x509.load_der_x509_certificate((dir_ / n).read_bytes())
            if c.not_valid_after_utc <= ahora + datetime.timedelta(days=1):
                vigente = False
    if not vigente:
        laboratorio(dir_)
    cargar_env(dir_ / "lab.env")
    return dir_


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m runggate.pki", description="Certificados OPC UA de RungGate.")
    ap.add_argument("accion", choices=["cliente", "laboratorio"])
    ap.add_argument("--dir", default="config/pki")
    ap.add_argument("--dias", type=int, default=DIAS)
    ap.add_argument("--dns", action="append", help="nombre DNS de esta máquina para el certificado (se puede repetir)")
    a = ap.parse_args(argv)
    d = Path(a.dir)
    if a.accion == "cliente":
        clave = os.environ.get(ENV_CLAVE_CERT)
        if not clave:
            print(f"Falta la variable de entorno {ENV_CLAVE_CERT} (contraseña de la clave privada).", file=sys.stderr)
            return 2
        der = generar(d, "cliente", APP_URI_CLIENTE, ExtendedKeyUsageOID.CLIENT_AUTH, clave=clave, dias=a.dias, dns=a.dns)
        print(f"Certificado de RungGate: {d / 'cliente.der'} (huella SHA-256 {huella(der)})")
        print("Entregalo al administrador del servidor OPC UA para que lo agregue a su lista de confianza.")
        return 0
    laboratorio(d, a.dias)
    print(f"PKI de laboratorio en {d}. Antes de arrancar RungGate:  set -a; . {d / 'lab.env'}; set +a")
    return 0


if __name__ == "__main__":
    sys.exit(main())
