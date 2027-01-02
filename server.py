"""Serve Poseidon's Trident over HTTPS.

Without a certificate of your own, it creates one for this machine. Browsers
warn about those, because nobody vouches for it, but the connection is encrypted.

    python server.py
    TLS_CERT=fullchain.pem TLS_KEY=privkey.pem python server.py
"""

from __future__ import annotations

import ipaddress
import os
import signal
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import read_command_line, run
from config_manager import ConfigError, Settings
from ids import RuleError
from monitor import own_addresses


def create_certificate(folder: Path) -> tuple[Path, Path]:
    """Create a certificate for this machine, or reuse the one from last time."""
    cert_path, key_path = folder / "trident-cert.pem", folder / "trident-key.pem"
    if cert_path.exists() and key_path.exists():
        certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
        if certificate.not_valid_after_utc > datetime.now(timezone.utc):
            return cert_path, key_path
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Poseidon's Trident")])
    now = datetime.now(timezone.utc)
    hosts = [x509.DNSName("localhost"), x509.DNSName(socket.gethostname())]
    hosts += [
        x509.IPAddress(ipaddress.ip_address(address))
        for address in sorted(own_addresses() | {"127.0.0.1"})
    ]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=397))
        .add_extension(x509.SubjectAlternativeName(hosts), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_path.unlink(missing_ok=True)
    handle = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "wb") as file:
        file.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def main() -> int:
    """Start Trident with HTTPS."""
    options = read_command_line(
        "Serve the dashboard and the API over HTTPS, on port 5443 unless PORT says "
        "otherwise. Without a certificate in TLS_CERT and TLS_KEY it makes one."
    )
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        settings = Settings.from_env()
        if "PORT" not in os.environ:
            settings.port = 5443
        if not settings.tls_cert:
            cert, key = create_certificate(settings.data_dir)
            settings.tls_cert, settings.tls_key = str(cert), str(key)
            print(f"Using the certificate {cert}")
        return run(settings, options.open)
    except (ConfigError, RuleError) as error:
        print(f"Trident can't start: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
