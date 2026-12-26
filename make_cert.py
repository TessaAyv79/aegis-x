"""
=====================================================================
AEGIS-X | make_cert.py - self-signed certificate for HTTPS
Source : Lab 6 (public-key cryptography), used here for transport security
---------------------------------------------------------------------
How to run
  python make_cert.py
  streamlit run app_gui.py --server.sslCertFile data/keys/localhost.pem --server.sslKeyFile data/keys/localhost-key.pem
  then open https://localhost:8501

What it does (plain words)
  Creates a key pair (elliptic curve P-256) and a certificate that says
  "this key belongs to localhost". With it, the browser and the console
  talk over an encrypted HTTPS connection, so passwords and OTPs are not
  sent in clear text.

  The browser shows a warning, because the certificate is SELF-signed
  (no public authority vouches for it). That is expected for a local demo;
  a real deployment would use a certificate from a trusted CA.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-08  First version (P-256, 30 days, localhost + 127.0.0.1).
  v1.1  2026-12-08  Comments rewritten; the builder chain split into
                    named steps. No logic change.
=====================================================================
"""

import ipaddress
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from aegis import config

VALID_DAYS = 30


def main():
    config.ensure_dirs()

    # 1. Private key on the P-256 curve (smaller and faster than RSA, same strength level).
    key = ec.generate_private_key(ec.SECP256R1())

    # 2. Self-signed: the "subject" (who the cert is for) and the "issuer" (who signs it) are the same.
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)

    # 3. The names the certificate is valid for. Browsers check this list.
    alt_names = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ])

    # 4. Build and sign the certificate, one property at a time.
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(name)
    builder = builder.issuer_name(name)
    builder = builder.public_key(key.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(now - timedelta(minutes=1))   # 1 min back: allows small clock differences
    builder = builder.not_valid_after(now + timedelta(days=VALID_DAYS))
    builder = builder.add_extension(alt_names, critical=False)
    certificate = builder.sign(key, hashes.SHA256())

    # 5. Save both files in data/keys/ (never committed to Git, see .gitignore).
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())   # Streamlit needs an unencrypted key file
    (config.KEYS_DIR / "localhost.pem").write_bytes(cert_pem)
    (config.KEYS_DIR / "localhost-key.pem").write_bytes(key_pem)
    print(f"Certificate written to data/keys/localhost.pem (valid {VALID_DAYS} days).")


if __name__ == "__main__":
    main()
