"""
=====================================================================
AEGIS-X | security/crypto.py - encryption and digital signatures
Source : Lab 6 (secure_comm.py: RSA-3072, PSS signatures, AES-GCM)
         Lab 1 / Assignment 5 (encrypt sensitive records before storing)
---------------------------------------------------------------------
What this file does (plain words)
  1. AES-256-GCM: encrypts the reviewer's private notes before they are
     saved to disk. GCM also detects if the saved text was changed.
  2. RSA-3072 + PSS: each reviewer has a private key. When a reviewer
     approves a change, they SIGN the exact fingerprint (SHA-256) of the
     change. Before merging, the system checks this signature with the
     reviewer's public key. A changed diff = a different fingerprint =
     the signature no longer matches = no merge.
---------------------------------------------------------------------
Change log
  v1.0  2026-12-07  First version, ported from Lab 6.
  v1.1  2026-12-08  Comments rewritten; long one-line calls split into
                    named steps. No logic change.
=====================================================================
"""

import base64
import os
import secrets

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aegis import config

# Lab 6 Task 1: 3072-bit RSA, about 128-bit security strength (NIST).
RSA_KEY_SIZE = 3072

# PSS padding = the modern, recommended way to sign with RSA (Lab 6 Part 2).
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

NONCE_BYTES = 12    # AES-GCM uses a 96-bit (12-byte) nonce


# ===========================================================================
# 1. AES-256-GCM (encryption that also detects changes)
# ===========================================================================
def _load_data_key():
    """Return the 256-bit AES key (create it on first use)."""
    config.ensure_dirs()
    key_file = config.KEYS_DIR / "records_aes256.key"
    if not key_file.exists():
        key_file.write_bytes(AESGCM.generate_key(bit_length=256))
        try:
            key_file.chmod(0o600)
        except OSError:
            pass
    return key_file.read_bytes()


def encrypt_text(plaintext, associated_data=b"aegis-x"):
    """Encrypt a text. Returns one base64 string = nonce + ciphertext.

    Why this step matters:
      - A NEW random nonce is used for every message. Re-using a nonce with
        the same key would break GCM's security (Lab 6).
      - The nonce is not secret, so we store it in front of the ciphertext;
        decrypt_text cuts it off again.
    """
    nonce = os.urandom(NONCE_BYTES)
    aes = AESGCM(_load_data_key())
    ciphertext = aes.encrypt(nonce, plaintext.encode("utf-8"), associated_data)
    return base64.b64encode(nonce + ciphertext).decode()   # base64 = safe to store as text


def decrypt_text(token, associated_data=b"aegis-x"):
    """Decrypt what encrypt_text produced.

    Why this step matters:
      If even one byte was changed on disk, GCM raises InvalidTag instead
      of returning wrong text. We turn that into a clear error message.
    """
    raw = base64.b64decode(token)
    nonce = raw[:NONCE_BYTES]          # first 12 bytes
    ciphertext = raw[NONCE_BYTES:]     # the rest
    try:
        plaintext = AESGCM(_load_data_key()).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise ValueError("record was modified or the key is wrong") from exc
    return plaintext.decode("utf-8")


# ===========================================================================
# 2. RSA-PSS signatures, one key pair per reviewer (Lab 6 Part 2 and Part 4)
# ===========================================================================
def _passphrase(username):
    """Password that protects the reviewer's private key file.

    Note (honest limitation, also in the report): in this local prototype
    the passphrase file sits in data/keys/. A real system would keep it in
    a key vault (phase 2 of the proposal: Azure Key Vault).
    """
    pass_file = config.KEYS_DIR / f"{username}.pass"
    if not pass_file.exists():
        pass_file.write_text(secrets.token_urlsafe(32))
        try:
            pass_file.chmod(0o600)
        except OSError:
            pass
    return pass_file.read_text().strip().encode()


def ensure_signing_key(username):
    """Return the reviewer's RSA private key; create the key pair the first time.

    Why this step matters:
      The private key is saved ENCRYPTED (BestAvailableEncryption), so a
      copied key file alone is useless. The public key is saved next to it
      so anyone can VERIFY a signature, but only the owner can CREATE one.
    """
    config.ensure_dirs()
    private_file = config.KEYS_DIR / f"{username}_private.pem"
    public_file = config.KEYS_DIR / f"{username}_public.pem"

    if not private_file.exists():
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)

        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(_passphrase(username)),
        )
        private_file.write_bytes(private_pem)

        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        public_file.write_bytes(public_pem)

    return serialization.load_pem_private_key(private_file.read_bytes(),
                                              password=_passphrase(username))


def load_public_key(username):
    """Return the reviewer's public key, or None if this user has no key yet."""
    path = config.KEYS_DIR / f"{username}_public.pem"
    if not path.exists():
        return None
    return serialization.load_pem_public_key(path.read_bytes())


def sign(username, message):
    """Sign a message with the reviewer's private key. Returns base64 text.

    Example message: "APPROVE|review-1|<sha256 of diff>|dev2"
    """
    private_key = ensure_signing_key(username)
    signature = private_key.sign(message.encode("utf-8"), PSS, hashes.SHA256())
    return base64.b64encode(signature).decode()


def verify(username, message, signature_b64):
    """True if the signature is valid for this message and this user.

    Why this step matters:
      verify() raises InvalidSignature when the message or signature was
      changed. We return False instead, so the caller can simply refuse
      the merge (fail closed).
    """
    public_key = load_public_key(username)
    if public_key is None:
        return False
    try:
        public_key.verify(base64.b64decode(signature_b64), message.encode("utf-8"),
                          PSS, hashes.SHA256())
        return True
    except (InvalidSignature, ValueError):
        return False
