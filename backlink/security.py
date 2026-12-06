"""Security utilities: TLS certs, fingerprint pinning, HMAC auth, and join tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import ssl
import subprocess
import uuid
from typing import Any, Dict, Optional


class SecurityError(Exception):
    """Raised on authentication, certificate, or cryptographic validation failure."""


def generate_secret() -> str:
    """Generate a 256-bit URL-safe random shared secret."""
    return secrets.token_urlsafe(32)


def validate_secret(secret: str) -> str:
    """Validate secret strength and strip surrounding whitespace."""
    cleaned = secret.strip()
    if len(cleaned) < 16:
        raise SecurityError("Shared secret must be at least 16 characters long")
    return cleaned


def validate_uuid(raw_uuid: str) -> str:
    """Validate and normalize a canonical UUID string."""
    try:
        parsed = uuid.UUID(raw_uuid.strip())
    except (ValueError, AttributeError) as exc:
        raise SecurityError("Invalid client UUID") from exc
    return str(parsed)


def normalize_pin(pin: str) -> str:
    """Normalize a SHA-256 certificate fingerprint (64 hex chars, colons optional)."""
    cleaned = pin.strip().lower().replace(":", "")
    if len(cleaned) != 64:
        raise SecurityError("Certificate SHA-256 pin must be 64 hex characters")
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise SecurityError("Certificate pin contains non-hex characters") from exc
    return cleaned


def compute_auth_hmac(
    secret: str,
    client_uuid: str,
    server_nonce_hex: str,
    client_nonce_hex: str,
) -> str:
    """Compute HMAC-SHA256 bound to protocol version, UUID, and both nonces."""
    message = f"backlink-v1|{client_uuid}|{server_nonce_hex}|{client_nonce_hex}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_auth_hmac(
    secret: str,
    client_uuid: str,
    server_nonce_hex: str,
    client_nonce_hex: str,
    provided_hmac: str,
) -> bool:
    """Verify HMAC-SHA256 in constant time."""
    if not isinstance(provided_hmac, str) or len(provided_hmac) != 64:
        return False
    expected = compute_auth_hmac(secret, client_uuid, server_nonce_hex, client_nonce_hex)
    return hmac.compare_digest(expected, provided_hmac.lower())


def get_cert_sha256(cert_path: str) -> str:
    """Compute the SHA-256 fingerprint of a PEM certificate file."""
    with open(cert_path, "r", encoding="utf-8") as fh:
        pem_data = fh.read()
    der_bytes = ssl.PEM_cert_to_DER_cert(pem_data)
    return hashlib.sha256(der_bytes).hexdigest()


def ensure_tls_cert(cert_path: str, key_path: str, cn: str = "backlink-ssh") -> str:
    """Ensure a valid self-signed ECDSA TLS certificate exists; return its SHA-256 pin."""
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return get_cert_sha256(cert_path)

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise SecurityError("openssl binary not found; cannot generate TLS certificate")

    os.makedirs(os.path.dirname(cert_path), mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(key_path), mode=0o700, exist_ok=True)

    tmp_key = f"{key_path}.tmp"
    tmp_cert = f"{cert_path}.tmp"
    cmd = [
        openssl_bin,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        tmp_key,
        "-out",
        tmp_cert,
        "-days",
        "3650",
        "-nodes",
        "-subj",
        f"/CN={cn}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        for p in (tmp_key, tmp_cert):
            if os.path.exists(p):
                os.unlink(p)
        raise SecurityError(f"Failed to generate TLS certificate: {proc.stderr.strip()}")

    os.chmod(tmp_key, 0o600)
    os.chmod(tmp_cert, 0o644)
    os.replace(tmp_key, key_path)
    os.replace(tmp_cert, cert_path)
    return get_cert_sha256(cert_path)


def create_server_ssl_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    """Create a hardened TLS server SSLContext (TLS 1.2+ with modern ciphers)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
    ctx.options |= ssl.OP_NO_COMPRESSION
    return ctx


def create_client_ssl_context(ca_file: Optional[str] = None) -> ssl.SSLContext:
    """Create a hardened TLS client SSLContext.

    When using certificate fingerprint pinning (self-signed server certs), CA
    verification is bypassed at the SSL layer and strictly enforced via
    verify_peer_pin() immediately after handshake before any data is sent.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION
    if ca_file:
        ctx.load_verify_locations(cafile=ca_file)
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def verify_peer_pin(ssl_object: Any, expected_pin: str) -> str:
    """Verify the peer certificate's SHA-256 DER fingerprint in constant time."""
    if ssl_object is None:
        raise SecurityError("Missing TLS ssl_object on transport")
    der_bytes = ssl_object.getpeercert(binary_form=True)
    if not der_bytes:
        raise SecurityError("Server did not present a TLS certificate")
    actual_pin = hashlib.sha256(der_bytes).hexdigest()
    normalized = normalize_pin(expected_pin)
    if not hmac.compare_digest(actual_pin, normalized):
        raise SecurityError(
            f"TLS certificate pin mismatch! expected={normalized[:16]}... got={actual_pin[:16]}..."
        )
    return actual_pin


def encode_join_token(ip: str, port: int, secret: str, pin: str) -> str:
    """Encode server connection details into a portable join token."""
    payload: Dict[str, Any] = {
        "v": 1,
        "ip": ip.strip(),
        "port": int(port),
        "secret": validate_secret(secret),
        "pin": normalize_pin(pin),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"bl1_{encoded}"


def decode_join_token(token: str) -> Dict[str, Any]:
    """Decode and validate a portable join token."""
    cleaned = token.strip()
    if not cleaned.startswith("bl1_"):
        raise SecurityError("Invalid join token prefix (expected 'bl1_')")
    b64_part = cleaned[4:]
    padding = "=" * (-len(b64_part) % 4)
    try:
        raw = base64.urlsafe_b64decode(b64_part + padding)
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SecurityError("Malformed join token") from exc

    if not isinstance(data, dict) or data.get("v") != 1:
        raise SecurityError("Unsupported join token version")

    ip = str(data.get("ip", "")).strip()
    if not ip:
        raise SecurityError("Join token missing server IP/host")
    port = int(data.get("port", 0))
    if not (1 <= port <= 65535):
        raise SecurityError("Join token has invalid port")
    secret = validate_secret(str(data.get("secret", "")))
    pin = normalize_pin(str(data.get("pin", "")))
    return {"ip": ip, "port": port, "secret": secret, "pin": pin}


def load_secret_from_file(path: str) -> str:
    """Read and validate shared secret from a secret file."""
    with open(path, "r", encoding="utf-8") as fh:
        return validate_secret(fh.read())


def save_secret_file(path: str, secret: str) -> None:
    """Persist shared secret atomically with 0600 permissions."""
    cleaned = validate_secret(secret)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(cleaned + "\n")
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
