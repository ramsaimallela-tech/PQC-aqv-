"""Encrypted keystore for private keys and signing keys.

Format: JSON envelope (`pqc-keystore-v1`) containing
  - PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) passphrase KDF
  - AES-256-GCM AEAD over the JSON key material (format string as AAD)

Plaintext/legacy keystore files are rejected. Files are written atomically with
permissions 0600. Passphrase resolution order: explicit argument, environment
variable PQC_KEYSTORE_PASSPHRASE, interactive getpass prompt (TTY only).
"""
from __future__ import annotations

import base64
import getpass
import json
import os
import pathlib
import sys
import tempfile
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEYSTORE_FORMAT = "pqc-keystore-v1"
KDF_NAME = "pbkdf2-hmac-sha256"
KDF_ITERATIONS = 600_000
MIN_KDF_ITERATIONS = 100_000
MAX_KDF_ITERATIONS = 5_000_000
SALT_BYTES = 16
NONCE_BYTES = 12
MIN_PASSPHRASE_LEN = 8
_AAD = KEYSTORE_FORMAT.encode("ascii")
ENV_VAR = "PQC_KEYSTORE_PASSPHRASE"


class KeyStoreError(ValueError):
    """Raised for keystore format, passphrase, or I/O problems."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: Any, field: str) -> bytes:
    if not isinstance(text, str):
        raise KeyStoreError(f"Invalid keystore field '{field}'")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise KeyStoreError(f"Invalid base64 in keystore field '{field}'") from exc


def resolve_passphrase(passphrase: Optional[str] = None, *, confirm: bool = False) -> str:
    """Resolve a passphrase without ever storing it on disk."""
    if passphrase:
        return passphrase
    env = os.environ.get(ENV_VAR)
    if env:
        return env
    if sys.stdin is not None and sys.stdin.isatty():
        first = getpass.getpass("Keystore passphrase: ")
        if not first:
            raise KeyStoreError("Empty passphrase")
        if confirm:
            second = getpass.getpass("Confirm keystore passphrase: ")
            if first != second:
                raise KeyStoreError("Passphrases do not match")
        return first
    raise KeyStoreError(
        f"Keystore passphrase required. Set {ENV_VAR} or run interactively."
    )


def _derive_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_keystore_data(data: Dict[str, Any], passphrase: str) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise KeyStoreError("Keystore payload must be a JSON object")
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise KeyStoreError(f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key = _derive_key(passphrase, salt, KDF_ITERATIONS)
    plaintext = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _AAD)
    return {
        "format": KEYSTORE_FORMAT,
        "kdf": {"name": KDF_NAME, "iterations": KDF_ITERATIONS, "salt": _b64e(salt)},
        "cipher": "AES-256-GCM",
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
    }


def decrypt_keystore_data(envelope: Dict[str, Any], passphrase: str) -> Dict[str, Any]:
    if not isinstance(envelope, dict) or envelope.get("format") != KEYSTORE_FORMAT:
        raise KeyStoreError(
            "Unsupported keystore format. Plaintext/legacy keystores are not accepted; "
            f"expected format '{KEYSTORE_FORMAT}'."
        )
    kdf_info = envelope.get("kdf")
    if not isinstance(kdf_info, dict) or kdf_info.get("name") != KDF_NAME:
        raise KeyStoreError("Unsupported keystore KDF")
    try:
        iterations = int(kdf_info.get("iterations", 0))
    except (TypeError, ValueError) as exc:
        raise KeyStoreError("Invalid keystore KDF iterations") from exc
    if not (MIN_KDF_ITERATIONS <= iterations <= MAX_KDF_ITERATIONS):
        raise KeyStoreError("Keystore KDF iterations out of allowed range")
    if envelope.get("cipher") != "AES-256-GCM":
        raise KeyStoreError("Unsupported keystore cipher")
    salt = _b64d(kdf_info.get("salt"), "kdf.salt")
    nonce = _b64d(envelope.get("nonce"), "nonce")
    ciphertext = _b64d(envelope.get("ciphertext"), "ciphertext")
    if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES:
        raise KeyStoreError("Invalid keystore salt/nonce length")
    key = _derive_key(passphrase, salt, iterations)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, _AAD)
    except InvalidTag as exc:
        raise KeyStoreError("Invalid keystore passphrase or corrupted keystore") from exc
    try:
        data = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise KeyStoreError("Corrupted keystore payload") from exc
    if not isinstance(data, dict):
        raise KeyStoreError("Corrupted keystore payload")
    return data


def load_keystore(path: pathlib.Path, passphrase: Optional[str] = None) -> Dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise KeyStoreError(f"Cannot read keystore '{path}': {exc}") from exc
    try:
        envelope = json.loads(raw)
    except Exception as exc:
        raise KeyStoreError(f"Keystore '{path}' is not valid JSON") from exc
    if not isinstance(envelope, dict) or envelope.get("format") != KEYSTORE_FORMAT:
        raise KeyStoreError(
            "Unsupported keystore format. Plaintext/legacy keystores are not accepted; "
            f"expected format '{KEYSTORE_FORMAT}'."
        )
    return decrypt_keystore_data(envelope, resolve_passphrase(passphrase))


def save_keystore(path: pathlib.Path, data: Dict[str, Any], passphrase: Optional[str] = None) -> None:
    resolved = resolve_passphrase(passphrase, confirm=True)
    envelope = encrypt_keystore_data(data, resolved)
    payload = (json.dumps(envelope, indent=2) + "\n").encode("utf-8")
    parent = path.parent if str(path.parent) else pathlib.Path(".")
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise KeyStoreError(f"Cannot create keystore directory '{parent}': {exc}") from exc
    fd = -1
    tmp_path: Optional[pathlib.Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".keystore-", suffix=".tmp", dir=str(parent))
        tmp_path = pathlib.Path(tmp_name)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
        tmp_path = None
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError as exc:
        raise KeyStoreError(f"Cannot write keystore '{path}': {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
