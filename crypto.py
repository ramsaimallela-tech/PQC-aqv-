"""Post-quantum crypto-agility library (liboqs-only).

Provides:
- Real NIST PQC through liboqs (`oqs` module):
  - ML-KEM-512/768/1024 (FIPS 203) for key establishment
  - ML-DSA-44/65/87 (FIPS 204) for digital signatures
- Config-driven algorithm selection (no application-code lock-in)
- Hybrid key establishment: X25519 + ML-KEM, HKDF-SHA256, AES-256-GCM
- Mandatory ML-DSA signatures over canonical bundle records
- Versioned key material and bundle format (crypto-agility + migration)
- Encrypted per-department keystore with key versioning

There is no pure-Python, toy, HMAC, RSA-legacy, or other fallback backend.
If native liboqs / liboqs-python is unavailable, cryptographic operations raise
a clear RuntimeError.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import pathlib
import tempfile
import time
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from keystore import (
    KEYSTORE_FORMAT,
    KeyStoreError,
    load_keystore,
    resolve_passphrase,
    save_keystore,
)

# ---------------- Required liboqs backend ----------------
try:
    import oqs as _oqs  # liboqs-python
    _OQS_AVAILABLE = True
except Exception:
    _oqs = None
    _OQS_AVAILABLE = False

OQS_REQUIRED_MSG = (
    "liboqs-python (module 'oqs') is required for all cryptographic operations. "
    "Install native liboqs (e.g. cmake --install build --prefix /usr/local && ldconfig) "
    "and then `pip install liboqs-python`. No insecure fallback is provided."
)

BUNDLE_VERSION = "pqc-hybrid-v2"
KEYRING_SCHEMA = 2
DEFAULT_CONFIG_PATH = pathlib.Path(__file__).with_name("pqc_config.json")

# ---------------- Config (config-driven algorithm switch) ----------------
DEFAULT_CONFIG: Dict[str, Any] = {
    "active_kem": "ML-KEM-768",          # NIST FIPS 203 primary
    "backup_kem": "ML-KEM-1024",         # diversity / higher security backup
    "active_sig": "ML-DSA-65",           # NIST FIPS 204 primary
    "backup_sig": "ML-DSA-87",           # diversity / higher security backup
    "hybrid_mode": True,                 # hybrid key establishment: X25519 + ML-KEM
}

# ---------------- Algorithm Registry (crypto-agility core) ----------------
REGISTRY: Dict[str, type] = {}


def register(name: str, cls: type) -> None:
    REGISTRY[name] = cls


def make(name: str, kind: Optional[str] = None):
    if not isinstance(name, str) or name not in REGISTRY:
        raise ValueError(f"Unknown algorithm {name!r}. Available: {sorted(REGISTRY)}")
    cls = REGISTRY[name]
    if kind is not None and getattr(cls, "kind", "") != kind:
        raise ValueError(f"Algorithm {name!r} is not a valid {kind} algorithm")
    return cls()


# ---------------- KEM adapters (liboqs only) ----------------
class _BaseKEM:
    name: str = "BASE"
    kind: str = "kem"
    standard: str = ""

    def keygen(self) -> Dict[str, Any]:
        raise NotImplementedError

    def encaps(self, pub: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    def decaps(self, ct: str, priv: Dict[str, Any]) -> bytes:
        raise NotImplementedError


class _OQSKEM(_BaseKEM):
    standard = "NIST FIPS 203 (ML-KEM) via liboqs"
    oqs_name: str = ""

    def _require_oqs(self) -> None:
        if not _OQS_AVAILABLE or _oqs is None:
            raise RuntimeError(OQS_REQUIRED_MSG)

    def keygen(self) -> Dict[str, Any]:
        self._require_oqs()
        with _oqs.KeyEncapsulation(self.oqs_name) as kem:
            pk = kem.generate_keypair()
            sk = kem.export_secret_key()
        return {
            "pub": {"ek": _b64e(pk), "backend": "oqs"},
            "priv": {"dk": _b64e(sk), "backend": "oqs"},
            "meta": {"alg": self.name, "standard": self.standard, "backend": "liboqs"},
        }

    def encaps(self, pub: Dict[str, Any]) -> Dict[str, Any]:
        self._require_oqs()
        try:
            ek = _b64d(pub["ek"])
        except Exception as exc:
            raise ValueError("Invalid ML-KEM public key material") from exc
        with _oqs.KeyEncapsulation(self.oqs_name) as kem:
            ct, ss = kem.encap_secret(ek)
        return {"ct": _b64e(ct), "ss": ss}

    def decaps(self, ct: str, priv: Dict[str, Any]) -> bytes:
        self._require_oqs()
        try:
            sk = _b64d(priv["dk"])
            ct_bytes = _b64d(ct)
        except Exception as exc:
            raise ValueError("Invalid ML-KEM key/ciphertext encoding") from exc
        with _oqs.KeyEncapsulation(self.oqs_name, secret_key=sk) as kem:
            return kem.decap_secret(ct_bytes)


class MLKEM512(_OQSKEM):
    name = "ML-KEM-512"
    oqs_name = "ML-KEM-512"


class MLKEM768(_OQSKEM):
    name = "ML-KEM-768"
    oqs_name = "ML-KEM-768"


class MLKEM1024(_OQSKEM):
    name = "ML-KEM-1024"
    oqs_name = "ML-KEM-1024"


# ---------------- Signature adapters (liboqs only) ----------------
class _BaseSig:
    name: str = "BASE"
    kind: str = "sig"
    standard: str = ""

    def keygen(self) -> Dict[str, Any]:
        raise NotImplementedError

    def sign(self, priv: Dict[str, Any], msg: bytes) -> str:
        raise NotImplementedError

    def verify(self, pub: Dict[str, Any], msg: bytes, sig_b64: str) -> bool:
        raise NotImplementedError


class _OQSSig(_BaseSig):
    standard = "NIST FIPS 204 (ML-DSA) via liboqs"
    oqs_name: str = ""

    def _require_oqs(self) -> None:
        if not _OQS_AVAILABLE or _oqs is None:
            raise RuntimeError(OQS_REQUIRED_MSG)

    def keygen(self) -> Dict[str, Any]:
        self._require_oqs()
        with _oqs.Signature(self.oqs_name) as sig:
            pk = sig.generate_keypair()
            sk = sig.export_secret_key()
        return {
            "pub": {"pk": _b64e(pk), "backend": "oqs"},
            "priv": {"sk": _b64e(sk), "backend": "oqs"},
            "meta": {"alg": self.name, "standard": self.standard, "backend": "liboqs"},
        }

    def sign(self, priv: Dict[str, Any], msg: bytes) -> str:
        self._require_oqs()
        try:
            sk = _b64d(priv["sk"])
        except Exception as exc:
            raise ValueError("Invalid ML-DSA private key material") from exc
        with _oqs.Signature(self.oqs_name, secret_key=sk) as sig:
            signature = sig.sign(msg)
        return _b64e(signature)

    def verify(self, pub: Dict[str, Any], msg: bytes, sig_b64: str) -> bool:
        self._require_oqs()
        try:
            pk = _b64d(pub["pk"])
            signature = _b64d(sig_b64)
        except Exception:
            return False
        with _oqs.Signature(self.oqs_name) as sig:
            try:
                return bool(sig.verify(msg, signature, pk))
            except Exception:
                return False


class MLDSA44(_OQSSig):
    name = "ML-DSA-44"
    oqs_name = "ML-DSA-44"


class MLDSA65(_OQSSig):
    name = "ML-DSA-65"
    oqs_name = "ML-DSA-65"


class MLDSA87(_OQSSig):
    name = "ML-DSA-87"
    oqs_name = "ML-DSA-87"


register("ML-KEM-512", MLKEM512)
register("ML-KEM-768", MLKEM768)
register("ML-KEM-1024", MLKEM1024)
register("ML-DSA-44", MLDSA44)
register("ML-DSA-65", MLDSA65)
register("ML-DSA-87", MLDSA87)


# ---------------- Helpers ----------------
def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError("Invalid base64 field")
    return base64.b64decode(text.encode("ascii"), validate=True)


def _kek(shared_secret: bytes, context: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(shared_secret)


def validate_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Validate config values and algorithm availability."""
    if not isinstance(cfg, dict):
        raise ValueError("Config must be a JSON object")
    missing = [k for k in DEFAULT_CONFIG if k not in cfg]
    if missing:
        raise ValueError(f"Config is missing required keys: {', '.join(missing)}")
    unknown = sorted(set(cfg) - set(DEFAULT_CONFIG))
    if unknown:
        raise ValueError(f"Config has unknown keys: {', '.join(unknown)}")
    if not isinstance(cfg["hybrid_mode"], bool):
        raise ValueError("Config 'hybrid_mode' must be true or false")
    for key, kind in (
        ("active_kem", "kem"),
        ("backup_kem", "kem"),
        ("active_sig", "sig"),
        ("backup_sig", "sig"),
    ):
        name = cfg[key]
        if not isinstance(name, str) or name not in REGISTRY:
            raise ValueError(f"Config '{key}' has unknown algorithm {name!r}. Available: {sorted(REGISTRY)}")
        if getattr(REGISTRY[name], "kind", "") != kind:
            raise ValueError(f"Config '{key}' must be a {kind} algorithm, got {name!r}")
    return copy.deepcopy(cfg)


def load_config(path: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    p = pathlib.Path(path) if path else DEFAULT_CONFIG_PATH
    if p.exists():
        try:
            loaded = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"Cannot parse config '{p}': {exc}") from exc
        if not isinstance(loaded, dict):
            raise ValueError(f"Config '{p}' must contain a JSON object")
        unknown = sorted(set(loaded) - set(DEFAULT_CONFIG))
        if unknown:
            raise ValueError(f"Config '{p}' has unknown keys: {', '.join(unknown)}")
        cfg.update(loaded)
    # Environment overrides for operational algorithm agility
    for key in ("active_kem", "backup_kem", "active_sig", "backup_sig"):
        env_value = os.environ.get(f"PQC_{key.upper()}")
        if env_value:
            cfg[key] = env_value
    hybrid_env = os.environ.get("PQC_HYBRID_MODE")
    if hybrid_env is not None:
        if hybrid_env not in ("0", "1"):
            raise ValueError("PQC_HYBRID_MODE must be 0 or 1")
        cfg["hybrid_mode"] = hybrid_env == "1"
    return validate_config(cfg)


def save_config(cfg: Dict[str, Any], path: Optional[pathlib.Path] = None) -> pathlib.Path:
    validated = validate_config(cfg)
    p = pathlib.Path(path) if path else DEFAULT_CONFIG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".pqc-config-", suffix=".tmp", dir=str(p.parent))
    tmp_path = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(json.dumps(validated, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, p)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return p


# ---------------- Hybrid AES-256-GCM encryptor (PQC KEM + AES) ----------------
RESERVED_BUNDLE_FIELDS = frozenset({
    "version", "alg", "sig_alg", "kid", "kem_ct", "x25519_epk",
    "iv", "ct", "tag", "aad", "department", "created_at", "sig",
})


class AgileEncryptor:
    """Config-driven hybrid encryptor/signature engine (liboqs-only).

    - KEM establishes shared secret (ML-KEM-768 default, FIPS 203, liboqs)
    - DEM: AES-256-GCM authenticated encryption with AAD
    - Signature: ML-DSA-65 default (FIPS 204, liboqs) over canonical bundle
    - `kid` identifies the exact key version; bundles are bound to it
    """

    def __init__(
        self,
        algo: Optional[str] = None,
        sig_algo: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
        *,
        keys: Optional[Dict[str, Any]] = None,
        sig_keys: Optional[Dict[str, Any]] = None,
        created_at: Optional[int] = None,
    ):
        self.config = validate_config(config) if config is not None else load_config()
        self.algo = algo or self.config["active_kem"]
        self.sig_algo = sig_algo or self.config["active_sig"]
        if not _OQS_AVAILABLE or _oqs is None:
            raise RuntimeError(OQS_REQUIRED_MSG)
        self.kem = make(self.algo, "kem")
        self.signer = make(self.sig_algo, "sig")
        if keys is None:
            self.keys = self.kem.keygen()
            self._add_x25519_keypair()
        else:
            if not isinstance(keys, dict):
                raise ValueError("Stored KEM key material must be an object")
            self.keys = copy.deepcopy(keys)
            self._validate_stored_keys()
        if sig_keys is None:
            self.sig_keys = self.signer.keygen()
        else:
            if not isinstance(sig_keys, dict):
                raise ValueError("Stored signature key material must be an object")
            self.sig_keys = copy.deepcopy(sig_keys)
            self._validate_stored_sig_keys()
        self.created_at = int(created_at) if created_at is not None else int(time.time())
        self.kid = self._compute_kid()

    def _add_x25519_keypair(self) -> None:
        priv = X25519PrivateKey.generate()
        raw_priv = priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        raw_pub = priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.keys.setdefault("pub", {})["x25519"] = _b64e(raw_pub)
        self.keys.setdefault("priv", {})["x25519"] = _b64e(raw_priv)

    def _validate_stored_keys(self) -> None:
        try:
            _b64d(self.keys["pub"]["ek"])
            _b64d(self.keys["priv"]["dk"])
            pub_x = _b64d(self.keys["pub"]["x25519"])
            priv_x = _b64d(self.keys["priv"]["x25519"])
        except Exception as exc:
            raise ValueError("Stored KEM/X25519 key material is incomplete or invalid") from exc
        if len(pub_x) != 32 or len(priv_x) != 32:
            raise ValueError("Stored X25519 key material has invalid length")
        try:
            priv = X25519PrivateKey.from_private_bytes(priv_x)
        except Exception as exc:
            raise ValueError("Stored X25519 private key is invalid") from exc
        derived = priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        if derived != pub_x:
            raise ValueError("Stored X25519 public/private key pair does not match")

    def _validate_stored_sig_keys(self) -> None:
        try:
            _b64d(self.sig_keys["pub"]["pk"])
            _b64d(self.sig_keys["priv"]["sk"])
        except Exception as exc:
            raise ValueError("Stored signature key material is incomplete or invalid") from exc

    def _compute_kid(self) -> str:
        """Deterministic key-version identifier from public key material."""
        digest = hashlib.sha256()
        digest.update(b"pqc-kid-v1|")
        for part in (
            self.algo.encode("utf-8"),
            self.sig_algo.encode("utf-8"),
            _b64d(self.keys["pub"]["ek"]),
            _b64d(self.keys["pub"]["x25519"]),
            _b64d(self.sig_keys["pub"]["pk"]),
        ):
            digest.update(len(part).to_bytes(4, "big"))
            digest.update(part)
        return digest.hexdigest()[:32]

    def _sig_backend_name(self) -> str:
        return self.signer.name

    def _canonical(self, bundle: Dict[str, Any]) -> bytes:
        """Canonical signed view: every field except the signature itself."""
        items = {k: bundle[k] for k in sorted(bundle.keys()) if k != "sig"}
        return json.dumps(
            items, separators=(",", ":"), sort_keys=True, ensure_ascii=True
        ).encode("utf-8")

    def _sign_bundle(self, bundle: Dict[str, Any]) -> str:
        return self.signer.sign(self.sig_keys["priv"], self._canonical(bundle))

    def encrypt(
        self,
        plaintext: bytes,
        aad: bytes = b"gov-record/v2",
        department: str = "general",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes")
        if not isinstance(department, str) or not department.strip():
            raise ValueError("department must be a non-empty string")
        if extra is not None:
            if not isinstance(extra, dict):
                raise ValueError("extra must be a dictionary")
            conflict = sorted(set(extra) & RESERVED_BUNDLE_FIELDS)
            if conflict:
                raise ValueError(f"extra cannot override reserved bundle fields: {', '.join(conflict)}")

        enc = self.kem.encaps(self.keys["pub"])
        context = f"{BUNDLE_VERSION}|{self.algo}|{department}|{self.kid}".encode("utf-8")
        hybrid = bool(self.config.get("hybrid_mode", False))
        ikm = enc["ss"]
        x_epk_b64 = None
        if hybrid:
            recipient_x = X25519PublicKey.from_public_bytes(_b64d(self.keys["pub"]["x25519"]))
            eph = X25519PrivateKey.generate()
            x_ss = eph.exchange(recipient_x)
            x_epk_b64 = _b64e(
                eph.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            )
            ikm = enc["ss"] + x_ss
        key = _kek(ikm, context)
        iv = os.urandom(12)
        encryptor = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
        encryptor.authenticate_additional_data(aad)
        ct = encryptor.update(plaintext) + encryptor.finalize()
        bundle: Dict[str, Any] = {
            "version": BUNDLE_VERSION,
            "alg": self.algo,
            "sig_alg": self.sig_algo,
            "kid": self.kid,
            "kem_ct": enc["ct"],
            "iv": _b64e(iv),
            "ct": _b64e(ct),
            "tag": _b64e(encryptor.tag),
            "aad": _b64e(aad),
            "department": department,
            "created_at": int(time.time()),
        }
        if x_epk_b64 is not None:
            bundle["x25519_epk"] = x_epk_b64
        if extra:
            bundle.update(extra)
        bundle["sig"] = self._sign_bundle(bundle)
        return bundle

    def verify(self, bundle: Dict[str, Any]) -> bool:
        """Verify signature using only this key version's stored public key."""
        if not isinstance(bundle, dict):
            return False
        if bundle.get("alg") != self.algo:
            return False
        if bundle.get("sig_alg") != self.sig_algo:
            return False
        if bundle.get("kid") != self.kid:
            return False
        sig = bundle.get("sig")
        if not isinstance(sig, str) or not sig:
            return False
        pub = (self.sig_keys or {}).get("pub")
        if not isinstance(pub, dict):
            return False
        try:
            return bool(self.signer.verify(pub, self._canonical(bundle), sig))
        except Exception:
            return False

    def decrypt(self, bundle: Dict[str, Any]) -> bytes:
        if not isinstance(bundle, dict):
            raise ValueError("Bundle must be a JSON object")
        if bundle.get("kid") != self.kid:
            raise ValueError("Key id mismatch: bundle is not bound to this key version")
        if bundle.get("alg") != self.algo:
            raise ValueError(f"Algorithm mismatch: bundle uses {bundle.get('alg')!r}, expected {self.algo!r}")
        if bundle.get("sig_alg") != self.sig_algo:
            raise ValueError(f"Signature algorithm mismatch: bundle uses {bundle.get('sig_alg')!r}, expected {self.sig_algo!r}")
        if not bundle.get("sig"):
            raise ValueError("Missing signature: record rejected")
        if not self.verify(bundle):
            raise ValueError("Signature verification failed (record authenticity/integrity)")
        version = bundle.get("version")
        if version != BUNDLE_VERSION:
            raise ValueError(f"Unsupported bundle version {version!r}; expected {BUNDLE_VERSION!r}")
        for field in ("department", "aad", "kem_ct", "iv", "ct", "tag"):
            if field not in bundle:
                raise ValueError(f"Bundle missing required field {field!r}")
        aad = _b64d(bundle["aad"])
        kem_ct = bundle["kem_ct"]
        if not isinstance(kem_ct, str) or not kem_ct:
            raise ValueError("Bundle has no valid kem_ct (legacy/no-KEM bundles are rejected)")
        try:
            kem_ss = self.kem.decaps(kem_ct, self.keys["priv"])
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("KEM decapsulation failed") from exc
        context = f"{version}|{self.algo}|{bundle['department']}|{self.kid}".encode("utf-8")
        hybrid_required = bool(self.config.get("hybrid_mode", False))
        x_epk = bundle.get("x25519_epk")
        if hybrid_required and not x_epk:
            raise ValueError("Hybrid mode enabled but bundle has no x25519_epk (downgrade rejected)")
        if x_epk is not None:
            try:
                epk = X25519PublicKey.from_public_bytes(_b64d(x_epk))
                priv = X25519PrivateKey.from_private_bytes(_b64d(self.keys["priv"]["x25519"]))
                x_ss = priv.exchange(epk)
            except Exception as exc:
                raise ValueError("Invalid X25519 ephemeral public key in bundle") from exc
            kdf_key = kem_ss + x_ss
        else:
            kdf_key = kem_ss
        key = _kek(kdf_key, context)
        try:
            iv = _b64d(bundle["iv"])
            tag = _b64d(bundle["tag"])
            ct = _b64d(bundle["ct"])
        except Exception as exc:
            raise ValueError("Invalid base64 encoding in bundle") from exc
        if len(iv) != 12 or len(tag) != 16:
            raise ValueError("Invalid AES-GCM IV or tag length")
        decryptor = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
        decryptor.authenticate_additional_data(aad)
        try:
            return decryptor.update(ct) + decryptor.finalize()
        except InvalidTag as exc:
            raise ValueError("Decryption failed: ciphertext authentication failed") from exc

    def reencrypt(
        self,
        bundle: Dict[str, Any],
        new_algo: Optional[str] = None,
        new_sig_algo: Optional[str] = None,
        department: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Re-encrypt a record under the active policy (verifies old signature)."""
        plaintext = self.decrypt(bundle)
        target_alg = new_algo or self.config["active_kem"]
        target_sig = new_sig_algo or self.config["active_sig"]
        if target_alg == self.algo and target_sig == self.sig_algo:
            target = self
        else:
            target = AgileEncryptor(algo=target_alg, sig_algo=target_sig, config=self.config)
        dept = department or bundle.get("department", "general")
        aad = _b64d(bundle["aad"])
        return target.encrypt(plaintext, aad=aad, department=dept)


# ---------------- Department-profile gateway (many profiles, versioned keys) ----------------
DEPARTMENT_PROFILES: Dict[str, Dict[str, Any]] = {
    "land":      {"aad": b"dept/land-records/v2", "data_type": "land",      "secrecy_years": 100, "classification": "SOVEREIGN"},
    "health":    {"aad": b"dept/health/v2",       "data_type": "health",    "secrecy_years": 50,  "classification": "SENSITIVE"},
    "banking":   {"aad": b"dept/banking/v2",      "data_type": "financial", "secrecy_years": 40,  "classification": "CRITICAL"},
    "defence":   {"aad": b"dept/defence/v2",      "data_type": "defence",   "secrecy_years": 50,  "classification": "TOP SECRET"},
    "tax":       {"aad": b"dept/tax/v2",          "data_type": "tax",       "secrecy_years": 20,  "classification": "CONFIDENTIAL"},
    "municipal": {"aad": b"dept/municipal/v2",    "data_type": "municipal", "secrecy_years": 15,  "classification": "INTERNAL"},
    "identity":  {"aad": b"dept/identity/v2",     "data_type": "citizen",   "secrecy_years": 70,  "classification": "SOVEREIGN"},
    "police":    {"aad": b"dept/police/v2",       "data_type": "citizen",   "secrecy_years": 30,  "classification": "SENSITIVE"},
    "general":   {"aad": b"gov-record/v2",        "data_type": "citizen",   "secrecy_years": 30,  "classification": "INTERNAL"},
}


class SovereignGateway:
    """Department-aware PQC gateway with encrypted, versioned keystore.

    - One active key version per department, with old versions retained for
      decryption of previously issued bundles.
    - Policy changes (config `active_kem`/`active_sig`) create a new key version
      on migration while preserving prior keys.
    - Keystore files are encrypted envelopes (AES-256-GCM) written atomically
      with mode 0600. Passphrase comes from constructor, PQC_KEYSTORE_PASSPHRASE,
      or an interactive TTY prompt.
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        key_store_path: Optional[str] = None,
        passphrase: Optional[str] = None,
    ):
        self.config = validate_config(config) if config is not None else load_config()
        self._keyring: Dict[str, Dict[str, AgileEncryptor]] = {}
        self._active: Dict[str, str] = {}
        self.key_store_path = pathlib.Path(key_store_path) if key_store_path else None
        self._passphrase = passphrase
        if self.key_store_path and self.key_store_path.exists():
            self._load_key_store()

    def _resolve_passphrase(self, *, confirm: bool) -> str:
        if self._passphrase is None:
            self._passphrase = resolve_passphrase(None, confirm=confirm)
        return self._passphrase

    def _load_key_store(self) -> None:
        assert self.key_store_path is not None
        passphrase = self._resolve_passphrase(confirm=False)
        try:
            data = load_keystore(self.key_store_path, passphrase)
        except KeyStoreError:
            raise
        except Exception as exc:
            raise KeyStoreError(f"Cannot load keystore '{self.key_store_path}': {exc}") from exc
        if not isinstance(data, dict) or data.get("schema") != KEYRING_SCHEMA:
            raise KeyStoreError("Unsupported keystore keyring schema")
        departments = data.get("departments")
        if not isinstance(departments, dict):
            raise KeyStoreError("Corrupt keystore: missing departments")
        keyring: Dict[str, Dict[str, AgileEncryptor]] = {}
        active: Dict[str, str] = {}
        for dept, entry in departments.items():
            if not isinstance(dept, str) or not isinstance(entry, dict):
                raise KeyStoreError("Corrupt keystore department entry")
            keys_obj = entry.get("keys")
            active_kid = entry.get("active_kid")
            if not isinstance(keys_obj, dict) or not isinstance(active_kid, str):
                raise KeyStoreError(f"Corrupt keystore entry for department {dept!r}")
            loaded: Dict[str, AgileEncryptor] = {}
            for kid, material in keys_obj.items():
                if not isinstance(material, dict):
                    raise KeyStoreError(f"Corrupt key entry for department {dept!r}")
                try:
                    enc = AgileEncryptor(
                        algo=material.get("algo"),
                        sig_algo=material.get("sig_algo"),
                        config=self.config,
                        keys=material.get("keys"),
                        sig_keys=material.get("sig_keys"),
                        created_at=material.get("created_at"),
                    )
                except Exception as exc:
                    raise KeyStoreError(
                        f"Invalid stored key material for department {dept!r}: {exc}"
                    ) from exc
                if enc.kid != kid:
                    raise KeyStoreError(
                        f"Keystore key id mismatch for department {dept!r} (stored {kid}, computed {enc.kid})"
                    )
                loaded[kid] = enc
            if active_kid not in loaded:
                raise KeyStoreError(f"Active key id missing for department {dept!r}")
            keyring[dept] = loaded
            active[dept] = active_kid
        self._keyring = keyring
        self._active = active

    def _serialize_key_store(self) -> Dict[str, Any]:
        departments: Dict[str, Any] = {}
        for dept, keys_obj in self._keyring.items():
            departments[dept] = {
                "active_kid": self._active[dept],
                "keys": {
                    kid: {
                        "algo": enc.algo,
                        "sig_algo": enc.sig_algo,
                        "keys": enc.keys,
                        "sig_keys": enc.sig_keys,
                        "created_at": enc.created_at,
                    }
                    for kid, enc in keys_obj.items()
                },
            }
        return {"schema": KEYRING_SCHEMA, "departments": departments}

    def _save_key_store(self) -> None:
        if not self.key_store_path:
            return
        passphrase = self._resolve_passphrase(confirm=True)
        save_keystore(self.key_store_path, self._serialize_key_store(), passphrase)

    def _register_encryptor(self, department: str, enc: AgileEncryptor) -> None:
        self._keyring.setdefault(department, {})[enc.kid] = enc
        self._active[department] = enc.kid
        self._save_key_store()

    def _get_active_encryptor(self, department: str) -> AgileEncryptor:
        kid = self._active.get(department)
        if kid is None:
            enc = AgileEncryptor(config=self.config)
            self._register_encryptor(department, enc)
            return enc
        return self._keyring[department][kid]

    def _find_encryptor(self, department: str, kid: Any) -> AgileEncryptor:
        if not isinstance(kid, str) or not kid:
            raise ValueError("Bundle is missing key id ('kid')")
        enc = self._keyring.get(department, {}).get(kid)
        if enc is None:
            raise ValueError(f"Unknown key id {kid!r} for department {department!r}")
        return enc

    def protect(self, department: str, plaintext: bytes) -> Dict[str, Any]:
        if not isinstance(department, str) or not department.strip():
            raise ValueError("department must be a non-empty string")
        profile = DEPARTMENT_PROFILES.get(department, DEPARTMENT_PROFILES["general"])
        enc = self._get_active_encryptor(department)
        return enc.encrypt(
            plaintext,
            aad=profile["aad"],
            department=department,
            extra={
                "profile": {
                    "department": department,
                    "classification": profile["classification"],
                    "secrecy_years": profile["secrecy_years"],
                }
            },
        )

    def unprotect(self, department: str, bundle: Dict[str, Any]) -> bytes:
        if not isinstance(bundle, dict):
            raise ValueError("Bundle must be a JSON object")
        if bundle.get("department") != department:
            raise ValueError(
                f"Department mismatch: bundle is bound to {bundle.get('department')!r}, not {department!r}"
            )
        enc = self._find_encryptor(department, bundle.get("kid"))
        return enc.decrypt(bundle)

    def migrate_record(self, department: str, old_bundle: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(old_bundle, dict):
            raise ValueError("Bundle must be a JSON object")
        if old_bundle.get("department") != department:
            raise ValueError(
                f"Department mismatch: bundle is bound to {old_bundle.get('department')!r}, not {department!r}"
            )
        old_enc = self._find_encryptor(department, old_bundle.get("kid"))
        plaintext = old_enc.decrypt(old_bundle)
        target_alg = self.config["active_kem"]
        target_sig = self.config["active_sig"]
        active_enc = self._get_active_encryptor(department)
        if active_enc.algo != target_alg or active_enc.sig_algo != target_sig:
            new_enc = AgileEncryptor(config=self.config)
            self._register_encryptor(department, new_enc)
            enc = new_enc
        else:
            enc = active_enc
        profile = DEPARTMENT_PROFILES.get(department, DEPARTMENT_PROFILES["general"])
        return enc.encrypt(
            plaintext,
            aad=profile["aad"],
            department=department,
            extra={
                "profile": {
                    "department": department,
                    "classification": profile["classification"],
                    "secrecy_years": profile["secrecy_years"],
                }
            },
        )

    def status(self) -> Dict[str, Any]:
        return {
            "backend": "liboqs (liboqs-python / oqs)",
            "oqs_available": _OQS_AVAILABLE,
            "config": copy.deepcopy(self.config),
            "active_kem": self.config["active_kem"],
            "active_sig": self.config["active_sig"],
            "backup_kem": self.config["backup_kem"],
            "backup_sig": self.config["backup_sig"],
            "departments": sorted(DEPARTMENT_PROFILES.keys()),
            "algorithm_diversity": {
                "kems": sorted(k for k, v in REGISTRY.items() if getattr(v, "kind", "") == "kem"),
                "signatures": sorted(k for k, v in REGISTRY.items() if getattr(v, "kind", "") == "sig"),
            },
            "bundle_version": BUNDLE_VERSION,
            "keystore": {
                "format": KEYSTORE_FORMAT,
                "path": str(self.key_store_path) if self.key_store_path else None,
                "loaded_departments": sorted(self._keyring.keys()),
            },
            "fallback_policy": "none (liboqs required; no pure-Python/toy/HMAC/legacy fallback)",
        }
