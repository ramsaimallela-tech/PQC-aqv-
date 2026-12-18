import copy
import json
import os
import pathlib
import stat
import tempfile
import unittest

import crypto
from crypto import (
    AgileEncryptor,
    DEFAULT_CONFIG,
    SovereignGateway,
    load_config,
    save_config,
    validate_config,
)
from keystore import KeyStoreError

PASSPHRASE = "correct-horse-battery-staple"


def _cfg(**overrides):
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(overrides)
    return validate_config(cfg)


class TestConfig(unittest.TestCase):
    def test_default_config_valid(self):
        cfg = load_config()
        self.assertEqual(cfg["active_kem"], "ML-KEM-768")
        self.assertEqual(cfg["active_sig"], "ML-DSA-65")
        self.assertTrue(cfg["hybrid_mode"])

    def test_malformed_config_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)

    def test_unknown_config_key_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "bad.json"
            path.write_text(json.dumps({"unknown": 1}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)

    def test_invalid_algorithm_kind_rejected(self):
        with self.assertRaises(ValueError):
            validate_config({**DEFAULT_CONFIG, "active_kem": "ML-DSA-65"})
        with self.assertRaises(ValueError):
            validate_config({**DEFAULT_CONFIG, "active_sig": "ML-KEM-768"})
        with self.assertRaises(ValueError):
            validate_config({**DEFAULT_CONFIG, "active_kem": "NOT-REAL"})
        with self.assertRaises(ValueError):
            validate_config({**DEFAULT_CONFIG, "hybrid_mode": "yes"})

    def test_env_overrides(self):
        old = {k: os.environ.get(k) for k in ("PQC_ACTIVE_KEM", "PQC_ACTIVE_SIG", "PQC_HYBRID_MODE")}
        try:
            os.environ["PQC_ACTIVE_KEM"] = "ML-KEM-1024"
            os.environ["PQC_ACTIVE_SIG"] = "ML-DSA-87"
            os.environ["PQC_HYBRID_MODE"] = "0"
            cfg = load_config()
            self.assertEqual(cfg["active_kem"], "ML-KEM-1024")
            self.assertEqual(cfg["active_sig"], "ML-DSA-87")
            self.assertFalse(cfg["hybrid_mode"])
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_save_config_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "cfg.json"
            cfg = _cfg(active_kem="ML-KEM-512")
            save_config(cfg, path)
            self.assertEqual(load_config(path)["active_kem"], "ML-KEM-512")
            with self.assertRaises(ValueError):
                save_config({**cfg, "active_sig": "ML-KEM-768"}, path)


@unittest.skipUnless(crypto._OQS_AVAILABLE, "liboqs-python (oqs) is required")
class TestAgileEncryptor(unittest.TestCase):
    def setUp(self):
        self.cfg = _cfg()

    def test_liboqs_missing_raises_clear_error(self):
        original = crypto._OQS_AVAILABLE
        try:
            crypto._OQS_AVAILABLE = False
            with self.assertRaises(RuntimeError) as ctx:
                AgileEncryptor(config=self.cfg)
            self.assertIn("liboqs-python", str(ctx.exception))
        finally:
            crypto._OQS_AVAILABLE = original

    def test_encrypt_decrypt_and_bundle_fields(self):
        enc = AgileEncryptor(config=self.cfg)
        bundle = enc.encrypt(b"hello pqc", department="land")
        self.assertEqual(bundle["version"], "pqc-hybrid-v2")
        self.assertEqual(bundle["alg"], "ML-KEM-768")
        self.assertEqual(bundle["sig_alg"], "ML-DSA-65")
        self.assertEqual(len(bundle["kid"]), 32)
        self.assertIn("x25519_epk", bundle)
        self.assertTrue(bundle.get("sig"))
        self.assertNotIn("sig_pub", bundle)
        self.assertEqual(enc.decrypt(bundle), b"hello pqc")
        self.assertTrue(enc.verify(bundle))

    def test_missing_signature_rejected(self):
        enc = AgileEncryptor(config=self.cfg)
        bundle = enc.encrypt(b"data", department="land")
        tampered = copy.deepcopy(bundle)
        del tampered["sig"]
        with self.assertRaisesRegex(ValueError, "Missing signature"):
            enc.decrypt(tampered)

    def test_invalid_signature_rejected(self):
        enc = AgileEncryptor(config=self.cfg)
        bundle = enc.encrypt(b"data", department="land")
        tampered = copy.deepcopy(bundle)
        raw = bytearray(crypto._b64d(tampered["sig"]))
        raw[0] ^= 0x01
        tampered["sig"] = crypto._b64e(bytes(raw))
        with self.assertRaisesRegex(ValueError, "Signature verification failed"):
            enc.decrypt(tampered)

    def test_tampered_ciphertext_rejected(self):
        enc = AgileEncryptor(config=self.cfg)
        bundle = enc.encrypt(b"data", department="land")
        tampered = copy.deepcopy(bundle)
        raw = bytearray(crypto._b64d(tampered["ct"]))
        raw[-1] ^= 0x01
        tampered["ct"] = crypto._b64e(bytes(raw))
        tampered["sig"] = enc._sign_bundle(tampered)  # valid signature, bad ciphertext
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            enc.decrypt(tampered)

    def test_tampered_aad_rejected(self):
        enc = AgileEncryptor(config=self.cfg)
        bundle = enc.encrypt(b"data", aad=b"aad-one", department="land")
        tampered = copy.deepcopy(bundle)
        tampered["aad"] = crypto._b64e(b"aad-two")
        tampered["sig"] = enc._sign_bundle(tampered)
        with self.assertRaisesRegex(ValueError, "authentication failed"):
            enc.decrypt(tampered)

    def test_wrong_key_id_rejected(self):
        enc = AgileEncryptor(config=self.cfg)
        other = AgileEncryptor(config=self.cfg)
        bundle = other.encrypt(b"data", department="land")
        with self.assertRaisesRegex(ValueError, "Key id mismatch"):
            enc.decrypt(bundle)
        tampered = copy.deepcopy(bundle)
        tampered["kid"] = enc.kid
        with self.assertRaisesRegex(ValueError, "Signature verification failed"):
            enc.decrypt(tampered)

    def test_missing_kem_ct_rejected_after_valid_signature(self):
        enc = AgileEncryptor(config=self.cfg)
        bundle = enc.encrypt(b"data", department="land")
        tampered = copy.deepcopy(bundle)
        del tampered["kem_ct"]
        tampered["sig"] = enc._sign_bundle(tampered)
        with self.assertRaises(ValueError):
            enc.decrypt(tampered)

    def test_hybrid_downgrade_rejected(self):
        hybrid = AgileEncryptor(config=self.cfg)
        non_hybrid = AgileEncryptor(
            config=_cfg(hybrid_mode=False),
            keys=hybrid.keys,
            sig_keys=hybrid.sig_keys,
        )
        bundle = non_hybrid.encrypt(b"data", department="land")
        self.assertNotIn("x25519_epk", bundle)
        # Signature is valid under the same key, but hybrid policy rejects it.
        self.assertTrue(hybrid.verify(bundle))
        with self.assertRaisesRegex(ValueError, "downgrade rejected"):
            hybrid.decrypt(bundle)

    def test_extra_cannot_override_reserved_fields(self):
        enc = AgileEncryptor(config=self.cfg)
        with self.assertRaisesRegex(ValueError, "reserved"):
            enc.encrypt(b"data", department="land", extra={"kid": "attacker"})
        with self.assertRaisesRegex(ValueError, "reserved"):
            enc.encrypt(b"data", department="land", extra={"sig": "attacker"})

    def test_algorithm_switch(self):
        cfg = _cfg(active_kem="ML-KEM-1024", active_sig="ML-DSA-87")
        enc = AgileEncryptor(config=cfg)
        bundle = enc.encrypt(b"switched", department="land")
        self.assertEqual(bundle["alg"], "ML-KEM-1024")
        self.assertEqual(bundle["sig_alg"], "ML-DSA-87")
        self.assertEqual(enc.decrypt(bundle), b"switched")

    def test_verify_never_uses_bundle_supplied_key(self):
        enc = AgileEncryptor(config=self.cfg)
        attacker = AgileEncryptor(config=self.cfg)
        bundle = attacker.encrypt(b"evil", department="land")
        bundle["sig_pub"] = copy.deepcopy(attacker.sig_keys["pub"])
        bundle["kid"] = enc.kid
        self.assertFalse(enc.verify(bundle))


@unittest.skipUnless(crypto._OQS_AVAILABLE, "liboqs-python (oqs) is required")
class TestSovereignGateway(unittest.TestCase):
    def setUp(self):
        self.cfg = _cfg()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = pathlib.Path(self.tmp.name) / "keystore.json"

    def test_department_binding(self):
        gw = SovereignGateway(self.cfg)
        bundle = gw.protect("land", b"land record")
        self.assertEqual(gw.unprotect("land", bundle), b"land record")
        with self.assertRaisesRegex(ValueError, "Department mismatch"):
            gw.unprotect("health", bundle)

    def test_unknown_department_key_rejected_on_decrypt(self):
        gw = SovereignGateway(self.cfg)
        bundle = gw.protect("land", b"land record")
        with self.assertRaisesRegex(ValueError, "Department mismatch"):
            gw.unprotect("general", bundle)

    def test_encrypted_keystore_persistence(self):
        gw1 = SovereignGateway(self.cfg, key_store_path=str(self.store), passphrase=PASSPHRASE)
        bundle = gw1.protect("land", b"persisted record")
        self.assertTrue(self.store.is_file())
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o600)
        raw = self.store.read_text(encoding="utf-8")
        enc = gw1._keyring["land"][bundle["kid"]]
        self.assertNotIn(enc.keys["priv"]["dk"][:24], raw)

        gw2 = SovereignGateway(self.cfg, key_store_path=str(self.store), passphrase=PASSPHRASE)
        self.assertEqual(gw2.unprotect("land", bundle), b"persisted record")
        with self.assertRaises(KeyStoreError):
            SovereignGateway(self.cfg, key_store_path=str(self.store), passphrase="wrong-passphrase")

    def test_plaintext_keystore_rejected(self):
        self.store.write_text(json.dumps({"land": {"keys": {}}}), encoding="utf-8")
        with self.assertRaises(KeyStoreError):
            SovereignGateway(self.cfg, key_store_path=str(self.store), passphrase=PASSPHRASE)

    def test_migration_rotates_key_and_retains_old_keys(self):
        gw1 = SovereignGateway(self.cfg, key_store_path=str(self.store), passphrase=PASSPHRASE)
        old_bundle = gw1.protect("land", b"long-lived record")
        old_kid = old_bundle["kid"]

        cfg2 = _cfg(active_kem="ML-KEM-1024", active_sig="ML-DSA-87")
        gw2 = SovereignGateway(cfg2, key_store_path=str(self.store), passphrase=PASSPHRASE)
        migrated = gw2.migrate_record("land", old_bundle)
        self.assertNotEqual(migrated["kid"], old_kid)
        self.assertEqual(migrated["alg"], "ML-KEM-1024")
        self.assertEqual(migrated["sig_alg"], "ML-DSA-87")
        self.assertEqual(gw2.unprotect("land", migrated), b"long-lived record")
        # Old key version is retained so previously issued bundles still decrypt.
        self.assertEqual(gw2.unprotect("land", old_bundle), b"long-lived record")

        gw3 = SovereignGateway(cfg2, key_store_path=str(self.store), passphrase=PASSPHRASE)
        self.assertEqual(gw3.unprotect("land", old_bundle), b"long-lived record")
        self.assertEqual(gw3.unprotect("land", migrated), b"long-lived record")
        self.assertEqual(len(gw3._keyring["land"]), 2)

    def test_reencrypt_same_policy_refreshes_bundle(self):
        gw = SovereignGateway(self.cfg)
        old_bundle = gw.protect("health", b"health record")
        new_bundle = gw.migrate_record("health", old_bundle)
        self.assertEqual(new_bundle["kid"], old_bundle["kid"])
        self.assertNotEqual(new_bundle["ct"], old_bundle["ct"])
        self.assertEqual(gw.unprotect("health", new_bundle), b"health record")

    def test_status_contains_no_key_material(self):
        gw = SovereignGateway(self.cfg, key_store_path=str(self.store), passphrase=PASSPHRASE)
        bundle = gw.protect("land", b"status check")
        status_text = json.dumps(gw.status())
        self.assertIn("ML-KEM-768", status_text)
        self.assertIn("ML-DSA-65", status_text)
        self.assertNotIn(bundle["kid"], status_text)  # key ids are not leaked in status
        self.assertNotIn(gw._keyring["land"][bundle["kid"]].keys["priv"]["dk"], status_text)


if __name__ == "__main__":
    unittest.main()
