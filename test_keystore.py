import base64
import json
import os
import pathlib
import stat
import tempfile
import unittest

from keystore import (
    KDF_ITERATIONS,
    KEYSTORE_FORMAT,
    KeyStoreError,
    decrypt_keystore_data,
    encrypt_keystore_data,
    load_keystore,
    save_keystore,
)

PASSPHRASE = "correct-horse-battery-staple"


class TestEncryptedKeystore(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        data = {"departments": {"land": {"secret": "value"}}, "n": 1}
        envelope = encrypt_keystore_data(data, PASSPHRASE)
        self.assertEqual(envelope["format"], KEYSTORE_FORMAT)
        self.assertEqual(envelope["cipher"], "AES-256-GCM")
        self.assertEqual(envelope["kdf"]["iterations"], KDF_ITERATIONS)
        self.assertNotIn("departments", json.dumps(envelope))
        self.assertEqual(decrypt_keystore_data(envelope, PASSPHRASE), data)

    def test_wrong_passphrase_rejected(self):
        envelope = encrypt_keystore_data({"a": 1}, PASSPHRASE)
        with self.assertRaises(KeyStoreError):
            decrypt_keystore_data(envelope, "wrong-passphrase-123")

    def test_tampered_ciphertext_rejected(self):
        envelope = encrypt_keystore_data({"a": 1}, PASSPHRASE)
        raw = bytearray(base64.b64decode(envelope["ciphertext"]))
        raw[0] ^= 0x01
        envelope["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(KeyStoreError):
            decrypt_keystore_data(envelope, PASSPHRASE)

    def test_tampered_metadata_rejected(self):
        envelope = encrypt_keystore_data({"a": 1}, PASSPHRASE)
        envelope["cipher"] = "AES-128-GCM"
        with self.assertRaises(KeyStoreError):
            decrypt_keystore_data(envelope, PASSPHRASE)

    def test_plaintext_legacy_keystore_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "keystore.json"
            path.write_text(json.dumps({"land": {"keys": {}}}), encoding="utf-8")
            with self.assertRaises(KeyStoreError):
                load_keystore(path, PASSPHRASE)
        with self.assertRaises(KeyStoreError):
            decrypt_keystore_data({"land": {}}, PASSPHRASE)

    def test_short_passphrase_rejected(self):
        with self.assertRaises(KeyStoreError):
            encrypt_keystore_data({"a": 1}, "short")

    def test_kdf_iteration_bounds_enforced(self):
        envelope = encrypt_keystore_data({"a": 1}, PASSPHRASE)
        envelope["kdf"]["iterations"] = 1000
        with self.assertRaises(KeyStoreError):
            decrypt_keystore_data(envelope, PASSPHRASE)
        envelope["kdf"]["iterations"] = 99_999_999
        with self.assertRaises(KeyStoreError):
            decrypt_keystore_data(envelope, PASSPHRASE)

    def test_save_and_load_file_mode_600(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "sub" / "keystore.json"
            data = {"secret_key": "do-not-appear-in-clear", "value": [1, 2, 3]}
            save_keystore(path, data, PASSPHRASE)
            self.assertTrue(path.is_file())
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("do-not-appear-in-clear", raw)
            envelope = json.loads(raw)
            self.assertEqual(envelope["format"], KEYSTORE_FORMAT)
            self.assertEqual(load_keystore(path, PASSPHRASE), data)
            with self.assertRaises(KeyStoreError):
                load_keystore(path, "wrong-passphrase-123")

    def test_encryption_is_randomized(self):
        env1 = encrypt_keystore_data({"a": 1}, PASSPHRASE)
        env2 = encrypt_keystore_data({"a": 1}, PASSPHRASE)
        self.assertNotEqual(env1["kdf"]["salt"], env2["kdf"]["salt"])
        self.assertNotEqual(env1["nonce"], env2["nonce"])
        self.assertNotEqual(env1["ciphertext"], env2["ciphertext"])


if __name__ == "__main__":
    unittest.main()
