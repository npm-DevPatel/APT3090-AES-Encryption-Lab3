import base64
import unittest
from lab3_1_cbc import encrypt_cbc, decrypt_cbc
from lab3_2_gcm import encrypt_gcm, decrypt_gcm
from lab3_5_member_storage import encrypt_member_record, decrypt_member_record

class TestCryptoLab(unittest.TestCase):
    def test_3_1_cbc(self):
        msg = b"CBC Unit Test"
        enc, key = encrypt_cbc(msg)
        self.assertEqual(decrypt_cbc(enc, key), msg)

    def test_3_2_gcm_integrity(self):
        msg = b"GCM Integrity Test"
        enc, key = encrypt_gcm(msg)
        # Flip a bit to simulate tampering
        raw = bytearray(base64.b64decode(enc))
        raw[-1] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt_gcm(base64.b64encode(raw).decode(), key)

    def test_3_5_member_storage(self):
        member = {"name": "Alice", "ID": "999", "balance": 150.50}
        enc = encrypt_member_record(member)
        self.assertEqual(decrypt_member_record(enc), member)

if __name__ == "__main__":
    unittest.main()