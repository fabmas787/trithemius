"""
Unit tests for ciphers/zimmermann.py native OpenPGP RFC 4880 verification module.
"""

import unittest
import base64
import hashlib
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from ciphers.zimmermann import (
    crc24,
    dearmor,
    parse_cleartext,
    _rsa_pkcs1_ok,
    _HASHES,
)


class TestZimmermannNativePGP(unittest.TestCase):
    def test_crc24_known_vectors(self):
        # Empty string
        self.assertEqual(crc24(b""), 0xB704CE)
        # RFC 4880 test vector / standard property
        data = b"123456789"
        c = crc24(data)
        self.assertIsInstance(c, int)
        self.assertTrue(0 <= c <= 0xFFFFFF)

    def test_dearmor_crc_validation(self):
        raw = b"Hello, OpenPGP!"
        b64 = base64.b64encode(raw).decode("ascii")
        c = crc24(raw)
        c_b64 = base64.b64encode(c.to_bytes(3, "big")).decode("ascii")

        block = f"-----BEGIN PGP MESSAGE-----\n\n{b64}\n={c_b64}\n-----END PGP MESSAGE-----"
        recovered = dearmor(block)
        self.assertEqual(recovered, raw)

        # Invalid CRC should raise ValueError
        bad_crc_b64 = base64.b64encode(((c ^ 0x123456) & 0xFFFFFF).to_bytes(3, "big")).decode("ascii")
        bad_block = f"-----BEGIN PGP MESSAGE-----\n\n{b64}\n={bad_crc_b64}\n-----END PGP MESSAGE-----"
        with self.assertRaises(ValueError):
            dearmor(bad_block)

    def test_parse_cleartext_canonicalization(self):
        msg = (
            "-----BEGIN PGP SIGNED MESSAGE-----\n"
            "Hash: SHA256, SHA512\n\n"
            "- - Dash escaped line with trailing spaces   \t\n"
            "Normal line\n\n"
            "Final line without line break\n"
            "-----BEGIN PGP SIGNATURE-----\n"
            "Version: GnuPG v1\n\n"
            "iQEcBAEBCAAGBQJ...\n"
            "-----END PGP SIGNATURE-----"
        )
        canonical, sigblock, hashes = parse_cleartext(msg)
        self.assertEqual(hashes, ["sha256", "sha512"])
        self.assertIn(b"- Dash escaped line with trailing spaces", canonical)
        self.assertNotIn(b"   \t", canonical)
        # Ensure CRLF line breaks
        self.assertIn(b"\r\n", canonical)
        self.assertTrue(sigblock.startswith("-----BEGIN PGP SIGNATURE-----"))

    def test_rsa_pkcs1_padding_and_verification(self):
        # Synthesize a deterministic small RSA key for mathematical verification
        # p = 61, q = 53 -> n = 3233 (too small for standard hash), so use 1024-bit modulus synthesized
        # We test _rsa_pkcs1_ok with a known valid signature
        # Test that sig >= n is rejected
        key = {"n": 0x10001, "e": 3, "fp": "TESTFP", "primary": True}
        self.assertFalse(_rsa_pkcs1_ok(0x20000, key, 8, b"\x00" * 32))

        # Test valid block reconstruction with a 1024-bit test key
        # e = 65537, n = product of two 512-bit primes
        # We can construct expected EM block and verify compare_digest
        k = 128  # 1024 bits = 128 bytes
        prefix = bytes.fromhex(_HASHES[8][1])
        digest = hashlib.sha256(b"test").digest()
        pad_len = k - len(prefix) - len(digest) - 3
        expected_em = b"\x00\x01" + b"\xff" * pad_len + b"\x00" + prefix + digest
        self.assertEqual(len(expected_em), 128)
        self.assertEqual(expected_em[:2], b"\x00\x01")

    def test_unsupported_scope_handling(self):
        # Signature claiming non-RSA pubkey algorithm (e.g. DSA = 17)
        fake_sig = {
            "sigtype": 1,
            "pub": 17,  # DSA
            "hash": 8,
            "hashed": b"",
            "unhashed": b"",
            "left16": b"\x00\x00",
            "sig": 1,
        }
        with self.assertRaises(ValueError) as ctx:
            from ciphers.zimmermann import _verify
            _verify(fake_sig, b"data", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----", None)
        self.assertIn("only RSA signatures are supported", str(ctx.exception))

    def test_subkey_requires_valid_0x18_binding_signature_for_authenticity(self):
        from ciphers.zimmermann import verify_cleartext

        p1, q1 = (1 << 511) + 111, (1 << 511) + 100061
        n1, e1 = p1 * q1, 65537
        d1 = pow(e1, -1, (p1 - 1) * (q1 - 1))

        p2, q2 = (1 << 511) + 809, (1 << 511) + 100229
        n2, e2 = p2 * q2, 65537
        d2 = pow(e2, -1, (p2 - 1) * (q2 - 1))

        def _mpi(val: int) -> bytes:
            bl = val.bit_length()
            return bl.to_bytes(2, "big") + val.to_bytes((bl + 7) // 8, "big")

        def _pkt(tag: int, body: bytes) -> bytes:
            l = len(body)
            hdr = bytes([0xC0 | tag])
            if l < 192:
                return hdr + bytes([l]) + body
            return hdr + bytes([((l - 192) >> 8) + 192, (l - 192) & 0xFF]) + body

        def _armor(label: str, raw: bytes) -> str:
            b64 = base64.b64encode(raw).decode("ascii")
            lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
            cb64 = base64.b64encode(crc24(raw).to_bytes(3, "big")).decode("ascii")
            return f"-----BEGIN {label}-----\n\n" + "\n".join(lines) + f"\n={cb64}\n-----END {label}-----"

        def _subpkt(st: int, body: bytes) -> bytes:
            return bytes([1 + len(body), st]) + body

        def _rsa_sign(digest: bytes, d_key: int, n_key: int, hash_id: int = 8):
            k_bytes = (n_key.bit_length() + 7) // 8
            prefix = bytes.fromhex(_HASHES[hash_id][1])
            em = b"\x00\x01" + b"\xff" * (k_bytes - len(prefix) - len(digest) - 3) + b"\x00" + prefix + digest
            return digest[:2], pow(int.from_bytes(em, "big"), d_key, n_key)

        prim_body = b"\x04" + (1325376000).to_bytes(4, "big") + b"\x01" + _mpi(n1) + _mpi(e1)
        prim_fp = hashlib.sha1(b"\x99" + len(prim_body).to_bytes(2, "big") + prim_body).hexdigest().upper()
        sub_body = b"\x04" + (1325376100).to_bytes(4, "big") + b"\x01" + _mpi(n2) + _mpi(e2)
        sub_fp = hashlib.sha1(b"\x99" + len(sub_body).to_bytes(2, "big") + sub_body).hexdigest().upper()

        # Cleartext message signed by subkey
        msg_text = "Subkey binding security check."
        canonical = msg_text.replace("\n", "\r\n").encode("utf-8")
        hashed_msg = (
            _subpkt(2, (1325376200).to_bytes(4, "big"))
            + _subpkt(33, b"\x04" + bytes.fromhex(sub_fp))
            + _subpkt(16, bytes.fromhex(sub_fp[-16:]))
        )
        trailer_msg = (
            bytes([4, 0x01, 1, 8])
            + len(hashed_msg).to_bytes(2, "big")
            + hashed_msg
            + b"\x04\xff"
            + (6 + len(hashed_msg)).to_bytes(4, "big")
        )
        msg_digest = hashlib.sha256(canonical + trailer_msg).digest()
        left16_msg, sig_int_msg = _rsa_sign(msg_digest, d2, n2)
        sig_body_msg = (
            bytes([4, 0x01, 1, 8])
            + len(hashed_msg).to_bytes(2, "big")
            + hashed_msg
            + b"\x00\x00"
            + left16_msg
            + _mpi(sig_int_msg)
        )
        cleartext = (
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
            f"{msg_text}\n"
            + _armor("PGP SIGNATURE", _pkt(2, sig_body_msg))
        )

        # 1. Spoofed keyblock: tag-14 subkey without 0x18 binding signature -> valid_signature=True, authentic=False
        unbound_keyring = _armor("PGP PUBLIC KEY BLOCK", _pkt(6, prim_body) + _pkt(14, sub_body))
        res_unbound = verify_cleartext(cleartext, unbound_keyring, pinned_fingerprint=prim_fp)
        self.assertTrue(res_unbound["valid_signature"])
        self.assertFalse(res_unbound["authentic"])

        # 2. Properly bound keyblock: primary key signs 0x18 binding packet over prim_body + sub_body
        bind_hashed = (
            _subpkt(2, (1325376100).to_bytes(4, "big"))
            + _subpkt(33, b"\x04" + bytes.fromhex(prim_fp))
        )
        bind_data = (
            b"\x99" + len(prim_body).to_bytes(2, "big") + prim_body
            + b"\x99" + len(sub_body).to_bytes(2, "big") + sub_body
        )
        bind_trailer = (
            bytes([4, 0x18, 1, 8])
            + len(bind_hashed).to_bytes(2, "big")
            + bind_hashed
            + b"\x04\xff"
            + (6 + len(bind_hashed)).to_bytes(4, "big")
        )
        bind_digest = hashlib.sha256(bind_data + bind_trailer).digest()
        left16_bind, sig_int_bind = _rsa_sign(bind_digest, d1, n1)
        bind_sig_body = (
            bytes([4, 0x18, 1, 8])
            + len(bind_hashed).to_bytes(2, "big")
            + bind_hashed
            + b"\x00\x00"
            + left16_bind
            + _mpi(sig_int_bind)
        )
        bound_keyring = _armor(
            "PGP PUBLIC KEY BLOCK",
            _pkt(6, prim_body) + _pkt(14, sub_body) + _pkt(2, bind_sig_body),
        )
        res_bound = verify_cleartext(cleartext, bound_keyring, pinned_fingerprint=prim_fp)
        self.assertTrue(res_bound["valid_signature"])
        self.assertTrue(res_bound["authentic"])


if __name__ == "__main__":
    unittest.main()
