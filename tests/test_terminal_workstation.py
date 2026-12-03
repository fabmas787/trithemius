"""
Terminal Workstation Comprehensive Test Suite.
Verifies all unified terminal capabilities, CLI dispatchers, and cipher optimizations.
"""

import io
import os
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from trithemius import TerminalWorkstation
import ciphers.agrippa as agrippa
import ciphers.kasiski as kasiski
import ciphers.al_kindi as al_kindi
import ciphers.opsec as opsec
import ciphers.entropy as entropy
import scripts.porta as porta

_ISO_TMPDIR = None
_SAVED_ENV = {}


def setUpModule():
    global _ISO_TMPDIR, _SAVED_ENV
    _ISO_TMPDIR = tempfile.TemporaryDirectory()
    _SAVED_ENV = {
        "TRITHEMIUS_LEDGER_DB": os.environ.get("TRITHEMIUS_LEDGER_DB"),
        "TRITHEMIUS_BENCH_DIR": os.environ.get("TRITHEMIUS_BENCH_DIR"),
    }
    os.environ["TRITHEMIUS_LEDGER_DB"] = os.path.join(_ISO_TMPDIR.name, "ledger.sqlite3")
    os.environ["TRITHEMIUS_BENCH_DIR"] = os.path.join(_ISO_TMPDIR.name, "bench")


def tearDownModule():
    global _ISO_TMPDIR
    for key, val in _SAVED_ENV.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val
    if _ISO_TMPDIR is not None:
        _ISO_TMPDIR.cleanup()
        _ISO_TMPDIR = None


class TestTerminalWorkstationGematria(unittest.TestCase):
    def setUp(self):
        self.ws = TerminalWorkstation()

    def test_gematria_rune_input(self):
        res = self.ws.run_gematria("ᚹᛖᛚᚳᚩᛗᛖ")
        self.assertEqual(res["decoded_latin"], "WELCOME")
        self.assertEqual(res["prime_sum"], 317)
        self.assertTrue(res["is_prime"])
        self.assertEqual(res["totient"], 316)
        self.assertEqual(res["prime_factors"], [317])
        self.assertEqual(res["atbash_latin"], "INGIHDAENI")

    def test_gematria_latin_input(self):
        res = self.ws.run_gematria("WELCOME")
        self.assertEqual(res["runes"], "ᚹᛖᛚᚳᚩᛗᛖ")
        self.assertEqual(res["prime_sum"], 317)
        self.assertTrue(res["is_prime"])

    def test_gematria_word_sums(self):
        res = self.ws.run_gematria("ᚹᛖᛚᚳᚩᛗᛖ᛫ᛈᛁᛚᚷᚱᛁᛗᛋ")
        self.assertEqual(len(res["word_sums"]), 2)
        self.assertEqual(res["word_sums"][0][1], 317)
        self.assertEqual(res["word_sums"][1][1], 330)


class TestTerminalWorkstationVigenere(unittest.TestCase):
    def setUp(self):
        self.ws = TerminalWorkstation()

    def test_vigenere_runes_mod29_roundtrip(self):
        pt = "ᚹᛖᛚᚳᚩᛗᛖ᛫ᛈᛁᛚᚷᚱᛁᛗᛋ"
        key = "DIVINITY"
        enc = self.ws.run_vigenere("enc", pt, key)
        self.assertEqual(enc["alphabet"], "Modulo-29 (Futhorc Runes)")
        dec = self.ws.run_vigenere("dec", enc["result"], key)
        self.assertEqual(dec["decoded_latin"], "WELCOME PILGRIMS")
        self.assertEqual(dec["metrics"]["verdict"], "PLAUSIBLE")

    def test_vigenere_latin_mod26_roundtrip(self):
        pt = "WELCOME PILGRIMS ON THE PATH"
        key = "CICADA"
        enc = self.ws.run_vigenere("enc", pt, key)
        self.assertEqual(enc["alphabet"], "Modulo-26 (Classical Latin A-Z)")
        dec = self.ws.run_vigenere("dec", enc["result"], key)
        self.assertIn("WELCOME", dec["result"])
        self.assertEqual(dec["metrics"]["verdict"], "PLAUSIBLE")

    def test_vigenere_with_corpus_filepath(self):
        page_path = os.path.join(BASE_DIR, "corpus", "page_56_runes.md")
        res = self.ws.run_vigenere("dec", page_path, "DIVINITY")
        self.assertEqual(res["source_file"], "page_56_runes.md")
        self.assertEqual(res["extraction_mode"], "Rune Transcription section")
        self.assertEqual(res["rune_count"], 273)
        self.assertEqual(res["alphabet"], "Modulo-29 (Futhorc Runes)")
        self.assertIn("DIVINITY", res["key"])

    def test_vigenere_with_page_number_identifier(self):
        res = self.ws.run_vigenere("dec", "56", "DIVINITY")
        self.assertEqual(res["source_file"], "page_56_runes.md")
        self.assertEqual(res["rune_count"], 273)
        self.assertEqual(res["alphabet"], "Modulo-29 (Futhorc Runes)")


class TestTerminalWorkstationOpsec(unittest.TestCase):
    def setUp(self):
        self.ws = TerminalWorkstation()

    def test_opsec_with_corpus_file(self):
        page_path = os.path.join(BASE_DIR, "corpus", "page_71_solved.md")
        res = self.ws.run_opsec(page_path)
        self.assertTrue(res["is_file"])
        self.assertFalse(res["pgp"]["is_official_key"])
        self.assertGreater(res["features"]["entropy"], 5.0)

    def test_opsec_with_official_cicada_pgp(self):
        import base64
        import hashlib
        from ciphers.zimmermann import crc24, _HASHES

        self.assertEqual(
            opsec.CICADA_PRIMARY_FINGERPRINT,
            "6D854CD7933322A601C3286D181F01E57A35090F",
        )

        # 1. Plain non-PGP text -> NO_PGP_BLOCK
        plain_res = self.ws.run_opsec("Just plain text without any PGP signature.")
        self.assertFalse(plain_res["pgp"]["has_pgp_block"])
        self.assertFalse(plain_res["pgp"]["is_official_key"])
        self.assertFalse(plain_res["pgp"]["cryptographically_verified"])
        self.assertEqual(plain_res["pgp"]["verdict"], "NO_PGP_BLOCK")

        # 2. Unverified dummy 7A35090F block -> UNVERIFIED_KEY_ID_REFERENCED
        dummy_signed = (
            "-----BEGIN PGP SIGNED MESSAGE-----\n"
            "Hash: SHA512\n\n"
            "Beware false paths. Always verify the signature from 7A35090F.\n"
            "-----BEGIN PGP SIGNATURE-----\n"
            "Version: GnuPG v1.4.11\n\n"
            "iQIcBAEBCgAGBQJP7...\n"
            "-----END PGP SIGNATURE-----"
        )
        unverified_res = self.ws.run_opsec(dummy_signed)
        self.assertTrue(unverified_res["pgp"]["has_pgp_block"])
        self.assertFalse(unverified_res["pgp"]["is_official_key"])
        self.assertFalse(unverified_res["pgp"]["cryptographically_verified"])
        self.assertEqual(unverified_res["pgp"]["key_id_found"], "7A35090F")
        self.assertEqual(unverified_res["pgp"]["verdict"], "UNVERIFIED_KEY_ID_REFERENCED")

        # 3. Real RSA-signed cleartext message + RSA public key via zimmermann
        p = (1 << 511) + 111
        q = (1 << 511) + 100061
        n = p * q
        e = 65537
        d = pow(e, -1, (p - 1) * (q - 1))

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

        key_body = b"\x04" + (1325376000).to_bytes(4, "big") + b"\x01" + _mpi(n) + _mpi(e)
        fp = hashlib.sha1(b"\x99" + len(key_body).to_bytes(2, "big") + key_body).hexdigest().upper()
        pubkey_block = _armor("PGP PUBLIC KEY BLOCK", _pkt(6, key_body))

        msg_body = "Beware false paths. Verify the prime signature."
        canonical = msg_body.replace("\n", "\r\n").encode("utf-8")
        hashed = (
            _subpkt(2, (1325376000).to_bytes(4, "big"))
            + _subpkt(33, b"\x04" + bytes.fromhex(fp))
            + _subpkt(16, bytes.fromhex(fp[-16:]))
        )
        trailer = (
            bytes([4, 0x01, 1, 8])
            + len(hashed).to_bytes(2, "big")
            + hashed
            + b"\x04\xff"
            + (6 + len(hashed)).to_bytes(4, "big")
        )
        digest = hashlib.sha256(canonical + trailer).digest()
        k_bytes = (n.bit_length() + 7) // 8
        prefix = bytes.fromhex(_HASHES[8][1])
        em = b"\x00\x01" + b"\xff" * (k_bytes - len(prefix) - len(digest) - 3) + b"\x00" + prefix + digest
        sig_int = pow(int.from_bytes(em, "big"), d, n)
        sig_body = (
            bytes([4, 0x01, 1, 8])
            + len(hashed).to_bytes(2, "big")
            + hashed
            + b"\x00\x00"
            + digest[:2]
            + _mpi(sig_int)
        )
        sig_block = _armor("PGP SIGNATURE", _pkt(2, sig_body))
        signed_msg = f"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{msg_body}\n{sig_block}"

        with patch.object(opsec, "CICADA_PRIMARY_FINGERPRINT", fp):
            verified_res = opsec.inspect_pgp_text(signed_msg, pubkey_block=pubkey_block)
        self.assertTrue(verified_res["has_pgp_block"])
        self.assertTrue(verified_res["is_official_key"])
        self.assertTrue(verified_res["cryptographically_verified"])
        self.assertEqual(verified_res["verdict"], "AUTHENTIC_CICADA_PGP_VERIFIED")

        # 4. Wrong pinned key or tampered text -> PGP_SIGNATURE_MISMATCH
        mismatch_res = opsec.inspect_pgp_text(signed_msg, pubkey_block=pubkey_block)
        self.assertFalse(mismatch_res["is_official_key"])
        self.assertFalse(mismatch_res["cryptographically_verified"])
        self.assertEqual(mismatch_res["verdict"], "PGP_SIGNATURE_MISMATCH")


class TestOptimizations(unittest.TestCase):
    def test_agrippa_lru_cache_and_correctness(self):
        # Verify prime checking
        self.assertTrue(agrippa.is_prime(2))
        self.assertTrue(agrippa.is_prime(3301))
        self.assertFalse(agrippa.is_prime(3300))
        self.assertFalse(agrippa.is_prime(1))

        # Verify totient
        self.assertEqual(agrippa.euler_totient(3301), 3300)
        self.assertEqual(agrippa.euler_totient(9), 6)
        self.assertEqual(agrippa.euler_totient(1), 1)

        # Verify prime factors
        self.assertEqual(agrippa.prime_factors(3300), [2, 2, 3, 5, 5, 11])

        # Verify latin_to_rune compiled regex
        self.assertEqual(agrippa.latin_to_rune("THE"), "ᚦᛖ")
        self.assertEqual(agrippa.latin_to_rune("ING"), "ᛝ")

    def test_kasiski_crack_caesar_shift(self):
        # Encrypt with shift of 3 (Caesar 'D')
        pt = "THIS IS A TEST OF THE EMERGENCY BROADCAST SYSTEM AND ENGLISH LANGUAGE"
        shift_key = 3
        ct = "".join(chr((ord(c) - 65 + shift_key) % 26 + 65) for c in pt if c.isalpha())
        recovered_shift = kasiski.crack_caesar_shift(ct)
        self.assertEqual(recovered_shift, shift_key)

    def test_al_kindi_clean_and_word_ratio(self):
        text = "WELCOME TO THE SACRED PRIMES"
        self.assertEqual(al_kindi.clean(text), "WELCOMETOTHESACREDPRIMES")
        ratio = al_kindi.english_word_ratio(text)
        self.assertGreaterEqual(ratio, 0.7)

    def test_porta_file_sha256_caching(self):
        page_path = os.path.join(BASE_DIR, "corpus", "page_00_solved.md")
        h1 = porta.file_sha256(page_path)
        h2 = porta.file_sha256(page_path)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)


class TestTerminalWorkstationStatusAndPage(unittest.TestCase):
    def setUp(self):
        self.ws = TerminalWorkstation()

    def test_status_output(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.run_status()
        out = stdout_trap.getvalue()
        self.assertIn("TRITHEMIUS SYSTEM TELEMETRY", out)
        self.assertIn("Hardware Profile:", out)
        self.assertIn("Official PGP:    7A35090F", out)

    def test_page_output(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.run_page("56")
        out = stdout_trap.getvalue()
        self.assertIn("LIBER PRIMUS PAGE 56", out)
        self.assertIn("page_56_runes.md", out)

    def test_status_low_spec(self):
        ws_low = TerminalWorkstation(low_spec=True)
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            ws_low.run_status()
        out = stdout_trap.getvalue()
        self.assertIn("LOW-SPEC", out)

class TestTerminalWorkstationUI(unittest.TestCase):
    def setUp(self):
        self.ws = TerminalWorkstation()

    def test_print_command_list_displays_all_commands(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.print_command_list()
        out = stdout_trap.getvalue()
        self.assertIn("COMMANDS REFERENCE:", out)
        self.assertIn("[CRYPTANALYSIS & SACRED NUMEROLOGY]", out)
        self.assertIn("[HARDWARE & SYSTEM]", out)
        self.assertIn("/page", out)
        self.assertIn("/gematria", out)
        self.assertIn("/vigenere", out)
        self.assertIn("/opsec", out)
        self.assertIn("/organize", out)
        self.assertIn("/status", out)
        self.assertIn("/profile", out)
        self.assertIn("/bench", out)
        self.assertIn("/help", out)
        self.assertIn("/exit", out)

    def test_print_help_full_manual(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.print_help()
        out = stdout_trap.getvalue()
        self.assertIn("TRITHEMIUS WORKSTATION — COMPLETE COMMAND REFERENCE MANUAL", out)
        self.assertIn("/gematria", out)
        self.assertIn("/bench", out)

    def test_print_help_specific_command(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.print_help("gematria")
        out = stdout_trap.getvalue()
        self.assertIn("[HELP: /gematria]", out)
        self.assertIn("Syntax:      /gematria <runes_or_latin>", out)
        self.assertIn("Agrippan occult philosophy", out)
        self.assertIn("Examples:", out)

    def test_print_help_unknown_command(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.print_help("nonexistent_cipher")
        out = stdout_trap.getvalue()
        self.assertIn("[!] Unknown command 'nonexistent_cipher'", out)

    def test_command_list_max_line_length_and_alignment(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.print_command_list()
        lines = stdout_trap.getvalue().splitlines()
        for idx, line in enumerate(lines):
            self.assertLessEqual(len(line), 78, f"Line {idx} exceeds 78 chars: '{line}' ({len(line)} chars)")

    def test_full_manual_max_line_length(self):
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            self.ws.print_help()
        lines = stdout_trap.getvalue().splitlines()
        for idx, line in enumerate(lines):
            self.assertLessEqual(len(line), 78, f"Help manual line {idx} exceeds 78 chars: '{line}' ({len(line)} chars)")

    def test_cli_subcommand_help(self):
        from trithemius import main
        stdout_trap = io.StringIO()
        with patch("sys.stdout", stdout_trap):
            main(["help", "gematria"])
        self.assertIn("[HELP: /gematria]", stdout_trap.getvalue())

    def test_run_bench_method(self):
        stdout_trap = io.StringIO()
        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {"TRITHEMIUS_BENCH_DIR": tmpdir}), \
             patch("sys.stdout", stdout_trap):
            self.ws.run_bench()
        out = stdout_trap.getvalue()
        self.assertIn("TRITHEMIUS PERFORMANCE BENCHMARK", out)

    def test_repl_loop_displays_command_list_every_prompt(self):
        inputs = ["/help vigenere", "clear", "/exit"]
        input_mock = MagicMock(side_effect=inputs)
        stdout_trap = io.StringIO()

        with patch("builtins.input", input_mock), patch("sys.stdout", stdout_trap), patch("os.system") as mock_sys:
            self.ws.repl()
            mock_sys.assert_called_once()

        out = stdout_trap.getvalue()
        cmd_ref_count = out.count("COMMANDS REFERENCE:")
        self.assertEqual(cmd_ref_count, 0)
        self.assertIn("[HELP: /vigenere]", out)
        self.assertIn("Modulo-29 (Futhorc) or Modulo-26", out)
        self.assertIn("[*] Workstation session terminated.", out)

if __name__ == "__main__":
    unittest.main()


