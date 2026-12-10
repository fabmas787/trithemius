"""Regression tests covering critical and high audit fixes across ciphers and workstation."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import struct
import tempfile
import typing
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


class TestAuditRegressions(unittest.TestCase):
    def test_agrippa_prime_factors_zero_and_cache_immutability_and_direct_translation(self) -> None:
        from ciphers.agrippa import direct_translation, prime_factors

        self.assertEqual(prime_factors(0), [])
        self.assertEqual(prime_factors(1), [])
        f12 = prime_factors(12)
        self.assertEqual(f12, [2, 2, 3])
        f12.append(99)
        self.assertEqual(prime_factors(12), [2, 2, 3])
        self.assertEqual(direct_translation("ᚹᛖᛚᚳᚩᛗᛖ᛫ᛈᛁᛚᚷᚱᛁᛗ", preserve_punctuation=False), "ᚹᛖᛚᚳᚩᛗᛖᛈᛁᛚᚷᚱᛁᛗ")

    def test_zimmermann_pinned_fingerprint_cannot_be_bypassed_by_appended_tag6(self) -> None:
        from ciphers.zimmermann import _HASHES, _subpackets, crc24, parse_cleartext, verify_cleartext

        # Subpacket edge cases
        self.assertEqual(list(_subpackets(b"\x00")), [])
        with self.assertRaises(ValueError):
            parse_cleartext("not a pgp message")

        def _mpi(val: int) -> bytes:
            bl = val.bit_length()
            return bl.to_bytes(2, "big") + val.to_bytes((bl + 7) // 8, "big")

        def _pkt(tag: int, body: bytes) -> bytes:
            hdr = bytes([0xC0 | tag])
            l = len(body)
            if l < 192:
                return hdr + bytes([l]) + body
            return hdr + bytes([255]) + l.to_bytes(4, "big") + body

        def _make_rsa_key(p: int, q: int, ts: int):
            n = p * q
            e = 65537
            d = pow(e, -1, (p - 1) * (q - 1))
            body = bytes([4]) + ts.to_bytes(4, "big") + bytes([1]) + _mpi(n) + _mpi(e)
            fp = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
            return body, fp, n, e, d

        # Victim primary key + Attacker appended Tag-6 key
        v_body, v_fp, _, _, _ = _make_rsa_key((1 << 511) + 111, (1 << 511) + 100061, 1325000000)
        a_body, a_fp, a_n, _, a_d = _make_rsa_key((1 << 511) + 157, (1 << 511) + 100103, 1325000001)

        raw_bundle = _pkt(6, v_body) + _pkt(6, a_body)
        b64 = base64.b64encode(raw_bundle).decode("ascii")
        crc = base64.b64encode(crc24(raw_bundle).to_bytes(3, "big")).decode("ascii")
        pubkey_block = f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n={crc}\n-----END PGP PUBLIC KEY BLOCK-----"

        # Forge message signed by attacker's appended Tag-6 key
        msg_body = "FORGED MESSAGE"
        hashed = bytes([5, 2]) + (1325000010).to_bytes(4, "big") + bytes([9, 16]) + bytes.fromhex(a_fp[-16:])
        unhashed = bytes([5, 2]) + (999999999).to_bytes(4, "big")
        hash_id = 8  # SHA-256
        trailer = (
            bytes([4, 0x01, 1, hash_id])
            + len(hashed).to_bytes(2, "big")
            + hashed
            + b"\x04\xff"
            + (6 + len(hashed)).to_bytes(4, "big")
        )
        digest = hashlib.sha256(msg_body.encode("utf-8") + trailer).digest()
        k = (a_n.bit_length() + 7) // 8
        prefix = bytes.fromhex(_HASHES[hash_id][1])
        em = b"\x00\x01" + b"\xff" * (k - len(prefix) - len(digest) - 3) + b"\x00" + prefix + digest
        sig_int = pow(int.from_bytes(em, "big"), a_d, a_n)
        sig_body = (
            bytes([4, 0x01, 1, hash_id])
            + len(hashed).to_bytes(2, "big")
            + hashed
            + len(unhashed).to_bytes(2, "big")
            + unhashed
            + digest[:2]
            + _mpi(sig_int)
        )
        sig_pkt = _pkt(2, sig_body)
        sb64 = base64.b64encode(sig_pkt).decode("ascii")
        scrc = base64.b64encode(crc24(sig_pkt).to_bytes(3, "big")).decode("ascii")
        cleartext = (
            "-----BEGIN PGP SIGNED MESSAGE-----\n"
            "Hash: SHA256\n\n"
            f"{msg_body}\n"
            "-----BEGIN PGP SIGNATURE-----\n\n"
            f"{sb64}\n={scrc}\n"
            "-----END PGP SIGNATURE-----"
        )

        res = verify_cleartext(cleartext, pubkey_block, pinned_fingerprint=v_fp)
        self.assertFalse(res["authentic"])
        self.assertEqual(res["created"], 1325000010)

    def test_provenance_rejects_post_eoi_forged_markers(self) -> None:
        from ciphers.provenance import provenance_gate

        # 16x16 72-DPI JPEG followed by forged post-EOI canonical markers
        app0_real = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x01" + struct.pack(">HH", 72, 72) + b"\x00\x00"
        sof0_real = b"\xff\xc0" + struct.pack(">H", 11) + b"\x08" + struct.pack(">HH", 16, 16) + b"\x01\x01\x11\x00"
        sos = b"\xff\xda" + struct.pack(">H", 8) + b"\x01\x01\x00\x00\x3f\x00" + b"\x00\x00"
        eoi = b"\xff\xd9"
        forged_app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x01" + struct.pack(">HH", 400, 400) + b"\x00\x00"
        forged_app2 = b"\xff\xe2" + struct.pack(">H", 2 + 34) + b"ICC_PROFILE\x00\x01\x01Artifex Software 2011"
        forged_sof0 = b"\xff\xc0" + struct.pack(">H", 11) + b"\x08" + struct.pack(">HH", 3600, 2400) + b"\x01\x01\x11\x00"
        jpeg_bytes = b"\xff\xd8" + app0_real + sof0_real + sos + eoi + forged_app0 + forged_app2 + forged_sof0

        with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tf:
            tf.write(jpeg_bytes)
            path = tf.name
        try:
            ok, meta = provenance_gate(path)
            self.assertFalse(ok)
            self.assertEqual((meta["width"], meta["height"]), (16, 16))
            self.assertEqual(meta["density_dpi"], (72, 72))
            self.assertFalse(meta["has_artifex_icc"])
        finally:
            os.unlink(path)

    def test_rust_accel_masc_validation_and_trigram_cache_freshness(self) -> None:
        try:
            import numpy as np
        except ImportError:
            self.skipTest("requires numpy")
        from ciphers.rust_accel import _flatten_t, is_rust_available, rust_solve_masc_beam
        from ciphers.skip_beam import decode_skip_aware_beam

        a1 = np.ones((29, 29, 29), dtype=np.float64)
        self.assertEqual(_flatten_t(a1)[0], 1.0)
        a1[0, 0, 0] = 99.0
        self.assertEqual(_flatten_t(a1)[0], 99.0)

        if is_rust_available():
            # Must cleanly return None (PyValueError caught), never panic!
            res = rust_solve_masc_beam([0, 1, 2, 0, 1, 2], [0, 1], [], [-3.0] * 29, [[-3.0] * 29] * 29, 4, False)
            self.assertIsNone(res)
            res_dup = rust_solve_masc_beam([0, 1, 0, 1, 0, 1], [0, 0, 1], [], [-3.0] * 29, [[-3.0] * 29] * 29, 4, False)
            self.assertIsNone(res_dup)

        # Rust vs Python parity on beam_width=0
        r_rs = decode_skip_aware_beam([1, 2, 3, 4], [5, 6], beam_width=0)
        with patch.dict(os.environ, {"TRITHEMIUS_NO_RUST": "1"}):
            r_py = decode_skip_aware_beam([1, 2, 3, 4], [5, 6], beam_width=0)
        self.assertEqual(r_rs["dec_indices"], r_py["dec_indices"])
        self.assertEqual(r_rs["dec_indices"], [])

    def test_native_and_metal_bounds_guards(self) -> None:
        try:
            import numpy as np
        except ImportError:
            self.skipTest("requires numpy")
        from ciphers.metal_accel import metal_scan_running_key, metal_surrogate_shuffles, metal_sweep_3words
        from ciphers.native_accel import _as_u8_ptr, native_rk_scan_z29, native_score_trigram_batch

        self.assertIsNone(native_rk_scan_z29(b"\x01\x02", b"\x01\x02\x03", -1, 1, 1, 0, False, [-3.0] * 29, [-3.0] * 841))
        with self.assertRaises(ValueError):
            _as_u8_ptr(np.array([256, 257], dtype=np.int64))
        with self.assertRaises(ValueError):
            native_score_trigram_batch(
                b"\x01\x02\x03", 1, 3, [-3.0] * 29, [-3.0] * 841, [-3.0] * 24389,
                ac_next=[], ac_out_off=[], ac_out_words=[], word_weights=[1.0], num_words=1
            )

        self.assertEqual(metal_sweep_3words([[-2.0] * 29], [("A", [1])], period=0), [])
        self.assertEqual(metal_surrogate_shuffles([1, 2, 3], [-3.0] * 29, period=0), [])
        self.assertEqual(metal_scan_running_key(b"\x01\x02", b"\x01\x02\x03", [-3.0] * 29, [-3.0] * 841, top_k=0) or [], [])
        self.assertEqual(metal_scan_running_key(b"\x01\x02", b"\x01\x02\x03", [-3.0] * 29, [-3.0] * 841, chunk_size=0) or [], [])

    def test_stego_outguess02_pass2_net_histogram_preservation(self) -> None:
        try:
            import numpy as np
        except ImportError:
            self.skipTest("requires numpy")
        from ciphers.stego_dct import embed_outguess02_simulated

        rng = np.random.default_rng(42)
        blks = np.zeros((40, 40, 8, 8), dtype=np.int64)
        # Laplacian-like skewed AC counts (many 2s, fewer 3s)
        vals = rng.choice([0, 1, -1, 2, -2, 3, -3], size=(40, 40, 63), p=[0.5, 0.15, 0.15, 0.08, 0.08, 0.02, 0.02])
        blks.reshape(-1, 64)[:, 1:] = vals.reshape(-1, 63)
        c2_before = int(np.sum(blks == 2))
        c3_before = int(np.sum(blks == 3))
        # At payload_fraction=0.4 (within reserve capacity), net-imbalance Pass-2 restores exact counts
        stego = embed_outguess02_simulated(blks, payload_fraction=0.4, seed=3301)
        c2_after = int(np.sum(stego == 2))
        c3_after = int(np.sum(stego == 3))
        self.assertEqual(c2_after, c2_before)
        self.assertEqual(c3_after, c3_before)

    def test_book_xor_anchor_interpolation_and_multi_stream_combine(self) -> None:
        from ciphers.book_xor import AnchorWordLattice, multi_stream_combine

        vocab = [f"w{i}" for i in range(10)]
        lat = AnchorWordLattice(vocab=vocab, anchors={10: "w0", 50: "w5", 100: "w9"}, kappa=20.0)
        probs_50 = lat.code_word_probabilities(50)
        peak_word = vocab[max(range(len(vocab)), key=lambda i: probs_50[i])]
        self.assertEqual(peak_word, "w5")
        with self.assertRaises(ValueError):
            AnchorWordLattice(vocab=vocab, anchors={10: "w0"}, kappa=1.0)

        self.assertEqual(multi_stream_combine([[256, 1], [1, 1]], op="xor"), b"\x01\x00")

    def test_interrupter_fehu_reset_roundtrip_and_kasiski_85_runes(self) -> None:
        from ciphers.interrupter import InterrupterConfig, rune_vigenere_decode_dynamic, rune_vigenere_encode_dynamic
        from ciphers.kasiski import prime_totient_stream_decode, prime_totient_stream_encode

        pt = "ᚠᚢᚦᚩᚱᚳᚷᚹᚠᚻᚾᛁ"
        cfg = InterrupterConfig.fehu_reset()
        ct = rune_vigenere_encode_dynamic(pt, "DIVINITY", cfg)
        self.assertEqual(rune_vigenere_decode_dynamic(ct, "DIVINITY", cfg), pt)

        # 85-rune plaintext with a single Fehu at index 10 and no accidental ciphertext Fehu
        from ciphers.agrippa import index_to_rune
        from ciphers.kasiski import generate_prime_totients

        tots = generate_prime_totients(90)
        chars85 = []
        t_i = 0
        for idx in range(85):
            if idx == 10:
                chars85.append("ᚠ")
            else:
                p_val = 1 if (1 + tots[t_i]) % 29 != 0 else 2
                chars85.append(index_to_rune(p_val))
                t_i += 1
        pt85 = "".join(chars85)
        ct85, _ = prime_totient_stream_encode(pt85, f_skip=True)
        self.assertEqual(prime_totient_stream_decode(ct85, f_skip=True), pt85)

    def test_al_kindi_running_key_lattice29_oracle_and_glm(self) -> None:
        from ciphers.al_kindi import english_word_ratio
        from ciphers.lattice29 import detect_truncated_lcg_mod29
        from ciphers.oracle_eval import transcription_uncertainty_score
        from ciphers.running_key import running_key_decrypt
        from ciphers.spectral_masc import build_high_order_z29_lm, solve_masc_beam_search

        self.assertGreaterEqual(english_word_ratio("CONSCIAUSNESS INSTRUCTIAN ILLUSIANS CWESTIAN"), 0.99)

        self.assertEqual(
            running_key_decrypt([10, 20, 5], [3, 7, 11], mode="variant_beaufort")[0],
            running_key_decrypt([10, 20, 5], [3, 7, 11], mode="add")[0],
        )

        # Corrupted 21st LCG observation must be rejected
        m, a, c, s = 65537, 75, 74, 12345
        obs = []
        for _ in range(25):
            obs.append(s % 29)
            s = (a * s + c) % m
        obs_bad = list(obs)
        obs_bad[20] = (obs_bad[20] + 1) % 29
        self.assertFalse(detect_truncated_lcg_mod29(obs_bad, modulus=m, multiplier=a, increment=c)["recovered"])
        ok_res = detect_truncated_lcg_mod29(obs, modulus=m, multiplier=a, increment=c)
        self.assertTrue(ok_res["recovered"])
        self.assertEqual(len(ok_res["states"]), 25)

        # No trigram double-counting with decoy zero-mass option
        seq = [16, 8, 18, 4, 18]
        r_det = transcription_uncertainty_score(seq, {}, decrypt_fn=lambda x: list(x))
        r_decoy = transcription_uncertainty_score(seq, {2: [(18, 1.0), (0, 1e-12)]}, decrypt_fn=lambda x: list(x))
        self.assertAlmostEqual(r_det["map_score"], r_decoy["map_score"], delta=1e-4)

        # GLM LM directly accepted in solve_masc_beam_search
        glm = build_high_order_z29_lm(order=4, lm_mode="glm", cache_dir=None)
        m_res = solve_masc_beam_search([0, 1, 2, 3, 4, 5, 6, 7, 8, 9], lm=glm, beam_width=4, polish_with_sa=False)
        self.assertEqual(len(m_res["dec_indices"]), 10)

    def test_utility_edge_cases_and_repl_strict_validation(self) -> None:
        from ciphers import keymap, lagcoinc
        from ciphers.container import inspect_container_bytes
        from ciphers.entropy import sliding_window_entropy
        from ciphers.fingerprint import simulate
        from ciphers.layout import extract_layout_stream
        from ciphers.lexicon import get_master_dictionary
        from ciphers.transposition_2d import lag_repulsion_and_bigram_ic_scan, period_p_repeating_bigram_scan
        from workstation.core.workstation import TerminalWorkstation
        from workstation.ui.repl import dispatch_repl_command

        # Short bytes entropy
        self.assertEqual(len(sliding_window_entropy(b"hello", window_size=64)), 1)

        # ZIP overlay > 64KB
        zip_eocd = b"PK\x05\x06" + b"\x00" * 18
        cinfo = inspect_container_bytes(b"PK\x03\x04dummy" + zip_eocd + b"X" * 70000)
        self.assertEqual(cinfo["overlay_len"], 70000)
        self.assertTrue(cinfo["is_steg_candidate"])

        # PathLike in extract_layout_stream
        p01 = Path("corpus/page_01_runes.md")
        if p01.exists():
            self.assertGreater(len(extract_layout_stream(p01).symbols), 100)

        # lagcoinc np=None fallback
        with patch.object(lagcoinc, "np", None):
            self.assertEqual(lagcoinc.coincidence_by_lag([29, 29, 1]), [1, 0])

        # lexicon 2-arg compat
        self.assertGreater(len(get_master_dictionary(True, 5, include_phrases=False)), 100)

        # transposition_2d empty period/lag
        self.assertIsNone(period_p_repeating_bigram_scan([0] * 13, max_p=1)["max_repeat_bigram_period"])
        self.assertIsNone(lag_repulsion_and_bigram_ic_scan([0] * 13, max_lag=0)["max_bigram_ic_lag"])

        # fingerprint edge cases
        self.assertEqual(simulate("chain_mod29", []), [])
        with self.assertRaises(ValueError):
            simulate("otp_norepeat", [0, 0], n=1)

        # keymap type hints and zero-IoC config
        hints = typing.get_type_hints(keymap.screen)
        self.assertIn("return", hints)
        sc, cfg = keymap.screen([0, 1, 2, 3], [0, 0, 0, 0])
        self.assertIsNotNone(cfg)

        # REPL strict validation
        ws = TerminalWorkstation()
        buf = io.StringIO()
        with redirect_stdout(buf):
            dispatch_repl_command(ws, "/bench --bogus")
            dispatch_repl_command(ws, "/vigenere bogus 01 DIVINITY")
            dispatch_repl_command(ws, "/totient-stream bogus 71")
        out = buf.getvalue()
        self.assertIn("unknown option '--bogus'", out)
        self.assertIn("invalid mode 'bogus'", out)


if __name__ == "__main__":
    unittest.main()
