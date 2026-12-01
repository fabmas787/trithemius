"""
Differential parity, fallback resilience, high-recall statistical rigor,
deduplication fingerprint, and CLI cold-start tests.
"""

import array
import json
import math
import os
import random
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib

from agents.ledger import (
    TestedKeySet,
    compute_canonical_fingerprint,
    has_been_tried,
    record_sweep_summary_and_candidates,
)
from ciphers.entropy import sliding_window_entropy, sliding_window_entropy_naive
from ciphers.interrupter import InterrupterConfig
from ciphers.metal_accel import is_metal_available, metal_scan_running_key
from ciphers.native_accel import (
    is_native_available,
    native_rk_scan_z29,
    native_sliding_entropy_bytes,
    native_sliding_entropy_text,
)
from ciphers.running_key import scan_keystream, scan_reference_file
from ciphers.taxonomy import (
    RUNIC_BIGRAM_LOGP,
    RUNIC_UNIGRAM_LOGP,
    solve_interrupter_bigram_exact,
)


def _py_stage1_score(cipher: bytes, key: bytes, offset: int, mode_code: int, f_skip: bool, u_flat, b_flat) -> float:
    n_c = len(cipher)
    n_k = len(key)
    if n_c == 0:
        return -999.0
    u_sum = 0.0
    b_sum = 0.0
    prev_p = 0
    k_ptr = offset
    for i in range(n_c):
        cv = cipher[i] % 29
        kv = key[(offset + i) if not f_skip else (k_ptr % n_k)] % 29
        if mode_code == 0:
            p = (cv - kv) % 29
        elif mode_code == 1:
            p = (cv + kv) % 29
        else:
            p = (kv - cv) % 29
        u_sum += u_flat[p]
        if i > 0:
            b_sum += b_flat[prev_p * 29 + p]
        prev_p = p
        if f_skip and p != 0:
            k_ptr += 1
    if n_c == 1:
        return u_sum
    return 0.3 * (u_sum / n_c) + 0.7 * (b_sum / (n_c - 1))


class TestDifferentialAccel(unittest.TestCase):
    def setUp(self):
        self.u_flat = [float(x) for x in RUNIC_UNIGRAM_LOGP]
        self.b_flat = [float(x) for row in RUNIC_BIGRAM_LOGP for x in row]

    def test_c99_running_key_differential_parity(self):
        if not is_native_available():
            self.skipTest("C99 native_engine.dylib unavailable")
        rng = random.Random(3301)
        key = bytes(rng.randint(0, 28) for _ in range(400))
        for length in (0, 1, 2, 17, 300):
            cipher = bytes(rng.randint(0, 28) for _ in range(length))
            num_offsets = (len(key) - length) + 1
            for mode_code in (0, 1, 2):
                for f_skip in (False, True):
                    c_scores = native_rk_scan_z29(
                        cipher, key, 0, num_offsets, 1, mode_code, f_skip, self.u_flat, self.b_flat
                    )
                    self.assertIsNotNone(c_scores)
                    for off in range(0, num_offsets, max(1, num_offsets // 10)):
                        py_s = _py_stage1_score(cipher, key, off, mode_code, f_skip, self.u_flat, self.b_flat)
                        self.assertAlmostEqual(c_scores[off], py_s, delta=1e-6)

    def test_metal_running_key_differential_parity(self):
        if not is_metal_available():
            self.skipTest("Metal GPU unavailable")
        rng = random.Random(73)
        key = bytes(rng.randint(0, 28) for _ in range(5000))
        for length in (1, 17, 120):
            cipher = bytes(rng.randint(0, 28) for _ in range(length))
            for mode_code in (0, 1, 2):
                m_top = metal_scan_running_key(
                    cipher, key, self.u_flat, self.b_flat, mode_code=mode_code, step=1, top_k=15
                )
                self.assertIsNotNone(m_top)
                self.assertEqual(len(m_top), 15)
                for m_score, off in m_top:
                    py_s = _py_stage1_score(cipher, key, off, mode_code, False, self.u_flat, self.b_flat)
                    self.assertAlmostEqual(m_score, py_s, delta=1e-4)

    def test_sliding_entropy_zero_drift_100k(self):
        if not is_native_available():
            self.skipTest("C99 native_engine.dylib unavailable")
        rng = random.Random(999)
        data = bytes(rng.randint(32, 126) for _ in range(100000))
        ent = native_sliding_entropy_bytes(data, window_size=256, step=64)
        self.assertIsNotNone(ent)
        # Verify final window directly against exact Shannon formula (zero cumulative drift)
        last_start = ((len(data) - 256) // 64) * 64
        window = data[last_start:last_start + 256]
        counts = {}
        for b in window:
            counts[b] = counts.get(b, 0) + 1
        exact_h = -sum((c / 256.0) * math.log2(c / 256.0) for c in counts.values())
        self.assertAlmostEqual(ent[-1], exact_h, delta=1e-9)

        # Also check naive reference on a shorter prefix
        text = data[:2000].decode("ascii")
        ref = sliding_window_entropy_naive(text, window_size=128, step=32)
        fast = sliding_window_entropy(text, window_size=128, step=32)
        for (_, r_val), (_, f_val) in zip(ref, fast):
            self.assertAlmostEqual(r_val, f_val, delta=1e-4)

    def test_sliding_entropy_u32_high_cardinality_no_hang_and_window_guard(self):
        if not is_native_available():
            self.skipTest("C99 native_engine.dylib unavailable")
        # > 5,000 unique UTF-32 codepoints with overlapping windows (step=1 < window_size=64)
        # Previously caused an infinite hang in used[4096] when slots were never freed on eviction.
        text_6000 = "".join(chr(0x4E00 + i) for i in range(6000))
        t0 = time.perf_counter()
        native_vals = native_sliding_entropy_text(text_6000, window_size=64, step=1)
        elapsed = time.perf_counter() - t0
        self.assertIsNotNone(native_vals)
        self.assertLess(elapsed, 1.0, f"sliding_entropy_u32 too slow / hung: {elapsed:.2f}s")
        expected_len = len(text_6000) - 64 + 1
        self.assertEqual(len(native_vals), expected_len)
        # Every window has 64 distinct codepoints => exact H = log2(64) = 6.0 bits
        self.assertLess(max(abs(v - 6.0) for v in native_vals), 1e-9)

        # Repeated cyclic >4096 distinct codepoints across non-uniform windows
        rng = random.Random(3301)
        pool = [chr(0x4E00 + i) for i in range(5200)]
        mixed = "".join(rng.choice(pool) for _ in range(6500))
        mixed_vals = native_sliding_entropy_text(mixed, window_size=64, step=1)
        self.assertIsNotNone(mixed_vals)
        for idx in (0, len(mixed_vals) // 2, len(mixed_vals) - 1):
            win = mixed[idx:idx + 64]
            counts = {}
            for ch in win:
                counts[ch] = counts.get(ch, 0) + 1
            exact_h = -sum((c / 64.0) * math.log2(c / 64.0) for c in counts.values())
            self.assertAlmostEqual(mixed_vals[idx], exact_h, delta=1e-9)

        # window_size > 2048 must return None from C layer and degrade cleanly via Python fallback
        big_text = ("ABCD" * 1100)[:4400]
        self.assertIsNone(native_sliding_entropy_text(big_text, window_size=3000, step=100))
        fallback_vals = sliding_window_entropy(big_text, window_size=3000, step=100)
        self.assertGreater(len(fallback_vals), 0)

    def test_pure_python_fallback_resilience(self):
        rng = random.Random(101)
        cipher = [rng.randint(0, 28) for _ in range(40)]
        key = [rng.randint(0, 28) for _ in range(600)]
        res_native = scan_keystream(cipher, key, mode="sub", f_skip=False, top_k=5)
        old_n = os.environ.get("TRITHEMIUS_NO_NATIVE")
        old_m = os.environ.get("TRITHEMIUS_NO_METAL")
        try:
            os.environ["TRITHEMIUS_NO_NATIVE"] = "1"
            os.environ["TRITHEMIUS_NO_METAL"] = "1"
            res_py = scan_keystream(cipher, key, mode="sub", f_skip=False, top_k=5)
        finally:
            if old_n is None:
                os.environ.pop("TRITHEMIUS_NO_NATIVE", None)
            else:
                os.environ["TRITHEMIUS_NO_NATIVE"] = old_n
            if old_m is None:
                os.environ.pop("TRITHEMIUS_NO_METAL", None)
            else:
                os.environ["TRITHEMIUS_NO_METAL"] = old_m

        self.assertEqual([c["offset"] for c in res_native], [c["offset"] for c in res_py])
        for cn, cp in zip(res_native, res_py):
            self.assertAlmostEqual(cn["score"], cp["score"], delta=1e-4)

    def test_high_recall_and_bonferroni_false_positive_control(self):
        rng = random.Random(2026)
        # 100,000 random offsets on uniform random Z29 text -> 0 CONFIRMED false positives
        cipher = [rng.randint(0, 28) for _ in range(120)]
        key = [rng.randint(0, 28) for _ in range(100120)]
        cands = scan_keystream(cipher, key, mode="sub", f_skip=False, top_k=10, stage1_k=200)
        self.assertEqual(len(cands), 10)
        confirmed = [c for c in cands if c["verdict"] == "CONFIRMED"]
        self.assertEqual(len(confirmed), 0)
        self.assertEqual(cands[0]["trials_N"], 100001)

    def test_ledger_dedup_parameter_separation_and_batch_persistence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_ledger.sqlite3")
            cands = [{
                "candidate_id": "cand_001",
                "offset": 42,
                "mode": "sub",
                "f_skip": False,
                "score": -2.95,
                "passed": True,
                "plaintext_preview": "DIVINITY",
                "cipher_params": {
                    "family": "running_key",
                    "mode": "sub",
                    "key_or_offset": 42,
                    "f_skip": False,
                    "interrupt_mask": None,
                    "alphabet_shift": 0,
                    "source_file": "blake.txt",
                },
            }]
            inserted = record_sweep_summary_and_candidates(
                page="56",
                sweep_meta={"cipher_family": "running_key", "trials_N": 50000, "seed": 3301, "runtime_ms": 12.5},
                candidates=cands,
                db_path=db_path,
            )
            self.assertEqual(inserted, 1)

            # Exact match must be detected
            self.assertTrue(has_been_tried("56", "running_key", db_path=db_path, parameters=cands[0]["cipher_params"]))
            # Changing f_skip, interrupt_mask, mode, or alphabet_shift must NOT collide
            for diff in (
                {"f_skip": True},
                {"interrupt_mask": [3, 7]},
                {"mode": "beaufort"},
                {"alphabet_shift": 1},
            ):
                variant = dict(cands[0]["cipher_params"], **diff)
                self.assertFalse(has_been_tried("56", "running_key", db_path=db_path, parameters=variant))

            fp1 = compute_canonical_fingerprint("56", "running_key", "sub", 42, f_skip=False)
            fp2 = compute_canonical_fingerprint("56", "running_key", "sub", 42, f_skip=True)
            self.assertNotEqual(fp1, fp2)

    def test_interrupter_edge_cases_and_cancellation(self):
        cfg = InterrupterConfig(interrupt_indices={0}, reset_on_interrupt=True)
        # Empty and single-rune inputs
        k_empty, s_empty = solve_interrupter_bigram_exact([], m=3, config=cfg)
        self.assertEqual(len(k_empty), 3)
        self.assertEqual(s_empty, -999.0)
        k_one, _ = solve_interrupter_bigram_exact([5], m=1, config=cfg)
        self.assertEqual(len(k_one), 1)
        # m == 1 and final-column resets
        k_m1, _ = solve_interrupter_bigram_exact([0, 5, 10, 0, 15], m=1, config=cfg)
        self.assertEqual(len(k_m1), 1)
        k_m4, _ = solve_interrupter_bigram_exact([1, 2, 3, 0, 4, 5, 6, 0], m=4, config=cfg)
        self.assertEqual(len(k_m4), 4)

        # Pre-set cancel_event stops scan_keystream cleanly
        ev = threading.Event()
        ev.set()
        res = scan_keystream([1, 2, 3, 4], [5] * 200, cancel_event=ev)
        self.assertEqual(res, [])

    def test_cli_cold_start_and_cwd_tmp(self):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script_path = os.path.join(base_dir, "trithemius.py")
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, script_path, "status", "--json"],
            cwd="/tmp",
            capture_output=True,
            text=True,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIn("profile_desc", payload)
        self.assertIn("corpus_files", payload)
        # Generous CI guard while validating no chromadb/heavy-ML startup bloat
        self.assertLess(dt_ms, 150.0, f"CLI cold-start regressed: {dt_ms:.1f} ms")

    def test_tested_key_set_wire_format_and_edge_values(self):
        # Empty set
        empty_arr = array.array("Q")
        blob_empty = TestedKeySet.encode_blob(empty_arr)
        self.assertEqual(blob_empty[0], 1)
        self.assertEqual(list(TestedKeySet.decode_blob(blob_empty)), [])

        # Single element & boundary uint64 values
        vals = [0, 1, (1 << 63) - 1, (1 << 64) - 1]
        arr = array.array("Q", vals)
        blob = TestedKeySet.encode_blob(arr)
        decoded = TestedKeySet.decode_blob(blob)
        self.assertEqual(list(decoded), vals)

        # Reject unknown version
        with self.assertRaises(ValueError):
            TestedKeySet.decode_blob(b"\x99" + blob[1:])

    def test_tested_key_set_compression_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "keyset.sqlite3")
            batch = [
                {"mode": "sub", "key_or_offset": f"KEY_{i}", "f_skip": False, "alphabet_shift": 0}
                for i in range(50000)
            ]
            # Add an in-batch duplicate
            batch.append(dict(batch[0]))
            untested, hashes = TestedKeySet.filter_untested("56", "vigenere", batch, db_path=db_path)
            self.assertEqual(len(untested), 50000)
            self.assertEqual(len(hashes), 50000)

            ks = TestedKeySet.load("56", "vigenere", db_path=db_path)
            added = ks.add_and_save(hashes, db_path=db_path)
            self.assertEqual(added, 50000)
            self.assertEqual(len(ks), 50000)

            # Verify transposed zlib BLOB strictly beats raw 50,000 * 8 bytes and naive zlib
            conn = sqlite3.connect(db_path)
            blob = conn.execute("SELECT hashes_zlib FROM tested_key_chunks").fetchone()[0]
            conn.close()
            raw_bytes = ks._arr.tobytes()
            naive_zlib = zlib.compress(raw_bytes, level=6)
            self.assertLess(len(blob), len(raw_bytes))
            self.assertLess(len(blob), len(naive_zlib))

            # Filtering the same 50,000 keys must skip all of them
            untested2, _ = TestedKeySet.filter_untested("56", "vigenere", batch[:1000], db_path=db_path)
            self.assertEqual(untested2, [])

            # Variants differing in f_skip, mode, or alphabet_shift must NOT be skipped
            variants = [
                {"mode": "sub", "key_or_offset": "KEY_0", "f_skip": True, "alphabet_shift": 0},
                {"mode": "beaufort", "key_or_offset": "KEY_0", "f_skip": False, "alphabet_shift": 0},
                {"mode": "sub", "key_or_offset": "KEY_0", "f_skip": False, "alphabet_shift": 1},
            ]
            untested_var, _ = TestedKeySet.filter_untested("56", "vigenere", variants, db_path=db_path)
            self.assertEqual(len(untested_var), 3)

    def test_tested_key_set_compaction_and_concurrency(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "compact.sqlite3")
            ks = TestedKeySet.load("56", "vigenere", db_path=db_path)
            all_hashes = set()
            for chunk_i in range(TestedKeySet.COMPACT_THRESHOLD + 2):
                chunk = [chunk_i * 1000 + j for j in range(10)]
                all_hashes.update(chunk)
                ks.add_and_save(chunk, db_path=db_path)

            conn = sqlite3.connect(db_path)
            row_cnt = conn.execute(
                "SELECT COUNT(*) FROM tested_key_chunks WHERE page='56' AND cipher_family='vigenere'"
            ).fetchone()[0]
            conn.close()
            self.assertLess(row_cnt, TestedKeySet.COMPACT_THRESHOLD)

            # Interleaved writers must not lose updates
            w1 = TestedKeySet.load("56", "vigenere", db_path=db_path)
            w2 = TestedKeySet.load("56", "vigenere", db_path=db_path)
            w1.add_and_save([900001, 900002], db_path=db_path)
            w2.add_and_save([900003, 900004], db_path=db_path)
            final = TestedKeySet.load("56", "vigenere", db_path=db_path)
            self.assertEqual(len(final), len(all_hashes) + 4)
            for h in (900001, 900002, 900003, 900004):
                self.assertTrue(final.contains(h))

    def test_huge_sweep_batch_digest_skip_and_invalidation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "sweep.sqlite3")
            ref_path = os.path.join(tmpdir, "ref.txt")
            with open(ref_path, "w", encoding="utf-8") as f:
                f.write("THE DIVINITY WITHIN MUST BE SOUGHT BY ALL PILGRIMS " * 30)

            cipher = [i % 29 for i in range(30)]
            # First run executes and records completed batch_digest
            res1 = scan_reference_file(
                cipher, ref_path, modes=["sub"], f_skips=[False], top_k=3, dedup_db_path=db_path, page_id="56"
            )
            self.assertEqual(len(res1), 3)

            # Second run with identical parameters skips in O(1) (returns empty skipped list)
            res2 = scan_reference_file(
                cipher, ref_path, modes=["sub"], f_skips=[False], top_k=3, dedup_db_path=db_path, page_id="56"
            )
            self.assertEqual(res2, [])

            # force_rerun=True bypasses the skip
            res_force = scan_reference_file(
                cipher, ref_path, modes=["sub"], f_skips=[False], top_k=3, dedup_db_path=db_path, page_id="56", force_rerun=True
            )
            self.assertEqual(len(res_force), 3)

            # Invalidation: changing mode, f_skip, scorer_version, alphabet_shift, or ciphertext triggers execution
            res_mode = scan_reference_file(
                cipher, ref_path, modes=["add"], f_skips=[False], top_k=3, dedup_db_path=db_path, page_id="56"
            )
            self.assertEqual(len(res_mode), 3)
            res_scorer = scan_reference_file(
                cipher, ref_path, modes=["sub"], f_skips=[False], top_k=3, dedup_db_path=db_path, page_id="56", scorer_version="v2"
            )
            self.assertEqual(len(res_scorer), 3)

            # Cancellation safety: cancelled sweep must NOT mark batch_digest completed
            ev = threading.Event()
            ev.set()
            scan_reference_file(
                cipher, ref_path, modes=["beaufort"], f_skips=[False], top_k=3, dedup_db_path=db_path, page_id="56", cancel_event=ev
            )
            res_after_cancel = scan_reference_file(
                cipher, ref_path, modes=["beaufort"], f_skips=[False], top_k=3, dedup_db_path=db_path, page_id="56"
            )
            self.assertEqual(len(res_after_cancel), 3)

    def test_native_score_z29_batch_rejects_short_buffer_and_invalid_rune(self):
        import ctypes
        from ciphers.native_accel import _load_native_lib, native_score_z29_batch

        self.assertEqual(native_score_z29_batch(b"", 4, 0, self.u_flat, self.b_flat), [])
        with self.assertRaises(ValueError):
            native_score_z29_batch(b"", 10, 1, self.u_flat, self.b_flat)
        with self.assertRaises(ValueError):
            native_score_z29_batch(b"\x01\x02", 0, 1, self.u_flat, self.b_flat)
        with self.assertRaises(ValueError):
            native_score_z29_batch(bytes([0, 29, 1, 2]), 4, 1, self.u_flat, self.b_flat)

        lib = _load_native_lib()
        if lib is not None:
            s_arr = (ctypes.c_uint8 * 2)(0, 1)
            u_arr = (ctypes.c_double * 29)(*self.u_flat)
            b_arr = (ctypes.c_double * 841)(*self.b_flat)
            out_arr = (ctypes.c_double * 1)()
            rc = lib.z29_score_bigram_batch(s_arr, 2, 10, 1, u_arr, b_arr, out_arr)
            self.assertEqual(rc, -2)

    def test_concurrent_native_metal_load(self):
        from concurrent.futures import ThreadPoolExecutor
        from ciphers.native_accel import _load_native_lib
        from ciphers.metal_accel import _load_metal_lib

        with ThreadPoolExecutor(max_workers=6) as pool:
            n_res = list(pool.map(lambda _: _load_native_lib(), range(6)))
            m_res = list(pool.map(lambda _: _load_metal_lib(), range(6)))
        self.assertEqual(len({id(x) for x in n_res if x is not None}), 1 if any(n_res) else 0)
        self.assertEqual(len({id(x) for x in m_res if x is not None}), 1 if any(m_res) else 0)


if __name__ == "__main__":
    unittest.main()
