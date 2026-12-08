"""
Differential parity, edge-case, cancellation, and fallback resilience tests
for the Tier-2C Rust search & N-gram LM extension (`trithemius_rs`).
"""

from __future__ import annotations

import os
import random
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.rust_accel import (
    is_rust_available,
    rust_decode_skip_beam,
    rust_solve_masc_beam,
    rust_viterbi_f_skip,
)
from ciphers.skip_beam import decode_skip_aware_beam, simulate_anti_repeat_cipher
from ciphers.spectral_masc import (
    _train_sparse_lm,
    build_high_order_z29_lm,
    solve_masc_beam_search,
)
from ciphers.taxonomy import (
    RUNIC_BIGRAM_LOGP,
    RUNIC_UNIGRAM_LOGP,
    viterbi_f_skip_decode,
)


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


class TestRustAccel(unittest.TestCase):
    def test_rust_extension_loaded_by_default(self) -> None:
        if os.environ.get("TRITHEMIUS_NO_RUST", "") in ("1", "true", "TRUE"):
            self.assertFalse(is_rust_available())
        else:
            self.assertTrue(is_rust_available())

    def test_ngram_lm_differential_parity_orders_2_to_6(self) -> None:
        if not is_rust_available():
            self.skipTest("trithemius_rs disabled or unavailable")

        probe_seqs = [
            _to_indices("WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS"),
            _to_indices("THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED"),
            [0, 1, 2, 0, 28, 14, 0],
        ]
        for order in (2, 3, 4, 5, 6):
            lm_rs = _train_sparse_lm(order=order, bias_texts=None, alpha=0.4, allow_rust=True)
            lm_py = _train_sparse_lm(order=order, bias_texts=None, alpha=0.4, allow_rust=False)
            self.assertIsNotNone(lm_rs._rust_lm)
            self.assertIsNone(lm_py._rust_lm)

            for i in range(29):
                self.assertAlmostEqual(lm_rs.unigram_logp[i], lm_py.unigram_logp[i], delta=1e-9)

            for seq in probe_seqs:
                self.assertAlmostEqual(
                    lm_rs.score_sequence(seq),
                    lm_py.score_sequence(seq),
                    delta=1e-9,
                    msg=f"Mismatch at order={order}",
                )
                for idx in range(len(seq)):
                    ctx = tuple(seq[max(0, idx - (order - 1)) : idx])
                    self.assertAlmostEqual(
                        lm_rs.step_logp(ctx, seq[idx]),
                        lm_py.step_logp(ctx, seq[idx]),
                        delta=1e-9,
                    )

            # Empty sequence edge case
            self.assertEqual(lm_rs.score_sequence([]), -999.0)

    def test_viterbi_f_skip_differential_parity(self) -> None:
        if not is_rust_available():
            self.skipTest("trithemius_rs disabled or unavailable")

        rng = random.Random(3301)
        # Edge cases: empty, length 1, all-Fehu, zero-Fehu, random mixed
        cases = [
            ([], [1, 2, 3]),
            ([5], []),
            ([0], [7]),
            ([0, 0, 0, 0, 0], [3, 11]),
            ([1, 2, 3, 4, 5, 6, 7, 8], [5, 13, 21]),
        ]
        for period in (1, 3, 7, 13):
            key = [rng.randrange(29) for _ in range(period)]
            ct = [0 if rng.random() < 0.2 else rng.randrange(29) for _ in range(90)]
            cases.append((ct, key))

        for ct, key in cases:
            dec_rs, skips_rs, sc_rs = viterbi_f_skip_decode(ct, key)
            with patch.dict(os.environ, {"TRITHEMIUS_NO_RUST": "1"}):
                dec_py, skips_py, sc_py = viterbi_f_skip_decode(ct, key)
            self.assertEqual(dec_rs, dec_py)
            self.assertEqual(skips_rs, skips_py)
            self.assertAlmostEqual(sc_rs, sc_py, delta=1e-4)

    def test_skip_aware_beam_differential_parity_and_cancel(self) -> None:
        if not is_rust_available():
            self.skipTest("trithemius_rs disabled or unavailable")

        pt = _to_indices(
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE "
            "FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK"
        )
        key = _to_indices("DIVINITY")
        for mode in ("sub", "add", "beaufort"):
            ct, _ = simulate_anti_repeat_cipher(pt, key, p_keep=0.18, mode=mode, seed=101)
            for skip_model in ("strict_rejection", "unconstrained"):
                for lm_order in (1, 2, 3):
                    res_rs = decode_skip_aware_beam(
                        ct, key, beam_width=96, max_skip=4, lm_order=lm_order, mode=mode, skip_model=skip_model
                    )
                    with patch.dict(os.environ, {"TRITHEMIUS_NO_RUST": "1"}):
                        res_py = decode_skip_aware_beam(
                            ct, key, beam_width=96, max_skip=4, lm_order=lm_order, mode=mode, skip_model=skip_model
                        )
                    self.assertEqual(res_rs["dec_indices"], res_py["dec_indices"])
                    self.assertEqual(res_rs["skip_trace"], res_py["skip_trace"])
                    self.assertEqual(res_rs["total_skips"], res_py["total_skips"])
                    self.assertAlmostEqual(res_rs["score"], res_py["score"], delta=1e-4)

        # Non-periodic & edge cases
        res_np_rs = decode_skip_aware_beam(ct[:20], key * 4, beam_width=32, max_skip=2, periodic=False)
        with patch.dict(os.environ, {"TRITHEMIUS_NO_RUST": "1"}):
            res_np_py = decode_skip_aware_beam(ct[:20], key * 4, beam_width=32, max_skip=2, periodic=False)
        self.assertEqual(res_np_rs["dec_indices"], res_np_py["dec_indices"])

        # Pre-set cancel event
        cancel = threading.Event()
        cancel.set()
        aborted = decode_skip_aware_beam(ct, key, cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])

    def test_masc_beam_search_parity_recovery_and_cancel(self) -> None:
        if not is_rust_available():
            self.skipTest("trithemius_rs disabled or unavailable")

        pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE "
            "FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK OR THE MESSAGE "
            "CONTAINED WITHIN EITHER THE WORDS OR THEIR NUMBERS FOR ALL IS SACRED SOME WISDOM"
        )
        perm = list(range(29))
        random.Random(73).shuffle(perm)
        ct = [perm[p] for p in pt]

        lm5_rs = build_high_order_z29_lm(order=5, cache_dir=None)
        res_rs = solve_masc_beam_search(ct, lm=lm5_rs, beam_width=160, polish_with_sa=False, seed=73)
        with patch.dict(os.environ, {"TRITHEMIUS_NO_RUST": "1"}):
            lm5_py = build_high_order_z29_lm(order=5, cache_dir=None)
            res_py = solve_masc_beam_search(ct, lm=lm5_py, beam_width=160, polish_with_sa=False, seed=73)

        self.assertEqual(res_rs["dec_indices"], res_py["dec_indices"])
        self.assertEqual(res_rs["mapping"], res_py["mapping"])
        self.assertAlmostEqual(res_rs["lm_score"], res_py["lm_score"], delta=1e-4)
        self.assertAlmostEqual(res_rs["score"], res_py["score"], delta=1e-4)

        cancel = threading.Event()
        cancel.set()
        aborted = solve_masc_beam_search(ct, lm=lm5_rs, cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])

    def test_no_rust_and_no_numpy_isolated_subprocess_fallback(self) -> None:
        script = """
import os, sys
os.environ["TRITHEMIUS_NO_RUST"] = "1"
sys.modules["numpy"] = None
from ciphers.rust_accel import is_rust_available
assert not is_rust_available()
from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.spectral_masc import build_high_order_z29_lm, solve_masc_beam_search
from ciphers.skip_beam import decode_skip_aware_beam
from ciphers.taxonomy import viterbi_f_skip_decode
pt = [INDEX_BY_RUNE[c] for c in latin_to_rune("WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS") if c in INDEX_BY_RUNE]
lm = build_high_order_z29_lm(order=4, cache_dir=None)
r1 = solve_masc_beam_search(pt, lm=lm, beam_width=8, polish_with_sa=False)
r2 = decode_skip_aware_beam(pt, [1, 2, 3], beam_width=8, max_skip=2)
r3 = viterbi_f_skip_decode(pt, [1, 2, 3])
assert len(r1["dec_indices"]) == len(pt)
assert len(r2["dec_indices"]) == len(pt)
assert len(r3[0]) == len(pt)
"""
        env = dict(os.environ)
        env["TRITHEMIUS_NO_RUST"] = "1"
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
