"""Unit tests for Wave 3 nist_f29 (pure-Python igamc/Acklam, F29 rank binomial, AR(1) blue-noise calibration, Parisel & Timm-Schinner)."""

from __future__ import annotations

import math
import random
import threading
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.nist_f29 import (
    exact_binomial_pvalue,
    f29_matrix_rank_exact_binomial,
    f29_spectral_blue_noise_test,
    igamc,
    nist_binary_overlay_suite,
    norm_ppf,
    second_level_uniformity_suite,
    voynich_positional_entropy_diagnostics,
)
from ciphers.skip_beam import simulate_anti_repeat_cipher


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


class TestNistF29(unittest.TestCase):
    def test_pure_python_stat_primitives_and_nist_length_guards(self) -> None:
        # igamc(1, x) = exp(-x)
        self.assertAlmostEqual(igamc(1.0, 2.5), math.exp(-2.5), places=10)
        # Acklam normal ppf round-trip checks
        self.assertAlmostEqual(norm_ppf(0.5), 0.0, places=8)
        self.assertAlmostEqual(norm_ppf(0.975), 1.9599639845, places=6)
        self.assertAlmostEqual(exact_binomial_pvalue(5, 10, 0.5), 1.0, places=8)

        # Short byte payload triggers min-bit guards without crashing
        short = nist_binary_overlay_suite(b"AB" * 80)  # 1,280 bits (< 38,912)
        self.assertEqual(short["tests"]["monobit"]["status"], "OK")
        self.assertEqual(short["tests"]["binary_matrix_rank"]["status"], "INSUFFICIENT_BITS")

        # 5KB PRNG payload passes 32x32 matrix rank + DFT
        rng = random.Random(3301)
        payload = bytes(rng.randrange(256) for _ in range(5200))  # 41,600 bits >= 38,912
        full = nist_binary_overlay_suite(payload)
        self.assertEqual(full["tests"]["binary_matrix_rank"]["status"], "OK")
        self.assertEqual(full["tests"]["spectral_dft"]["status"], "OK")
        self.assertGreater(full["tests"]["binary_matrix_rank"]["p_value"], 0.01)

    def test_f29_matrix_rank_exact_binomial_and_blue_noise_fpr_calibration(self) -> None:
        # 1. Exact P_full(4, 29) ~= 0.96433 check
        rng = random.Random(77)
        uniform_runes = [rng.randrange(29) for _ in range(1600)]  # 100 4x4 matrices
        rank_ok = f29_matrix_rank_exact_binomial(uniform_runes, dim=4)
        self.assertAlmostEqual(rank_ok["expected_p_full"], 0.964332, places=5)
        self.assertGreater(rank_ok["p_value"], 0.01)

        # Singular low-rank planted blocks fail exact binomial test strongly
        singular_runes = []
        for _ in range(100):
            r = [rng.randrange(29) for _ in range(4)]
            # Row 3 = (row 0 + row 1) mod 29 -> guaranteed rank <= 3
            row2 = [(r[j] + 1) % 29 for j in range(4)]
            row3 = [(r[j] + row2[j]) % 29 for j in range(4)]
            singular_runes.extend(r + row2 + [rng.randrange(29) for _ in range(4)] + row3)
        rank_bad = f29_matrix_rank_exact_binomial(singular_runes, dim=4)
        self.assertEqual(rank_bad["n_full_rank"], 0)
        self.assertLess(rank_bad["p_value"], 1e-6)

        # 2. Synthetic LP2 anti-repeat blue-noise FPR test: calibrated to ~0.05 (<= 0.075 across 40 draws)
        false_pos = 0
        n_trials = 40
        for trial in range(n_trials):
            prng = random.Random(1000 + trial)
            pt = [prng.randrange(29) for _ in range(360)]
            key = [prng.randrange(29) for _ in range(380)]
            ct, _ = simulate_anti_repeat_cipher(pt, key, p_keep=0.18, periodic=False, seed=2000 + trial)
            res = f29_spectral_blue_noise_test(ct, n_perm=150, seed=3000 + trial)
            self.assertLess(res["rho_1"], 0.0)  # Verified blue-noise regime
            if res["p_value"] < 0.05:
                false_pos += 1
        self.assertLessEqual(false_pos / n_trials, 0.075)

        cancel = threading.Event()
        cancel.set()
        aborted = f29_spectral_blue_noise_test(uniform_runes, cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])

    def test_second_level_uniformity_and_voynich_parisel_disjoint(self) -> None:
        uni_p = [(i + 0.5) / 20.0 for i in range(20)]
        sec_ok = second_level_uniformity_suite(uni_p, page_lengths=[200] * 20, mid_p=True)
        self.assertGreater(sec_ok["p_value_T"], 0.50)

        skew_p = [0.001] * 20
        sec_skew = second_level_uniformity_suite(skew_p, page_lengths=[200] * 20)
        self.assertLess(sec_skew["fisher_p"], 1e-8)
        self.assertGreater(sec_skew["stouffer_z"], 8.0)

        # English words of len >= 3 have structured initial/medial/final positions (Parisel p <= 0.05)
        prose = (
            "WELCOME PILGRIM GREAT JOURNEY TOWARD THINGS NOTHING EXCEPT KNOWLEDGE TRUTH EXPERIENCE DEATH "
            "CHANGE MESSAGE CONTAINED WITHIN EITHER WORDS NUMBERS SACRED WISDOM PRIMES TOTIENT FUNCTION "
            "SHOULD PARED SIMPLEST STATE FINDING WAYS SEEKING LIGHT DIVINITY CIRCUMFERENCE"
        )
        words = [_to_indices(w) for w in prose.split()]
        diag = voynich_positional_entropy_diagnostics([words, words], seed=3301, n_perm=60)
        self.assertFalse(diag["h3_sample_reliable"])  # N < 29^3
        self.assertLessEqual(diag["parisel_p_value"], 0.05)
        self.assertGreaterEqual(diag["timm_schinner_self_citation_rate"], 0.0)

    def test_f29_matrix_rank_exact_binomial_rejects_invalid_dim(self) -> None:
        from ciphers.nist_f29 import f29_matrix_rank_exact_binomial

        for bad_dim in (0, -1, True, 2.5):
            with self.assertRaises(ValueError):
                f29_matrix_rank_exact_binomial([0] * 100, dim=bad_dim)


if __name__ == "__main__":
    unittest.main()
