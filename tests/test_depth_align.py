"""Tests for Wave 4 B2-Depth skip-tolerant cross-page depth aligner."""

from __future__ import annotations

import random
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.depth_align import align_depth_pair, scan_multi_page_depth
from ciphers.fingerprint import simulate
from ciphers.skip_beam import simulate_anti_repeat_cipher


class TestDepthAlign(unittest.TestCase):
    def test_recovers_shared_keystream_with_independent_anti_repeat_skips(self) -> None:
        pt1_str = (
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE "
            "TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH "
            "AN INSTRUCTION COMMAND YOUR OWN SELF PRIMUS LIBER WISDOM DIVINE TRUTH "
        ) * 6
        pt2_str = (
            "A KOAN DURING A LESSON THE MASTER EXPLAINED THE SACRED CODE TO HIS STUDENTS "
            "AN AMASSING OF INFORMATION IS NOT AN AMASSING OF WISDOM "
            "THE LOSS OF INNOCENCE IS THE INEVITABLE DESTINY OF MAN "
            "ALL THINGS ARE CONNECTED CIRCUMFERENCE AND CENTER ARE ONE PRIMES ARE REALITY "
        ) * 6
        pt1 = [INDEX_BY_RUNE[c] for c in latin_to_rune(pt1_str) if c in INDEX_BY_RUNE][:650]
        pt2 = [INDEX_BY_RUNE[c] for c in latin_to_rune(pt2_str) if c in INDEX_BY_RUNE][:650]

        rng = random.Random(3301)
        ks = [rng.randrange(29) for _ in range(800)]
        ct1, ptrs1 = simulate_anti_repeat_cipher(pt1, ks, p_keep=0.85, periodic=False, seed=101)
        ct2, ptrs2 = simulate_anti_repeat_cipher(pt2, ks, p_keep=0.85, periodic=False, seed=202)

        res = align_depth_pair(ct1, ct2, max_drift=8, min_span=40, n_surrogates=25, seed=3301)
        self.assertTrue(res["is_significant"])
        self.assertGreaterEqual(res["z_score"], res["z_crit"])
        self.assertGreaterEqual(res["n_aligned"], 500)

    def test_independent_otp_and_markov_null_not_significant(self) -> None:
        rng = random.Random(99)
        s1 = simulate("markov_copy_t", [0] * 140, rng=rng, doublet_prob=0.0066)
        s2 = simulate("markov_copy_t", [0] * 140, rng=rng, doublet_prob=0.0066)
        res = align_depth_pair(s1, s2, max_drift=12, min_span=40, n_surrogates=25, seed=3301)
        self.assertFalse(res["is_significant"])

        multi = scan_multi_page_depth({"p1": s1, "p2": s2}, max_drift=12, n_surrogates=20, seed=3301)
        self.assertEqual(multi["significant_count"], 0)
        self.assertEqual(multi["clusters"], [])


if __name__ == "__main__":
    unittest.main()
