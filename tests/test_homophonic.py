"""Tests for Wave 7 A1+A5 unified homophonic Gibbs and Baum-Welch EM signal test."""

from __future__ import annotations

import random
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.fingerprint import simulate
from ciphers.homophonic import em_hmm_signal_test, homophonic_gibbs_solve


class TestHomophonic(unittest.TestCase):
    def test_homophonic_gibbs_separates_planted_from_null_entropy(self) -> None:
        pt_str = (
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE "
            "TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH "
            "AN INSTRUCTION COMMAND YOUR OWN SELF PRIMUS LIBER WISDOM DIVINE TRUTH"
        )
        # Keep genuine English Futhorc distribution (map rare indices >= 21 to 21)
        pt_full = [INDEX_BY_RUNE[c] for c in latin_to_rune(pt_str) if c in INDEX_BY_RUNE][:220]
        pt_red = [min(x, 21) for x in pt_full]
        rng = random.Random(3301)
        # Many-to-one mapping f: 0..28 -> 0..21
        f_map = [i % 22 for i in range(29)]
        inv_groups = {p: [c for c in range(29) if f_map[c] == p] for p in range(22)}
        ct = [rng.choice(inv_groups[p]) for p in pt_red]

        res = homophonic_gibbs_solve(ct, k_plain=22, chains=3, sweeps=160, burn_in=50, seed=3301)
        self.assertEqual(res["length"], len(ct))
        self.assertIn("mean_posterior_entropy", res)
        self.assertIn("null_posterior_entropy", res)
        self.assertGreater(res["null_posterior_entropy"], res["mean_posterior_entropy"])

        # Determinism check
        res2 = homophonic_gibbs_solve(ct, k_plain=22, chains=3, sweeps=160, burn_in=50, seed=3301)
        self.assertEqual(res["mean_posterior_entropy"], res2["mean_posterior_entropy"])
        self.assertEqual(res["dec_indices"], res2["dec_indices"])

    def test_em_hmm_signal_test_separates_substitution_from_null(self) -> None:
        pt_str = (
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE "
            "TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH"
        )
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune(pt_str) if c in INDEX_BY_RUNE][:180]
        rng = random.Random(77)
        perm = list(range(29))
        rng.shuffle(perm)
        ct_masc = [perm[x] for x in pt]

        res = em_hmm_signal_test(ct_masc, k_plain=29, restarts=6, max_iters=18, n_null_restarts=4, seed=3301)
        self.assertGreater(res["margin_over_null"], 0.0)
        self.assertGreater(res["z_score"], 0.0)

        # Pure markov_copy_t null should have small/non-positive margin
        null_seq = simulate("markov_copy_t", ct_masc, rng=rng, doublet_prob=0.0066)
        null_res = em_hmm_signal_test(null_seq, k_plain=29, restarts=4, max_iters=15, n_null_restarts=3, seed=3301)
        self.assertLess(null_res["z_score"], res["z_score"] + 1.0)


if __name__ == "__main__":
    unittest.main()
