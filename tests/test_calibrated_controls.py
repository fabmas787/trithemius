import random
import unittest

from ciphers.fingerprint import (
    EMPIRICAL_UNSOLVED_LP,
    boundary_preserving_word_shuffle,
    doublet_rate,
    simulate,
)
from ciphers.oracle_eval import (
    calibrated_control_gap,
    split_half_table_generalization_gap,
)


class TestCalibratedControls(unittest.TestCase):
    def test_simulate_markov_copy_t_suppresses_doublets(self):
        rng = random.Random(3301)
        pt = [i % 29 for i in range(4000)]
        out = simulate("markov_copy_t", pt, rng=rng)
        self.assertEqual(len(out), len(pt))
        self.assertTrue(all(0 <= x < 29 for x in out))
        dr = doublet_rate(out)
        # Calibrated to EMPIRICAL_UNSOLVED_LP (~0.00664), well below 1/29 (~0.0345)
        self.assertLess(dr, 0.015)
        self.assertAlmostEqual(dr, EMPIRICAL_UNSOLVED_LP["doublet_rate"], delta=0.008)

    def test_simulate_edge_coupled_pseudotext_interior_no_doublets(self):
        rng = random.Random(3301)
        word_lengths = [3, 4, 5, 2, 6, 4, 3, 5] * 20
        pt = [0] * sum(word_lengths)
        out = simulate("edge_coupled_pseudotext", pt, rng=rng, word_lengths=word_lengths)
        self.assertEqual(len(out), len(pt))
        # Interior runes within each word must satisfy r_j != r_{j-1}
        pos = 0
        for wl in word_lengths:
            w = out[pos : pos + wl]
            for a, b in zip(w, w[1:]):
                self.assertNotEqual(a, b)
            pos += wl

    def test_boundary_preserving_word_shuffle_preserves_endpoints(self):
        rng = random.Random(3301)
        words = [
            [1, 2, 3],
            [1, 5, 3],
            [1, 9, 3],
            [4, 7, 8],
            [4, 2, 8],
            [10, 11, 12],  # singleton
        ]
        shuffled, diag = boundary_preserving_word_shuffle(words, rng=rng)
        self.assertEqual(len(shuffled), len(words))
        for orig, shuf in zip(words, shuffled):
            self.assertEqual(orig[0], shuf[0])
            self.assertEqual(orig[-1], shuf[-1])
        self.assertIn("moved_fraction", diag)
        self.assertIn("singleton_fraction", diag)
        self.assertIn("low_mobility_warning", diag)
        self.assertAlmostEqual(diag["singleton_fraction"], 1.0 / 6.0, places=5)
        self.assertFalse(diag["low_mobility_warning"])

    def test_boundary_preserving_word_shuffle_low_mobility_warning(self):
        rng = random.Random(3301)
        # All distinct (first, last) pairs -> 100% singletons
        words = [[i, (i + 1) % 29, (i + 2) % 29] for i in range(10)]
        shuffled, diag = boundary_preserving_word_shuffle(words, rng=rng)
        self.assertEqual(shuffled, words)
        self.assertEqual(diag["moved_fraction"], 0.0)
        self.assertEqual(diag["singleton_fraction"], 1.0)
        self.assertTrue(diag["low_mobility_warning"])

    def test_calibrated_control_gap_keys_and_discrimination(self):
        # Structured target with alternating word-order signal
        target = ([1, 4, 7, 10] + [1, 5, 9, 10]) * 15

        def toy_solver(seq, budget):
            # Rewards alternating [1, 4, 7, 10] followed by [1, 5, 9, 10]
            if len(seq) < 8:
                return 0.0
            hits = sum(
                1
                for i in range(len(seq) - 7)
                if seq[i : i + 8] == [1, 4, 7, 10, 1, 5, 9, 10]
            )
            return hits / (len(seq) - 7)

        res = calibrated_control_gap(target, toy_solver, budget=50, seed=3301)
        for key in (
            "target_vs_shuffle_gap",
            "boundary_retention_ratio",
            "exceeds_nonlanguage_ceiling",
            "singleton_warning",
        ):
            self.assertIn(key, res)
        self.assertTrue(res["exceeds_nonlanguage_ceiling"])
        self.assertGreater(res["target_vs_shuffle_gap"], 0.05)

    def test_split_half_table_generalization_gap(self):
        # Repeating structured pattern generalizes from Half 1 to Half 2
        pattern = [1, 4, 7, 10, 13, 16, 19, 22, 25, 28]
        indices = pattern * 12  # 120 tokens
        word_bounds = [(i, i + 5) for i in range(0, len(indices), 5)]
        res = split_half_table_generalization_gap(
            indices, word_bounds=word_bounds, alpha=0.5, seed=3301
        )
        self.assertIn("target_gain", res)
        self.assertIn("max_control_gain", res)
        self.assertIn("generalization_gap", res)
        self.assertGreater(res["generalization_gap"], 0.0)


if __name__ == "__main__":
    unittest.main()
