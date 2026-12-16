"""Tests for Wave 2 A8+ free structural falsifiers and dynamic permutation simulators."""

from __future__ import annotations

import random
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, RUNE_TABLE, latin_to_rune
from ciphers.falsify import (
    absent_symbol_depletion_test,
    compare_dynamic_fingerprints,
    decrypt_chaocipher29,
    decrypt_isotopic_quasigroup,
    playfair_parity_test,
    quasigroup_doublet_slot_test,
    run_free_falsification_suite,
    simulate_chaocipher29,
    simulate_isotopic_quasigroup,
)
from ciphers.fingerprint import simulate


class TestFalsify(unittest.TestCase):
    def test_playfair_parity_detects_digraph_boundary_only_doublets(self) -> None:
        rng = random.Random(3301)
        # Synthetic stream where doublets ONLY occur at odd-start boundaries (i % 2 == 1)
        seq = []
        for k in range(180):
            a = seq[-1] if (k > 0 and k % 6 == 0) else rng.randrange(29)
            b = (a + 1 + rng.randrange(28)) % 29
            seq.extend([a, b])

        res = playfair_parity_test(seq, reset_modes=("stream",), n_perm=100, seed=42)
        self.assertTrue(res["playfair_compatible"])
        self.assertEqual(res["modes"]["stream"]["even_start_doublets"], 0)
        self.assertEqual(res["verdict"], "compatible_parity_asymmetry")

        # Anti-doublet Markov null should NOT look Playfair-compatible
        null_seq = simulate("markov_copy_t", seq, rng=rng, doublet_prob=0.04)
        null_res = playfair_parity_test(null_seq, reset_modes=("stream",), n_perm=100, seed=42)
        self.assertNotEqual(null_res["verdict"], "compatible_parity_asymmetry")

    def test_absent_symbol_depletion_excludes_smaller_grids(self) -> None:
        rng = random.Random(7)
        # 27-symbol Trifid-like stream (2 symbols absent)
        seq_27 = [rng.randrange(27) for _ in range(300)]
        res_27 = absent_symbol_depletion_test(seq_27)
        self.assertEqual(res_27["active_symbols"], 27)
        self.assertFalse(res_27["hypotheses"]["grid_25"]["compatible"])
        self.assertTrue(res_27["hypotheses"]["grid_27"]["compatible"])

        # Full 29-symbol stream excludes grid_27 and grid_25
        seq_29 = list(range(29)) * 8
        res_29 = absent_symbol_depletion_test(seq_29)
        self.assertFalse(res_29["hypotheses"]["grid_27"]["compatible"])
        self.assertTrue(res_29["hypotheses"]["grid_30"]["compatible"])

    def test_quasigroup_doublet_slot_compatibility_and_exclusion(self) -> None:
        # Construct rune prose with known doublets inside multi-letter words (compatible with e=14 'X')
        # Ensure zero doublets on 1-rune words
        words = ["ᚹᛖᛚᚳᚩᛗᛖ", "ᚹᛖᛚᚳᚩᛗᛖ", "ᛋᚪᚳᚱᛖᛞ", "ᛏᚱᚢᚦ"] * 25
        # Inject doublets inside 6-rune words at internal position 2
        modified = []
        for idx, w in enumerate(words):
            chars = list(w)
            if idx % 10 == 0 and len(chars) >= 4:
                chars[2] = chars[1]
            modified.append("".join(chars))
        text = "•".join(modified)
        res = quasigroup_doublet_slot_test(text)
        self.assertGreater(res["observed_doublets"], 0)
        self.assertEqual(res["singleton_doublets"], 0)

        # Now inject a doublet at a 1-rune word: excludes all rare runes not in {A, I, O, ING}
        bad_text = "ᚠ•ᚠ•ᚹᛖᛚᚳᚩᛗᛖ•" + text
        res_bad = quasigroup_doublet_slot_test(bad_text)
        x_entry = [r for r in res_bad["per_rune_compatibility"] if r["rune_index"] == 14]
        if x_entry:
            self.assertGreater(x_entry[0]["hard_violations"], 0)

    def test_chaocipher_and_isotopic_quasigroup_roundtrip(self) -> None:
        rng = random.Random(1234)
        left = list(range(29))
        right = list(range(29))
        rng.shuffle(left)
        rng.shuffle(right)
        pt = [rng.randrange(29) for _ in range(120)]

        ct_chao = simulate_chaocipher29(pt, left, right)
        self.assertEqual(decrypt_chaocipher29(ct_chao, left, right), pt)

        alpha = list(range(29))
        beta = list(range(29))
        sigma = list(range(29))
        rng.shuffle(alpha)
        rng.shuffle(beta)
        rng.shuffle(sigma)
        ct_iso = simulate_isotopic_quasigroup(pt, alpha, beta, sigma, iv=5)
        self.assertEqual(decrypt_isotopic_quasigroup(ct_iso, alpha, beta, sigma, iv=5), pt)

    def test_suite_and_dynamic_fingerprints(self) -> None:
        raw = "•".join([latin_to_rune("WELCOME PILGRIMS TO THE SACRED PATH")] * 6)
        suite = run_free_falsification_suite(raw, seed=3301)
        self.assertIn("playfair_parity", suite)
        self.assertIn("absent_symbols", suite)
        self.assertIn("quasigroup_slots", suite)
        self.assertIn("dynamic_fingerprints", suite)
        fp = compare_dynamic_fingerprints([INDEX_BY_RUNE[c] for c in raw if c in INDEX_BY_RUNE], n_trials=4, seed=3301)
        self.assertIn("quasigroup_loop", fp["families"])


if __name__ == "__main__":
    unittest.main()
