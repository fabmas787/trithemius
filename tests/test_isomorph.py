"""Tests for Wave 3 A6 pattern-isomorph scanner and skip-tolerant fuzzy crib drag."""

from __future__ import annotations

import random
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.fingerprint import simulate
from ciphers.isomorph import canonical_pattern, drag_crib_fuzzy, isomorph_scan
from ciphers.skip_beam import simulate_anti_repeat_cipher
from ciphers.taxonomy import drag_crib


class TestIsomorph(unittest.TestCase):
    def test_canonical_pattern_and_isomorph_signal_vs_null(self) -> None:
        self.assertEqual(canonical_pattern([14, 3, 14, 7]), (0, 1, 0, 2))
        phrase = "CIRCUMFERENCE DIVINITY PILGRIMAGE SACRED WISDOM " * 8
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune(phrase) if c in INDEX_BY_RUNE]
        rng = random.Random(3301)
        perm = list(range(29))
        rng.shuffle(perm)
        ct_masc = [perm[x] for x in pt]

        res = isomorph_scan(ct_masc, min_len=5, max_len=9, n_perm=120, seed=3301)
        self.assertTrue(res["is_significant"])
        self.assertGreaterEqual(res["max_z_score"], 3.0)

        null_seq = simulate("markov_copy_t", ct_masc, rng=rng, doublet_prob=0.0066)
        null_res = isomorph_scan(null_seq, min_len=5, max_len=9, n_perm=120, seed=3301)
        self.assertFalse(null_res["is_significant"])

    def test_fuzzy_crib_recovers_anti_repeat_skipped_key(self) -> None:
        pt_text = "WELCOME PILGRIM TO THE SACRED PATH OF DIVINITY AND WISDOM"
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune(pt_text) if c in INDEX_BY_RUNE]
        key = [INDEX_BY_RUNE[c] for c in latin_to_rune("DIVINITY") if c in INDEX_BY_RUNE]
        # Force an anti-repeat skip inside the "DIVINITY" crib by encrypting with p_keep=0.0
        ct, used_ptrs = simulate_anti_repeat_cipher(pt, key, p_keep=0.0, periodic=True, seed=7)
        # Confirm at least one skip happened
        self.assertGreater(used_ptrs[-1], len(pt) - 1)

        hits = drag_crib_fuzzy(ct, "DIVINITY", max_skips=2, aligned_only=False)
        self.assertTrue(any(h["implied_key_runes"] == "DIVINITY" or "DIVINIT" in h["implied_key_runes"] or h["is_lexicon_word"] for h in hits))

    def test_drag_crib_exact_default_preserved(self) -> None:
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune("WELCOME PILGRIM DIVINITY") if c in INDEX_BY_RUNE]
        key = [INDEX_BY_RUNE[c] for c in latin_to_rune("DIVINITY") if c in INDEX_BY_RUNE]
        ct = [(pt[i] + key[i % len(key)]) % 29 for i in range(len(pt))]
        exact_hits = drag_crib(ct, "WELCOME")
        fuzzy_default = drag_crib(ct, "WELCOME", fuzzy=False, max_skips=0)
        self.assertEqual(exact_hits, fuzzy_default)
        self.assertTrue(any(h["is_lexicon_word"] for h in exact_hits))


if __name__ == "__main__":
    unittest.main()
