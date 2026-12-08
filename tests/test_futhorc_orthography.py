"""
Tests for Futhorc dual-reading orthography (rune ᛡ = IA / IO) handling.

The Gematria Primus rune ᛡ (index 27, prime 107) has two canonical Latin
readings: `IA` (primary, used by decode_runes) and `IO` (used by the Liber
Primus wiki/community for -TION/-SION style endings). The manuscript itself
writes ᛡ in those positions (e.g. `ᛁᚾᛋᛏᚱᚢᚳᛏᛡᚾ` = AN INSTRUCTION).

This suite pins the Option-A contract:
- The canonical decode layer keeps emitting `IA` (INSTRUCTIAN) — display-only
  and scoring layers are responsible for the wiki (`IO`) reading.
- `to_wiki_reading()` renders the wiki orthography for presentation.
- Statistical scoring (ngram/chi2/KL) is variant-invariant so correct ᛡ-heavy
  decryptions are never penalized by the plausibility gatekeeper.
"""

import os
import sys
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from ciphers.agrippa import (
    FUTHORC_VARIANT_MAP,
    decode_runes,
    latin_to_rune,
    to_wiki_reading,
)
from ciphers.al_kindi import (
    chi_squared_score,
    is_plausible_english,
    kl_divergence_english,
    ngram_score,
)
from ciphers.solved_pages import solve_page


class TestCanonicalRoundTrip(unittest.TestCase):
    """Pin the intentional IA decode convention so it is never 'fixed' by accident."""

    def test_instruction_transliterates_to_ia_rune(self):
        # Latin INSTRUCTION -> IO digraph consumed into ᛡ (matching manuscript).
        self.assertEqual(latin_to_rune("INSTRUCTION"), "ᛁᚾᛋᛏᚱᚢᚳᛏᛡᚾ")

    def test_decode_emits_canonical_ia_reading(self):
        # Decoding ᛡ yields IA (canonical), NOT the wiki IO reading.
        self.assertEqual(decode_runes("ᛁᚾᛋᛏᚱᚢᚳᛏᛡᚾ"), "INSTRUCTIAN")


class TestWikiReading(unittest.TestCase):
    """Presentation-level wiki orthography renderer."""

    def test_variant_map_shared_content(self):
        pairs = dict(FUTHORC_VARIANT_MAP)
        self.assertEqual(pairs.get("TIAN"), "TION")
        self.assertEqual(pairs.get("SIAN"), "SION")
        self.assertEqual(pairs.get("CIAUS"), "CIOUS")
        self.assertEqual(pairs.get("CW"), "QU")

    def test_instruction_reading(self):
        self.assertEqual(to_wiki_reading("AN INSTRUCTIAN"), "AN INSTRUCTION")

    def test_question_reading(self):
        self.assertEqual(to_wiki_reading("CWESTIAN ALL THINGS"), "QUESTION ALL THINGS")

    def test_documented_manuscript_words(self):
        self.assertEqual(to_wiki_reading("CONSUMPTIAN"), "CONSUMPTION")
        # Canonical transliteration preserves the manuscript's U spelling (PRESERU-);
        # to_wiki_reading only resolves the rune ᛡ (IA/IO) and CW/QU axes.
        self.assertEqual(to_wiki_reading("PRESERUATIAN"), "PRESERUATION")
        self.assertEqual(to_wiki_reading("DECEPTIAN"), "DECEPTION")
        self.assertEqual(to_wiki_reading("ILLUSIANS"), "ILLUSIONS")
        self.assertEqual(to_wiki_reading("A CONSCIAUSNESS"), "A CONSCIOUSNESS")

    def test_preserves_whitespace_and_case(self):
        self.assertEqual(to_wiki_reading("AN INSTRUCTIAN\nCOMMAND YOU"), "AN INSTRUCTION\nCOMMAND YOU")
        self.assertEqual(to_wiki_reading(""), "")

    def test_solve_page_exposes_wiki_reading(self):
        res = solve_page("instruction")
        self.assertIn("AN INSTRUCTIAN", res["plaintext_latin"])  # canonical unchanged
        self.assertIn("AN INSTRUCTION", res["plaintext_latin_wiki"])  # wiki reading added
        self.assertIn("QUESTION ALL", res["plaintext_latin_wiki"])


class TestScoringVariantInvariance(unittest.TestCase):
    """Correct ᛡ-heavy plaintexts must score identically under either reading."""

    TIA_TEXT = "AN INSTRUCTIAN COMMAND YOUR OWN SELF PROGRAM YOUR MIND PROGRAM REALITY"
    TION_TEXT = "AN INSTRUCTION COMMAND YOUR OWN SELF PROGRAM YOUR MIND PROGRAM REALITY"

    def test_ngram_score_variant_invariant(self):
        self.assertEqual(ngram_score(self.TIA_TEXT), ngram_score(self.TION_TEXT))

    def test_ngram_score_no_longer_gated_out(self):
        # Regression: correct plaintext previously scored 0.0244 < 0.05 gate.
        self.assertGreaterEqual(ngram_score(self.TIA_TEXT), 0.05)

    def test_chi_squared_variant_invariant(self):
        self.assertEqual(chi_squared_score(self.TIA_TEXT), chi_squared_score(self.TION_TEXT))

    def test_kl_divergence_variant_invariant(self):
        self.assertEqual(kl_divergence_english(self.TIA_TEXT), kl_divergence_english(self.TION_TEXT))

    def test_plausible_english_accepts_canonical_reading(self):
        passed, metrics = is_plausible_english(self.TIA_TEXT)
        self.assertTrue(passed, f"metrics={metrics}")


if __name__ == "__main__":
    unittest.main()
