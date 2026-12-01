"""Unit tests for Wave 2 oracle_eval (5-register oracle, 2-rune Futhorc, DECRYPT marginalization, cwd=/tmp)."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.oracle_eval import (
    build_futhorc_2rune_english_set,
    canonical_punctuation_normalize,
    conditional_word_length_prefilter,
    evaluate_multiregister_oracle,
    transcription_uncertainty_score,
)


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


class TestOracleEval(unittest.TestCase):
    def test_futhorc_2rune_english_set_and_conditional_prefilter(self) -> None:
        pairs = build_futhorc_2rune_english_set()
        for word in ("THE", "THY", "SEA", "EAR", "KING", "RING", "FOE", "EON", "ION", "VIA"):
            w_idx = tuple(_to_indices(word))
            self.assertEqual(len(w_idx), 2)
            self.assertIn(w_idx, pairs, f"Missing expected 2-rune word {word}: {w_idx}")

        # Real LP tokens pass cleanly and conditional=True never hard-rejects by default
        real_tokens = [_to_indices(w) for w in ("A", "I", "THE", "OF", "IN", "TO", "KING", "SEA")]
        res_ok = conditional_word_length_prefilter(real_tokens, assume_word_boundaries=False)
        self.assertTrue(res_ok["conditional"])
        self.assertFalse(res_ok["rejected"])
        self.assertGreater(res_ok["len2_valid_fraction"], 0.90)

        bogus_tokens = [[0], [1], [2], [0, 0], [1, 1], [6, 6], [7, 7], [8, 8]]
        res_soft = conditional_word_length_prefilter(bogus_tokens, assume_word_boundaries=False)
        self.assertTrue(res_soft["conditional"])
        self.assertFalse(res_soft["rejected"])

        res_strict = conditional_word_length_prefilter(bogus_tokens, assume_word_boundaries=True)
        self.assertTrue(res_strict["rejected"])

    def test_multiregister_oracle_discriminates_latin_english_and_vowel_dropped(self) -> None:
        latin_text = (
            "IN PRINCIPIO ERAT VERBUM ET VERBUM ERAT APUD DEUM ET DEUS ERAT VERBUM "
            "OMNIA PER IPSUM FACTA SUNT ET SINE IPSO FACTUM EST NIHIL QUOD FACTUM EST "
            "VERUM SINE MENDACIO CERTUM ET VERISSIMUM QUOD EST INFERIUS EST SICUT QUOD EST SUPERIUS"
        )
        res_lat = evaluate_multiregister_oracle(latin_text, n_surrogates=40, seed=3301)
        self.assertEqual(res_lat["n_eff_adjusted"], 5)
        self.assertEqual(res_lat["best_register"], "latin")
        self.assertTrue(res_lat["passes_any"])

        en_text = (
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE"
        )
        res_en = evaluate_multiregister_oracle(en_text, n_surrogates=40, seed=3301)
        self.assertIn(res_en["best_register"], ("en_archaic", "en_modern"))
        self.assertTrue(res_en["passes_any"])

        # Vowel-dropped consonantal English register
        vd_idx = [i for i in _to_indices(en_text) if i not in {1, 3, 10, 18, 24, 26}]
        res_vd = evaluate_multiregister_oracle(vd_idx, n_surrogates=40, seed=3301)
        self.assertEqual(res_vd["best_register"], "vowel_dropped")
        self.assertGreater(res_vd["best_z_score"], 3.0)

    def test_transcription_uncertainty_viterbi_and_punctuation_and_tmp_cwd(self) -> None:
        norm = canonical_punctuation_normalize("ᚹᛖᛚᚳᚩᛗᛖ⁘ᛈᛁᛚᚷᚱᛁᛗ⁚ᛏᚩ⁖ᚦᛖ᛭")
        self.assertEqual(norm, "ᚹᛖᛚᚳᚩᛗᛖ•ᛈᛁᛚᚷᚱᛁᛗ•ᛏᚩ•ᚦᛖ•")

        # Ambiguous positions where corrupted glyph 0 should be restored to English context under shift +5
        pt = _to_indices("WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS")
        shift = 5
        ct = [(p + shift) % 29 for p in pt]
        corrupted = list(ct)
        # Corrupt 12 positions -> 2^12 = 4096 combinations without blowup
        uncertain = {}
        for pos in range(4, min(len(ct) - 2, 40), 3):
            true_c = ct[pos]
            alt_c = (true_c + 7) % 29
            corrupted[pos] = alt_c
            uncertain[pos] = [(alt_c, 0.55), (true_c, 0.45)]

        res = transcription_uncertainty_score(
            corrupted,
            uncertain,
            decrypt_fn=lambda seq: [(c - shift) % 29 for c in seq],
        )
        naive_matches = sum(1 for p in uncertain if (uncertain[p][0][0] - shift) % 29 == pt[p])
        restored_matches = sum(1 for p in uncertain if res["map_plain"][p] == pt[p])
        self.assertEqual(naive_matches, 0)
        self.assertGreaterEqual(restored_matches, len(uncertain) - 2)
        self.assertIn("marginal_log_likelihood", res)

        # Path independence verification with cwd="/tmp"
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        env["PYTHONPATH"] = repo_root
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "from ciphers.oracle_eval import evaluate_multiregister_oracle; "
                "r = evaluate_multiregister_oracle('THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED', n_surrogates=20); "
                "assert r['best_register'] is not None",
            ],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
