"""Unit tests for Wave 2 spectral_masc (V-C spectral, Stupid Backoff LM, Nuhn-Ney beam, AZdecrypt cycles, Hafer Viterbi)."""

from __future__ import annotations

import random
import threading
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.spectral_masc import (
    azdecrypt_structural_diagnostics,
    build_high_order_z29_lm,
    solve_hafer_ambiguous_shift,
    solve_masc_beam_search,
    spectral_vc_partition,
)


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


class TestSpectralMasc(unittest.TestCase):
    def test_spectral_vc_partition_and_zero_degree_masking(self) -> None:
        try:
            import numpy  # noqa: F401
        except ImportError:
            self.skipTest("spectral_vc_partition requires numpy")
        pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE "
            "FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK OR THE MESSAGE "
            "THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED SOME WISDOM"
        )
        res = spectral_vc_partition(pt, n_perm=60, seed=3301)
        # Active-only masking keeps rare missing runes out without zero-degree singularity
        self.assertTrue(all(0 <= s < 29 for s in res["active_symbols"]))
        self.assertGreater(res["z_score_bipartite"], 2.0)
        # Core English vowels present in plaintext should land in vowels_bipartite
        vowels = set(res["vowels_bipartite"])
        core_vowels = {INDEX_BY_RUNE["ᛖ"], INDEX_BY_RUNE["ᚩ"], INDEX_BY_RUNE["ᛁ"], INDEX_BY_RUNE["ᚪ"]}
        self.assertGreaterEqual(len(vowels & core_vowels), 3)

    def test_high_order_lm_and_masc_beam_recovery_and_cancel(self) -> None:
        lm5 = build_high_order_z29_lm(order=5, cache_dir=None)
        good_pt = _to_indices("WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS THE PRIMES ARE SACRED")
        rng = random.Random(99)
        shuf_pt = list(good_pt)
        rng.shuffle(shuf_pt)
        self.assertGreater(lm5.score_sequence(good_pt), lm5.score_sequence(shuf_pt) + 0.5)

        long_pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE "
            "FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK OR THE MESSAGE "
            "CONTAINED WITHIN EITHER THE WORDS OR THEIR NUMBERS FOR ALL IS SACRED SOME WISDOM "
            "THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED ALL THINGS SHOULD BE ENCRYPTED"
        )
        perm = list(range(29))
        random.Random(3301).shuffle(perm)
        ct = [perm[p] for p in long_pt]

        res = solve_masc_beam_search(ct, lm=lm5, beam_width=240, polish_with_sa=True, seed=3301)
        acc = sum(1 for a, b in zip(long_pt, res["dec_indices"]) if a == b) / len(long_pt)
        self.assertGreaterEqual(acc, 0.90)

        cancel = threading.Event()
        cancel.set()
        aborted = solve_masc_beam_search(ct, lm=lm5, cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])

    def test_azdecrypt_structural_cycles_and_hafer_viterbi(self) -> None:
        # Synthetic round-robin 3-cycle homophone stream + background noise
        stream = []
        rng = random.Random(123)
        for step in range(90):
            stream.append(step % 3)
            stream.append(rng.randrange(3, 29))
        diag = azdecrypt_structural_diagnostics(stream, n_perm=50, seed=3301)
        self.assertGreaterEqual(diag["cycle2_max_alternation"], 0.90)
        self.assertGreaterEqual(diag["cycle3_max_consistency"], 0.90)
        self.assertEqual(diag["classification"], "round_robin_homophonic")

        # Hafer ambiguous shift: per-position random choice from {0, 1, 2}
        pt = _to_indices("BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE THE PRIMES ARE SACRED")
        rng_h = random.Random(55)
        applied_shifts = [rng_h.choice((0, 1, 2)) for _ in pt]
        ct_hafer = [(p + s) % 29 for p, s in zip(pt, applied_shifts)]
        res_h = solve_hafer_ambiguous_shift(ct_hafer, allowed_shifts=(0, 1, 2))
        acc_h = sum(1 for a, b in zip(pt, res_h["dec_indices"]) if a == b) / len(pt)
        self.assertGreaterEqual(acc_h, 0.95)

    def test_spectral_masc_np_none_fallbacks_and_validation(self) -> None:
        from unittest.mock import patch
        import ciphers.spectral_masc as sm

        with self.assertRaises(ValueError):
            sm.hungarian_linear_assignment([[]])
        with self.assertRaises(ValueError):
            sm.hungarian_linear_assignment([[1.0, 2.0], [3.0]])
        with self.assertRaises(ValueError):
            sm.hungarian_linear_assignment([[1.0], [2.0]])

        self.assertNotEqual(
            sm._compute_bias_cache_key(["a\nb"]),
            sm._compute_bias_cache_key(["a", "b"]),
        )

        pt = _to_indices("BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE THE PRIMES ARE SACRED")
        rng_h = random.Random(55)
        ct_hafer = [(p + rng_h.choice((0, 1, 2))) % 29 for p in pt]
        lm4 = build_high_order_z29_lm(order=4, cache_dir=None)
        stream = [step % 3 for step in range(40)]

        with patch.object(sm, "np", None):
            with self.assertRaises(RuntimeError):
                sm.spectral_vc_partition(pt)
            res_masc = solve_masc_beam_search(pt, lm=lm4, beam_width=4, seed=3301)
            self.assertIn("dec_indices", res_masc)
            self.assertEqual(len(res_masc["dec_indices"]), len(pt))
            res_h = solve_hafer_ambiguous_shift(ct_hafer, allowed_shifts=(0, 1, 2))
            acc_h = sum(1 for a, b in zip(pt, res_h["dec_indices"]) if a == b) / len(pt)
            self.assertGreaterEqual(acc_h, 0.95)
            diag = azdecrypt_structural_diagnostics(stream, n_perm=20, seed=3301)
            self.assertIn("classification", diag)


if __name__ == "__main__":
    unittest.main()
