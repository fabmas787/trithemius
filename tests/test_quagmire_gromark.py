"""Tests for Wave 5 A2 Quagmire I-IV and GF(29) Gromark ciphers and solvers."""

from __future__ import annotations

import random
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.fingerprint import simulate
from ciphers.quagmire_gromark import (
    build_mixed_alphabet,
    gromark_decrypt,
    gromark_encrypt,
    quagmire_decrypt,
    quagmire_encrypt,
    solve_gromark_z29,
    solve_quagmire_z29,
)


class TestQuagmireGromark(unittest.TestCase):
    def test_build_mixed_alphabet_preserves_digraphs(self) -> None:
        # "THE" -> single rune TH (idx 2), then E (idx 18), NOT T (16), H (8), E (18)
        perm = build_mixed_alphabet("THE")
        self.assertEqual(len(perm), 29)
        self.assertEqual(len(set(perm)), 29)
        self.assertEqual(perm[0], 2)   # TH
        self.assertEqual(perm[1], 18)  # E

    def test_quagmire_1_to_4_roundtrip(self) -> None:
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune("WELCOME PILGRIMS TO THE SACRED PATH") if c in INDEX_BY_RUNE]
        pa = build_mixed_alphabet("DIVINITY")
        ca = build_mixed_alphabet("FIRFUMFERENFE")
        ind = [INDEX_BY_RUNE[c] for c in latin_to_rune("WISDOM") if c in INDEX_BY_RUNE]

        for qt in (1, 2, 3, 4):
            for imode in ("NONE", "CIPHERTEXT_PASSTHROUGH"):
                ct = quagmire_encrypt(
                    pt,
                    qtype=qt,
                    pt_alphabet=pa,
                    ct_alphabet=ca,
                    indicator_shifts=ind,
                    indicator_index=0,
                    interrupter_mode=imode,
                )
                dec = quagmire_decrypt(
                    ct,
                    qtype=qt,
                    pt_alphabet=pa,
                    ct_alphabet=ca,
                    indicator_shifts=ind,
                    indicator_index=0,
                    interrupter_mode=imode,
                )
                self.assertEqual(dec, pt, f"Failed roundtrip qtype={qt}, mode={imode}")

    def test_gromark_roundtrip_base29_and_base10(self) -> None:
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune("BELIEVE NOTHING FROM THIS BOOK") if c in INDEX_BY_RUNE]
        ca = build_mixed_alphabet("SACRED")
        for base, primer in ((29, [3, 14, 21, 7, 2]), (10, [1, 7, 3, 2, 9])):
            for per in (None, 11):
                ct = gromark_encrypt(pt, primer, lags=(5, 4), base=base, periodic_period=per, ct_alphabet=ca)
                dec = gromark_decrypt(ct, primer, lags=(5, 4), base=base, periodic_period=per, ct_alphabet=ca)
                self.assertEqual(dec, pt)

    def test_solve_quagmire3_and_gromark_plant_and_recover(self) -> None:
        pt_str = (
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE "
            "TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH "
            "AN INSTRUCTION COMMAND YOUR OWN SELF PRIMUS LIBER WISDOM DIVINE TRUTH"
        )
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune(pt_str) if c in INDEX_BY_RUNE][:250]

        # Quagmire III with known lexicon keyword & period 5
        alpha = build_mixed_alphabet("DIVINITY")
        ind = [3, 11, 19, 7, 23]
        ct_q3 = quagmire_encrypt(pt, qtype=3, pt_alphabet=alpha, ct_alphabet=alpha, indicator_shifts=ind)
        res_q3 = solve_quagmire_z29(
            ct_q3,
            qtypes=(3,),
            periods=(5,),
            keyword_list=("SACRED", "DIVINITY", "WISDOM"),
            restarts=0,
            seed=3301,
        )
        best_q3 = res_q3["best_candidate"]
        self.assertIsNotNone(best_q3)
        acc_q3 = sum(1 for a, b in zip(pt, best_q3["dec_indices"]) if a == b) / len(pt)
        self.assertGreaterEqual(acc_q3, 0.90)

        # Gromark base-29 with primer_len=3, lags=(3, 1)
        ct_gr = gromark_encrypt(pt, [7, 19, 4], lags=(3, 1), base=29)
        res_gr = solve_gromark_z29(ct_gr, base=29, primer_lens=(3,), lag_pairs=((3, 1),), seed=3301)
        best_gr = res_gr["best_candidate"]
        self.assertIsNotNone(best_gr)
        self.assertEqual(best_gr["dec_indices"], pt)

        # Null control should score well below planted English
        rng = random.Random(42)
        null_seq = simulate("markov_copy_t", pt, rng=rng, doublet_prob=0.0066)
        null_gr = solve_gromark_z29(null_seq, base=29, primer_lens=(2,), lag_pairs=((2, 1),), seed=3301)
        self.assertLess(null_gr["best_candidate"]["score"], best_gr["score"] - 0.5)


if __name__ == "__main__":
    unittest.main()
