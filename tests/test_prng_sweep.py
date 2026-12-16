"""Tests for Wave 6 A7 historical PRNG hypothesis bank and section-pooled annihilator."""

from __future__ import annotations

import random
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.keymap import map_reject
from ciphers.prng_sweep import (
    annihilation_scan,
    build_cicada_seed_bank,
    gen_glibc_lcg,
    gen_glibc_random_type3,
    gen_java_random,
    gen_mt19937_py,
    gen_rc4_bytes,
    sweep_prng_hypotheses,
)
from ciphers.quagmire_gromark import gromark_encrypt


class TestPrngSweep(unittest.TestCase):
    def test_known_answer_vectors(self) -> None:
        # RFC 6229 / classic RC4 KAT: key=b"Key" -> EB 9F 77 81 B7 34 CA 72
        self.assertEqual(gen_rc4_bytes(b"Key", 8), bytes.fromhex("eb9f7781b734ca72"))
        # glibc TYPE_0 seed=1 first value: (1103515245*1 + 12345) & 0x7fffffff = 1103527590
        self.assertEqual(gen_glibc_lcg(1, 1, mapping="mod29")[0], 1103527590 % 29)
        # Deterministic Python MT19937 & Java Random & glibc TYPE_3
        self.assertEqual(gen_mt19937_py(3301, 10), gen_mt19937_py(3301, 10))
        self.assertEqual(gen_java_random(42, 10), gen_java_random(42, 10))
        self.assertEqual(gen_glibc_random_type3(3301, 10), gen_glibc_random_type3(3301, 10))

    def test_seed_bank_respects_budget_gate(self) -> None:
        fast = build_cicada_seed_bank(budget=0)
        expanded = build_cicada_seed_bank(budget=2000)
        self.assertGreater(len(expanded["int_seeds"]), len(fast["int_seeds"]) + 1000)

    def test_plant_and_recover_rc4_and_mt19937(self) -> None:
        pt_str = (
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE "
            "TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH"
        )
        pt = [INDEX_BY_RUNE[c] for c in latin_to_rune(pt_str) if c in INDEX_BY_RUNE]

        # 1. MT19937 seed=3301
        ks_mt = gen_mt19937_py(3301, len(pt), api="randint_0_28")
        ct_mt = [(pt[i] + ks_mt[i]) % 29 for i in range(len(pt))]
        res_mt = sweep_prng_hypotheses(
            ct_mt,
            generators=("mt19937_py",),
            seeds=(1033, 3301, "DIVINITY"),
            modes=("sub",),
        )
        self.assertIsNotNone(res_mt["best_candidate"])
        self.assertEqual(res_mt["best_candidate"]["dec_indices"], pt)

        # 2. RC4 textual key "DIVINITY" + reject232
        ks_rc4 = map_reject(gen_rc4_bytes("DIVINITY", len(pt) * 2, drop_n=0))[: len(pt)]
        ct_rc4 = [(pt[i] + ks_rc4[i]) % 29 for i in range(len(pt))]
        res_rc4 = sweep_prng_hypotheses(
            ct_rc4,
            generators=("rc4",),
            seeds=("SACRED", "DIVINITY"),
            modes=("sub",),
        )
        self.assertIsNotNone(res_rc4["best_candidate"])
        self.assertEqual(res_rc4["best_candidate"]["dec_indices"], pt)

    def test_annihilator_guardrail_and_pooled_recovery(self) -> None:
        # < 3600 runes must force inconclusive_insufficient_length
        short_res = annihilation_scan([i % 29 for i in range(300)])
        self.assertFalse(short_res["identifiable"])
        self.assertEqual(short_res["status"], "inconclusive_insufficient_length")

        # >= 5500 runes of planted outer-addition lagged-Fibonacci (5, 4) should recover (5, 4)
        import math
        from ciphers.taxonomy import RUNIC_UNIGRAM_LOGP

        probs = [math.exp(x) for x in RUNIC_UNIGRAM_LOGP]
        tot_p = sum(probs)
        probs = [x / tot_p for x in probs]
        rng = random.Random(3301)
        pt_long = rng.choices(range(29), weights=probs, k=5500)
        ct_long = gromark_encrypt(pt_long, [3, 11, 19, 7, 23], lags=(5, 4), base=29)
        long_res = annihilation_scan(ct_long, lag_pairs=((3, 1), (4, 1), (5, 4), (6, 2)), coeff_pairs=((1, 1),))
        self.assertTrue(long_res["identifiable"])
        self.assertTrue(long_res["is_significant"])
        self.assertEqual(long_res["best_operator"]["lags"], [5, 4])

        # Uniform OTP null must not trigger signal
        otp = [rng.randrange(29) for _ in range(5500)]
        otp_res = annihilation_scan(otp, lag_pairs=((3, 1), (4, 1), (5, 4), (6, 2)), coeff_pairs=((1, 1),))
        self.assertFalse(otp_res["is_significant"])


if __name__ == "__main__":
    unittest.main()
