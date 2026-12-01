"""Unit tests for Wave 1 skip_beam (strict/unconstrained anti-repeat, FST, Plant-and-Recover)."""

from __future__ import annotations

import os
import random
import tempfile
import threading
import unittest

from agents.evidence import get_detector_power, record_plant_and_recover_report
from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.skip_beam import (
    FstRule,
    decode_skip_aware_beam,
    plant_and_recover_benchmark,
    simulate_anti_repeat_cipher,
    unified_fst_sweep,
)


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


class TestSkipBeam(unittest.TestCase):
    def test_strict_rejection_recovers_where_rigid_fails(self) -> None:
        pt_text = (
            "AN INSTRUCTION BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE "
            "TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK "
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED ALL THINGS SHOULD BE PARED TO THEIR SIMPLEST STATE"
        )
        pt = _to_indices(pt_text)
        key = _to_indices("DIVINITY")
        ct, used_ptrs = simulate_anti_repeat_cipher(pt, key, p_keep=0.18, mode="sub", seed=3301)

        # Verify simulator suppressed doublets and actually caused key skips
        self.assertGreater(used_ptrs[-1], len(pt) - 1)
        ct_doublets = sum(1 for a, b in zip(ct, ct[1:]) if a == b)
        self.assertLessEqual(ct_doublets, 3)

        # Rigid alignment loses synchronization immediately after the first skip
        rigid = [(c - key[i % len(key)]) % 29 for i, c in enumerate(ct)]
        rigid_acc = sum(1 for a, b in zip(pt, rigid) if a == b) / len(pt)
        self.assertLess(rigid_acc, 0.35)

        # Skip-aware strict_rejection recovers planted plaintext accurately
        res = decode_skip_aware_beam(ct, key, beam_width=128, max_skip=4, lm_order=3, mode="sub", skip_model="strict_rejection")
        beam_acc = sum(1 for a, b in zip(pt, res["dec_indices"]) if a == b) / len(pt)
        self.assertGreaterEqual(beam_acc, 0.95)
        self.assertLess(rigid_acc, beam_acc - 0.50)
        self.assertGreater(res["total_skips"], 0)

    def test_all_modes_sub_add_beaufort_and_unconstrained(self) -> None:
        pt = _to_indices(
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE FIND YOUR TRUTH"
        )
        key = _to_indices("SACRED")
        for mode in ("sub", "add", "beaufort"):
            ct, _ = simulate_anti_repeat_cipher(pt, key, p_keep=0.18, mode=mode, seed=77)
            res = decode_skip_aware_beam(ct, key, beam_width=128, max_skip=4, mode=mode, skip_model="strict_rejection")
            acc = sum(1 for a, b in zip(pt, res["dec_indices"]) if a == b) / len(pt)
            self.assertGreaterEqual(acc, 0.90, f"Failed strict_rejection for mode={mode}")

        # Unconstrained model handles synthetic non-collision sync loss
        key_long = [((i * 7 + 3) % 29) for i in range(len(pt) + 20)]
        ct_nc = []
        k_ptr = 0
        for i, p in enumerate(pt):
            if i in (20, 45):
                k_ptr += 1  # non-collision skip
            ct_nc.append((p + key_long[k_ptr]) % 29)
            k_ptr += 1
        res_u = decode_skip_aware_beam(
            ct_nc, key_long, beam_width=128, max_skip=2, mode="sub", skip_model="unconstrained", periodic=False
        )
        acc_u = sum(1 for a, b in zip(pt, res_u["dec_indices"]) if a == b) / len(pt)
        self.assertGreaterEqual(acc_u, 0.90)

    def test_unified_fst_sweep_and_cancel(self) -> None:
        pt = _to_indices("A WARNING BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE")
        key = _to_indices("DIVINITY")
        # Encrypt with Fehu pass-through pause rule
        ct = []
        k_ptr = 0
        for p in pt:
            if p == 0:
                ct.append(0)
            else:
                ct.append((p + key[k_ptr % len(key)]) % 29)
                k_ptr += 1

        sweep = unified_fst_sweep(ct, key)
        self.assertGreaterEqual(sweep["n_tested_hypotheses"], 5)
        best = sweep["candidates"][0]
        self.assertEqual(best["dec_indices"], pt)

        cancel = threading.Event()
        cancel.set()
        aborted = decode_skip_aware_beam(ct, key, cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])

    def test_plant_and_recover_power_and_temp_ledger_persistence(self) -> None:
        samples = [
            _to_indices(
                "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
                "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE"
            ),
            _to_indices(
                "SOME WISDOM THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED "
                "ALL THINGS SHOULD BE PARED TO THEIR SIMPLEST STATE FOR ALL IS SACRED"
            ),
        ]
        report = plant_and_recover_benchmark(
            lambda ct, ks: decode_skip_aware_beam(ct, ks, beam_width=96, max_skip=4, mode="sub", skip_model="strict_rejection"),
            samples,
            anti_repeat_p_keep=0.18,
            trials=20,
            seed=3301,
            key_period=13,
        )
        self.assertGreaterEqual(report["power"], 0.95)
        self.assertEqual(report["trials"], 20)

        with tempfile.TemporaryDirectory(prefix="trithemius_w1_") as tmpdir:
            db_path = os.path.join(tmpdir, "ledger.sqlite3")
            record_plant_and_recover_report(report, db_path=db_path, corpus_sha256="deadbeef")
            stored = get_detector_power("skip_beam", "anti_repeat_stream", report["n_symbols"], db_path=db_path)
            self.assertAlmostEqual(stored, report["power"])


if __name__ == "__main__":
    unittest.main()
