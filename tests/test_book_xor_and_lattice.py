"""Unit tests for Wave 3 book_xor (4D indexing from cwd=/tmp, XOR depth, SHAKE XOF) and lattice29 (LLL guard + Kannan LCG)."""

from __future__ import annotations

import os
import subprocess
import sys
import unittest

from ciphers.book_xor import (
    BookIndex,
    multi_stream_combine,
    shake_xof_keystream,
    xor_depth_crib_drag,
)
from ciphers.lattice29 import (
    detect_truncated_lcg_mod29,
    find_gematria_linear_relations,
    lll_reduce_exact,
)


class TestBookXorAndLattice(unittest.TestCase):
    def test_book_index_from_tmp_and_schemas_and_base(self) -> None:
        sample = (
            "The Tyger burning bright\nIn the forests of the night\n\n"
            "What immortal hand or eye\nCould frame thy fearful symmetry\n"
        )
        bk = BookIndex.from_text(sample)
        # Paragraph schema (1-based)
        hit1 = bk.lookup(1, 1, 2, 1, schema="paragraph", base=1, alphabet="z26")
        self.assertEqual(hit1["token"], "Tyger")
        self.assertEqual(hit1["char"], "T")
        self.assertEqual(hit1["value"], 19)

        # Line schema (0-based + Futhorc z29 + wrap)
        hit_line = bk.lookup(0, 1, 0, 0, schema="line", base=0, wrap=True, alphabet="z29")
        self.assertEqual(hit_line["token"], "In")
        self.assertGreaterEqual(hit_line["value"], 0)
        self.assertLess(hit_line["value"], 29)

        # Verify BookIndex.from_reference_corpus works when executed from cwd="/tmp"
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        env["PYTHONPATH"] = repo_root
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "from ciphers.book_xor import BookIndex; "
                "bi = BookIndex.from_reference_corpus(); "
                "assert len(bi.section_paras) >= 5; "
                "r = bi.lookup(1, 1, 1, 1, schema='paragraph', base=1, alphabet='z29'); "
                "assert 0 <= r['value'] < 29",
            ],
            cwd="/tmp",
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.returncode, 0)

    def test_multi_stream_xor_depth_and_shake_xof(self) -> None:
        k = b"SACREDKEYSTREAM3301SACREDKEY"
        p1 = b"THE PRIMES ARE SACRED TRUTH!"
        p2 = b"DIVINITY IN THE CIRCUMFERENCE"[: len(p1)]
        c1 = multi_stream_combine([p1, k], op="xor")
        c2 = multi_stream_combine([p2, k], op="xor")

        self.assertEqual(multi_stream_combine([c1, k], op="xor"), p1)
        z29_a = [1, 5, 10, 28]
        z29_b = [2, 3, 20, 4]
        enc29 = multi_stream_combine([z29_a, z29_b], op="add_mod29")
        self.assertEqual(multi_stream_combine([enc29, z29_b], op="sub_mod29"), z29_a)

        hits = xor_depth_crib_drag(c1, c2, cribs=[b"ARE SACRED", b"BOGUS"])
        self.assertTrue(any("CIRCUMFERE" in h["recovered"] or "DIVINITY" in h["recovered"] or "THE CIR" in h["recovered"] for h in hits))

        ks1 = shake_xof_keystream(b"3301", 64, variant="shake256", mapping="reject232")
        ks2 = shake_xof_keystream(b"3301", 64, variant="shake256", mapping="reject232")
        ks_mod = shake_xof_keystream(b"3301", 64, variant="shake128", mapping="mod29")
        self.assertEqual(len(ks1), 64)
        self.assertEqual(ks1, ks2)
        self.assertEqual(len(ks_mod), 64)
        self.assertTrue(all(0 <= x < 29 for x in ks1))

    def test_lll_dim_guard_gematria_relations_and_kannan_lcg_both_modes(self) -> None:
        # Dimension > 20 guard
        with self.assertRaises(ValueError):
            lll_reduce_exact([[1 if i == j else 0 for j in range(21)] for i in range(21)])

        # Known integer relation among gematria prime sums
        rels = find_gematria_linear_relations([14142, 13555, 587], target=0)
        self.assertTrue(any(c[0] * 14142 + c[1] * 13555 + c[2] * 587 == 0 and any(c) for c in rels))

        # Truncated 32-bit LCG (mod M = 2^31 - 1, coprime to 29!)
        mod_m = (1 << 31) - 1
        a = 16807  # classic minimal standard LCG multiplier
        c = 12345
        s0 = 987654321
        states = []
        cur = s0
        for _ in range(9):
            states.append(cur)
            cur = (a * cur + c) % mod_m

        # 1. LSB mod 29 mode
        obs_lsb = [s % 29 for s in states]
        rec_lsb = detect_truncated_lcg_mod29(obs_lsb, mod_m, a, mode="lsb_mod29", increment=c)
        self.assertTrue(rec_lsb["recovered"])
        self.assertEqual(rec_lsb["s0"], s0)
        self.assertEqual(rec_lsb["states"], states)

        # 2. MSB 29-bucket mode
        obs_msb = [(29 * s) // mod_m for s in states]
        rec_msb = detect_truncated_lcg_mod29(obs_msb, mod_m, a, mode="msb_bucket", increment=c)
        self.assertTrue(rec_msb["recovered"])
        self.assertEqual(rec_msb["s0"], s0)
        self.assertEqual(rec_msb["states"], states)


if __name__ == "__main__":
    unittest.main()
