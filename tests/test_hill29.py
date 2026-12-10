"""Unit tests for Wave 1 hill29 (projective GL_d(F29) Hill/Affine solver & O(N^2) BM)."""

from __future__ import annotations

import threading
import unittest

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.hill29 import (
    f29_matrix_det_inv,
    linear_complexity_profile_f29,
    projective_rows_f29,
    solve_hill_known_plaintext,
    sweep_hill_ciphertext_only,
)
from ciphers.taxonomy import berlekamp_massey_gf29


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


def _encrypt_hill(pt: list[int], k_mat: list[list[int]], v_vec: list[int] | None = None, phase: int = 0) -> list[int]:
    d = len(k_mat)
    v_list = [int(x) % 29 for x in v_vec] if v_vec is not None else [0] * d
    out = list(pt)
    usable = ((len(pt) - phase) // d) * d
    for off in range(phase, phase + usable, d):
        blk = pt[off : off + d]
        for r in range(d):
            out[off + r] = (sum(k_mat[r][c] * blk[c] for c in range(d)) + v_list[r]) % 29
    return out


class TestHill29(unittest.TestCase):
    def test_projective_counts_and_inverse(self) -> None:
        self.assertEqual(len(projective_rows_f29(2)), 30)
        self.assertEqual(len(projective_rows_f29(3)), 871)
        self.assertEqual(len(projective_rows_f29(4)), 25260)

        mat = [[3, 5, 7], [1, 4, 2], [9, 11, 13]]
        det, inv = f29_matrix_det_inv(mat)
        self.assertNotEqual(det, 0)
        self.assertIsNotNone(inv)
        inv_list = inv.tolist() if hasattr(inv, "tolist") else inv
        prod = [[sum(mat[r][k] * inv_list[k][c] for k in range(3)) % 29 for c in range(3)] for r in range(3)]
        eye3 = [[1 if r == c else 0 for c in range(3)] for r in range(3)]
        self.assertEqual(prod, eye3)

    def test_ciphertext_only_hill_d2_d3_d4_and_phase(self) -> None:
        pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE "
            "FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK OR THE MESSAGE "
            "CONTAINED WITHIN EITHER THE WORDS OR THEIR NUMBERS FOR ALL IS SACRED SOME WISDOM "
            "THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED ALL THINGS SHOULD BE ENCRYPTED"
        )

        # d=2 Affine Hill with mid-block phase=1
        k2 = [[3, 5], [7, 12]]  # det = 36 - 35 = 1
        v2 = [11, 20]
        usable2 = ((len(pt) - 1) // 2) * 2
        ct2 = _encrypt_hill(pt, k2, v2, phase=1)
        res2 = sweep_hill_ciphertext_only(ct2, dim=2, allow_affine=True, phase_offsets=(0, 1))
        self.assertTrue(res2["candidates"])
        self.assertEqual(res2["candidates"][0]["dec_indices"], pt[1 : 1 + usable2])

        # d=3 Affine Hill
        k3 = [[2, 1, 0], [1, 3, 2], [0, 1, 4]]
        v3 = [5, 17, 23]
        usable3 = (len(pt) // 3) * 3
        ct3 = _encrypt_hill(pt, k3, v3, phase=0)
        res3 = sweep_hill_ciphertext_only(ct3, dim=3, top_rows=36, allow_affine=True)
        self.assertTrue(res3["candidates"])
        self.assertEqual(res3["candidates"][0]["dec_indices"], pt[:usable3])

        # d=4 Hill (linear) — verifies bigram-graph beam assembly stays fast & exact
        k4 = [[2, 1, 0, 0], [0, 3, 1, 0], [0, 0, 5, 1], [1, 0, 0, 2]]
        usable4 = (len(pt) // 4) * 4
        ct4 = _encrypt_hill(pt, k4, None, phase=0)
        res4 = sweep_hill_ciphertext_only(ct4, dim=4, top_rows=32, allow_affine=False)
        self.assertTrue(res4["candidates"])
        self.assertEqual(res4["candidates"][0]["dec_indices"], pt[:usable4])

    def test_known_plaintext_linear_and_affine_and_cancel(self) -> None:
        pt = _to_indices("WELCOME PILGRIMS TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS IN THE DEEP WEB")
        k2 = [[5, 3], [2, 8]]  # det = 40 - 6 = 34 ≡ 5 != 0 (mod 29)
        v2 = [9, 14]
        ct = _encrypt_hill(pt, k2, v2, phase=0)
        crib = pt[4:16]  # 6 blocks >= dim+1
        hits = solve_hill_known_plaintext(ct, crib, dim=2, allow_affine=True)
        self.assertTrue(hits)
        self.assertEqual(hits[0]["key_matrix"], k2)
        self.assertEqual(hits[0]["affine_vector"], v2)
        self.assertEqual(hits[0]["dec_indices"], pt[: (len(pt) // 2) * 2])

        cancel = threading.Event()
        cancel.set()
        aborted = sweep_hill_ciphertext_only(ct, dim=2, cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])

    def test_linear_complexity_profile_matches_berlekamp_massey(self) -> None:
        # GF(29) LFSR of degree 3: s_n = (2*s_{n-1} + 5*s_{n-2} + 7*s_{n-3}) mod 29
        seq = [1, 3, 4]
        for _ in range(30):
            seq.append((2 * seq[-1] + 5 * seq[-2] + 7 * seq[-3]) % 29)
        prof = linear_complexity_profile_f29(seq)
        bm_l, bm_c = berlekamp_massey_gf29(seq)
        self.assertEqual(prof["linear_complexity"], 3)
        self.assertEqual(prof["linear_complexity"], bm_l)
        self.assertEqual(prof["connection_polynomial"], bm_c)
        self.assertEqual(len(prof["profile"]), len(seq))

    def test_f29_matrix_det_inv_and_truncated_lcg_validation(self) -> None:
        from ciphers.hill29 import f29_matrix_det_inv
        from ciphers.lattice29 import detect_truncated_lcg_mod29

        for bad_mat in ([], [[1, 2], [3]]):
            with self.assertRaises(ValueError):
                f29_matrix_det_inv(bad_mat)

        for bad_mod in (0, 1, -5, True):
            with self.assertRaises(ValueError):
                detect_truncated_lcg_mod29([1, 2, 3, 4], multiplier=2, modulus=bad_mod)


if __name__ == "__main__":
    unittest.main()
