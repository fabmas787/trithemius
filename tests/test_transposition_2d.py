"""Unit tests for Wave 3 transposition_2d (lag repulsion, Z340 bigram IoC, -1 sentinel Largo 2/3 split routes)."""

from __future__ import annotations

import math
import threading
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.transposition_2d import (
    _route_perms_for_grid,
    _split_largo_perms,
    lag_repulsion_and_bigram_ic_scan,
    sweep_2d_routes_z29,
)


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


class TestTransposition2D(unittest.TestCase):
    def test_lag_repulsion_and_bigram_ic_scan(self) -> None:
        # Synthetic anti-repeat with stride d=17 transposition interleaving
        pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "THE PRIMES ARE SACRED THE TOTIENT FUNCTION IS SACRED ALL THINGS SHOULD BE ENCRYPTED"
        )
        w = 17
        h = math.ceil(len(pt) / w)
        # Write column-wise (lag 1 adjacent plaintext pairs jump by col step, or columnar transpose)
        cols = [pt[c::w] for c in range(w)]
        # Synthetic stride-17 periodicity check on column-arranged repeated text
        periodic_src = [i % 29 for i in range(17 * 16)]
        # Make exact period 17 in ciphertext
        row = [((c * 3 + 5) % 29) for c in range(17)]
        ct_p17 = (row * 16)
        scan = lag_repulsion_and_bigram_ic_scan(ct_p17, max_lag=32)
        lag17 = next(r for r in scan["lags"] if r["lag"] == 17)
        self.assertGreater(lag17["identity_z"], 5.0)
        self.assertGreater(scan["max_bigram_ic_ratio"], 5.0)

    def test_largo_split_and_sentinel_padding_and_cancel(self) -> None:
        # Non-rectangular length (not multiple of W=15) encrypted with 2-section Largo diagonal split
        pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE "
            "FIND YOUR TRUTH EXPERIENCE YOUR DEATH DO NOT EDIT OR CHANGE THIS BOOK OR THE MESSAGE"
        )
        # Ensure non-multiple of 15
        while len(pt) % 15 == 0:
            pt = pt[:-1]
        w = 15
        h = math.ceil(len(pt) / w)
        splits = _split_largo_perms(h, w, len(pt), max_splits=8)
        target_name, perm = next((n, p) for n, p in splits if "diag_dc2" in n)
        # Forward encrypt via readout along perm (inverse path recovers exact plaintext of exact len(pt))
        ct = [pt[idx] for idx in perm]
        self.assertEqual(len(ct), len(pt))

        res = sweep_2d_routes_z29(ct, widths=(15,), include_splits=True, downstream_caesar=False)
        self.assertGreater(res["n_tested_hypotheses"], 10)
        best = res["candidates"][0]
        self.assertEqual(best["dec_indices"], pt)

        # Also test diagonal with downstream Caesar shift (+7) on clean grid
        routes = _route_perms_for_grid(h, w, len(pt))
        _, diag_perm = next((n, p) for n, p in routes if "diag_dc1_w15" in n)
        ct_shift = [(pt[idx] + 7) % 29 for idx in diag_perm]
        res_shift = sweep_2d_routes_z29(
            ct_shift, widths=(15,), include_splits=False, downstream_caesar=True
        )
        self.assertEqual(res_shift["candidates"][0]["dec_indices"], pt)
        self.assertEqual(res_shift["candidates"][0]["shift"], 7)

        cancel = threading.Event()
        cancel.set()
        aborted = sweep_2d_routes_z29(ct, widths=(15,), cancel_event=cancel)
        self.assertTrue(aborted["cancelled"])


if __name__ == "__main__":
    unittest.main()
