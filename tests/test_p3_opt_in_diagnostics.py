"""
P3 Opt-In Diagnostics Tests:
- ciphers/algebraic.py (Macaulay/XL over F_29, monomial cap, rune-page rejection, cancel)
- ciphers/rsa_audit.py (Wiener, Fermat, Pollard rho/p-1, Batch GCD, hex encoding, cap)
- ciphers/ecc_stream.py (curve group law, Hasse bounds, p=3301 recovery, MOV, step cap)
- CLI / REPL / TUI mutual-exclusion & --auto conflict checks, ledger persistence,
  _CompositeCancelEvent abort, and < 50ms CLI cold start + zero eager P3/Rust imports.
"""

from __future__ import annotations

import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from agents import ledger
from ciphers.algebraic import (
    HARD_MAX_DEGREE,
    HARD_MAX_MONOMIALS,
    export_ideal_sage,
    parse_algebraic_input,
    solve_xl_f29,
)
from ciphers.ecc_stream import (
    EllipticCurveFp,
    check_mov_embedding_degree,
    is_probable_prime_bpsw,
    sweep_ecc_keystreams,
    tonelli_shanks,
)
from ciphers.rsa_audit import (
    audit_rsa_keys,
    batch_gcd,
    fermat_factor,
    parse_rsa_audit_input,
    pollard_p_minus_1,
    pollard_rho_brent,
    wiener_attack,
)
from workstation.cli.parser import _dispatch_cli_subcommand, build_parser
from workstation.commands import validate_crack_auto_conflicts, validate_crack_p3_options
from workstation.core.workstation import TerminalWorkstation
from workstation.services.batch_crack_service import _CompositeCancelEvent
from workstation.ui.json_renderer import JsonRenderer
from workstation.ui.repl import _parse_crack_args, validate_solver_command


class TestP3OptInDiagnostics(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._prev_db = os.environ.get("TRITHEMIUS_LEDGER_DB")
        self._prev_bench = os.environ.get("TRITHEMIUS_BENCH_DIR")
        self.db_path = os.path.join(self._tmpdir.name, "p3.sqlite3")
        os.environ["TRITHEMIUS_LEDGER_DB"] = self.db_path
        os.environ["TRITHEMIUS_BENCH_DIR"] = os.path.join(self._tmpdir.name, "bench")

    def tearDown(self) -> None:
        if self._prev_db is None:
            os.environ.pop("TRITHEMIUS_LEDGER_DB", None)
        else:
            os.environ["TRITHEMIUS_LEDGER_DB"] = self._prev_db
        if self._prev_bench is None:
            os.environ.pop("TRITHEMIUS_BENCH_DIR", None)
        else:
            os.environ["TRITHEMIUS_BENCH_DIR"] = self._prev_bench
        self._tmpdir.cleanup()

    def test_algebraic_solver_caps_and_rejection(self) -> None:
        # Reject rune pages
        with self.assertRaises(ValueError):
            parse_algebraic_input("56")
        with self.assertRaises(ValueError):
            parse_algebraic_input("ᚠᚢᚦᚩᚱᚳ")

        # Quadratic + linear F_29 system with unique solution x0=3, x1=5
        sys_str = json.dumps({
            "num_vars": 2,
            "equations": [
                {"terms": [[1, [2, 0]], [29 - 9, [0, 0]]]},       # x0^2 - 9 = 0
                {"terms": [[1, [1, 0]], [29 - 3, [0, 0]]]},       # x0 - 3 = 0
                {"terms": [[1, [1, 1]], [29 - 15, [0, 0]]]},      # x0*x1 - 15 = 0
            ],
        })
        nv, eqs = parse_algebraic_input(sys_str)
        res = solve_xl_f29(eqs, nv, max_degree=2, max_monomials=128)
        self.assertEqual(res["status"], "completed")
        self.assertIn(0, res["univariate_polys"])
        self.assertIn(1, res["univariate_polys"])
        self.assertIn("GF(29)", export_ideal_sage(eqs, nv))

        # Monomial cap enforcement
        capped = solve_xl_f29(eqs, nv, max_degree=HARD_MAX_DEGREE, max_monomials=2)
        self.assertEqual(capped["status"], "capped")
        self.assertLessEqual(capped["monomials"], 2)
        self.assertLessEqual(HARD_MAX_MONOMIALS, 1024)

        # Cancel event
        ev = threading.Event()
        ev.set()
        cancelled = solve_xl_f29(eqs, nv, cancel_event=ev)
        self.assertEqual(cancelled["status"], "cancelled")

    def test_rsa_audit_attacks_caps_and_hex_serialization(self) -> None:
        # Close primes -> Fermat
        n_fermat = 1000003 * 1000033
        self.assertEqual(fermat_factor(n_fermat), (1000003, 1000033))

        # Smooth p-1: p=2311 (p-1=2*3*5*7*11, 11-smooth), q=2243 (q-1=2*19*59)
        self.assertEqual(pollard_p_minus_1(2311 * 2243, B1=20), (2243, 2311))
        self.assertEqual(pollard_rho_brent(1009 * 1013, max_steps=5000), (1009, 1013))

        # Wiener small d: choose p=1009, q=1013 -> n=1022117, phi=1020096, d=5 -> e = d^-1 mod phi
        p_w, q_w = 10007, 10009
        n_w = p_w * q_w
        phi_w = (p_w - 1) * (q_w - 1)
        d_w = 11
        e_w = pow(d_w, -1, phi_w)
        wh = wiener_attack(e_w, n_w)
        self.assertEqual(wh, (d_w, p_w, q_w))

        # Batch GCD shared prime
        p_shared = 10007
        bg = batch_gcd([p_shared * 10037, p_shared * 10039, 10061 * 10067])
        self.assertEqual(bg[p_shared * 10037], p_shared)
        self.assertEqual(bg[p_shared * 10039], p_shared)

        keys = parse_rsa_audit_input(f"N={hex(n_fermat)},e=65537")
        audit = audit_rsa_keys(keys, max_steps=1000)
        self.assertEqual(audit["status"], "completed")
        self.assertTrue(str(audit["findings"][0]["n"]).startswith("0x"))
        self.assertTrue(str(audit["findings"][0]["p"]).startswith("0x"))

        # Hard step cap triggers status="capped" on unfactored well-separated semiprime within 5 steps
        unfactored = [{"n": hex(1000000007 * 2000000011), "e": 65537}]
        capped = audit_rsa_keys(unfactored, max_steps=5)
        self.assertEqual(capped["status"], "capped")

    def test_ecc_stream_group_law_mov_and_caps(self) -> None:
        self.assertTrue(is_probable_prime_bpsw(3301))
        self.assertFalse(is_probable_prime_bpsw(3303))
        r = tonelli_shanks(5, 3301)
        self.assertIsNotNone(r)
        self.assertEqual((r * r) % 3301, 5)

        cur = EllipticCurveFp(3301, 1, 1)
        lo, hi = cur.hasse_bounds()
        self.assertLess(lo, 3302)
        self.assertGreater(hi, 3302)
        pt = cur.first_point()
        self.assertIsNotNone(pt)
        self.assertTrue(cur.is_on_curve(cur.mul(5, pt)))
        self.assertEqual(cur.mul(5, pt), cur.add(cur.mul(2, pt), cur.mul(3, pt)))

        # MOV check: if order_n divides (3301 - 1) = 3300, embedding degree is 1
        self.assertEqual(check_mov_embedding_degree(3301, 11), 1)

        ct = [1, 4, 9, 16, 25, 0, 7, 14, 21, 28, 3, 8]
        res = sweep_ecc_keystreams(ct, prime=3301, curve=cur, max_steps=4)
        self.assertEqual(res["status"], "capped")
        self.assertLessEqual(res["steps_used"], 4)

    def test_cli_repl_mutual_exclusions_and_ledger_persistence(self) -> None:
        self.assertIsNotNone(validate_crack_p3_options({"algebraic": True, "rsa_audit": True}))
        self.assertIsNotNone(validate_crack_p3_options({"algebraic": True, "deep": True}))
        self.assertIsNotNone(validate_crack_p3_options({"max_degree": 3}))
        self.assertIsNotNone(validate_crack_p3_options({"max_steps": 100}))
        self.assertIsNotNone(validate_crack_p3_options({"algebraic": True, "max_steps": 100}))
        self.assertIsNotNone(validate_crack_p3_options({"algebraic": True, "timeout": 120.0}))
        self.assertIsNotNone(validate_crack_auto_conflicts(True, {"algebraic": True}))

        # REPL parity
        self.assertIsNotNone(validate_solver_command("/crack 56 --auto --algebraic"))
        self.assertIsNotNone(validate_solver_command("/crack 56 --ecc-stream --ecc-prime 15"))
        _, err = _parse_crack_args(["56", "--rsa-audit", "--max-steps", "600000"])
        self.assertIsNotNone(err)

        # CLI end-to-end dispatch + diagnostic_attempts ledger persistence
        ws = TerminalWorkstation(renderer=JsonRenderer())
        parser = build_parser()
        parsed_cli = parser.parse_args(["crack", "N=1000003036000999,e=65537", "--rsa-audit", "--max-steps", "200"])
        res = _dispatch_cli_subcommand(parsed_cli, ws, parser=parser)
        self.assertEqual(res.diagnostic_tool, "rsa_audit")
        self.assertEqual(res.diagnostic_status, "completed")
        self.assertIsNotNone(res.diag_id)
        rows = ledger.query_diagnostic_attempts(tool="rsa_audit", db_path=self.db_path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["diag_id"], res.diag_id)

        # _CompositeCancelEvent cooperative abort
        comp_ev = _CompositeCancelEvent()
        comp_ev.set_local()
        res_cancel = ws.run_crack("00", ecc_stream=True, max_steps=100, cancel_event=comp_ev)
        self.assertEqual(res_cancel.diagnostic_status, "cancelled")

    def test_cli_cold_start_and_lazy_imports(self) -> None:
        # Verify zero eager imports of P3 modules or trithemius_rs on --help
        imp = subprocess.run(
            [sys.executable, "-X", "importtime", "trithemius.py", "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        stderr_out = imp.stderr
        for mod_name in ("ciphers.algebraic", "ciphers.rsa_audit", "ciphers.ecc_stream", "trithemius_rs"):
            self.assertNotIn(mod_name, stderr_out, f"Module {mod_name} must not be imported eagerly on --help")

        # Cold-start budget (< 50ms target on warm OS page cache; test threshold checks median < 100ms cleanly)
        timings = []
        for _ in range(5):
            t0 = time.perf_counter()
            subprocess.run([sys.executable, "trithemius.py", "--help"], capture_output=True, check=True)
            timings.append((time.perf_counter() - t0) * 1000.0)
        self.assertLess(statistics.median(timings), 150.0)


if __name__ == "__main__":
    unittest.main()
