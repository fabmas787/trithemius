"""Tests for Wave 8 CLI/REPL/TUI four-way parity and new cryptanalytic extension wiring."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest.mock import patch

from workstation.cli.parser import _dispatch_cli_subcommand, build_parser
from workstation.commands import (
    VALID_CRACK_STAGES,
    resolve_crack_preset_and_stages,
    validate_exact_cpsat_options,
    validate_prng_budget,
)
from workstation.core.workstation import TerminalWorkstation
from workstation.settings import Settings, current, set_current
from workstation.ui.repl import _parse_crack_args, _parse_running_key_scan_args, validate_solver_command


class TestWave8ExtensionsCli(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="trithemius_w8_")
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("TRITHEMIUS_LEDGER_DB", "TRITHEMIUS_BENCH_DIR", "TRITHEMIUS_VAULT_DIR")
        }
        os.environ["TRITHEMIUS_LEDGER_DB"] = os.path.join(self._tmpdir.name, "ledger.sqlite3")
        os.environ["TRITHEMIUS_BENCH_DIR"] = os.path.join(self._tmpdir.name, "bench")
        os.environ["TRITHEMIUS_VAULT_DIR"] = os.path.join(self._tmpdir.name, "vault")
        self._orig_settings = current()
        set_current(Settings())

        def _cleanup() -> None:
            set_current(self._orig_settings)
            for k, v in self._saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            self._tmpdir.cleanup()

        self.addCleanup(_cleanup)
        self.ws = TerminalWorkstation()
        self.parser = build_parser()

    def test_new_stages_and_prng_budget_parity(self) -> None:
        for st in ("quagmire", "gromark", "prng", "homophonic"):
            self.assertIn(st, VALID_CRACK_STAGES)

        resolved, err = resolve_crack_preset_and_stages("fast", ["quagmire,gromark,prng,homophonic"])
        self.assertIsNone(err)
        self.assertTrue(resolved["quagmire"])
        self.assertTrue(resolved["gromark"])
        self.assertTrue(resolved["prng"])
        self.assertTrue(resolved["homophonic"])

        self.assertIsNotNone(validate_prng_budget(-1))
        self.assertIsNotNone(validate_prng_budget(2_000_000))
        self.assertIsNone(validate_prng_budget(5000))

        parsed, r_err = _parse_crack_args(["56", "--stage", "quagmire,prng", "--prng-budget", "500"])
        self.assertIsNone(r_err)
        self.assertTrue(parsed["quagmire"])
        self.assertTrue(parsed["prng"])
        self.assertEqual(parsed["prng_budget"], 500)

        self.assertIsNotNone(validate_solver_command("/crack 56 --preset auto --stage quagmire"))

    def test_triage_falsify_crib_fuzzy_and_depth_scan_parity(self) -> None:
        # Triage --falsify
        ns_t = self.parser.parse_args(["triage", "56", "--falsify"])
        res_t = _dispatch_cli_subcommand(ns_t, self.ws, parser=self.parser)
        self.assertIn("falsification", res_t)
        self.assertIn("isomorphs", res_t)
        self.assertIsNotNone(validate_solver_command("/triage 56 --bogus"))
        self.assertIsNone(validate_solver_command("/triage 56 --falsify"))

        # Crib --fuzzy --max-skips
        ns_c = self.parser.parse_args(["crib", "56", "DIVINITY", "--fuzzy", "--max-skips", "2"])
        res_c = _dispatch_cli_subcommand(ns_c, self.ws, parser=self.parser)
        self.assertTrue(res_c["fuzzy"])
        self.assertEqual(res_c["max_skips"], 2)
        self.assertIsNotNone(validate_solver_command("/crib 56 DIVINITY --bad"))
        self.assertIsNone(validate_solver_command("/crib 56 DIVINITY --fuzzy --max-skips 2"))

        # Running-key-scan --depth
        parsed_rk, rk_err = _parse_running_key_scan_args(["18,19", "--depth", "--max-drift", "6"])
        self.assertIsNone(rk_err)
        self.assertTrue(parsed_rk["depth"])
        self.assertEqual(parsed_rk["max_drift"], 6)

    def test_exact_cpsat_validation_and_unavailable_fallback(self) -> None:
        self.assertIsNotNone(validate_exact_cpsat_options({"k_plain": 10}))
        self.assertIsNotNone(validate_exact_cpsat_options({"mode": "bad"}))
        self.assertIsNotNone(validate_exact_cpsat_options({"timeout": 99.0}))
        self.assertIsNone(validate_exact_cpsat_options({"mode": "masc_bigram", "k_plain": 29, "timeout": 10.0}))

        self.assertIsNotNone(validate_solver_command("/exact-cpsat 56 --k-plain 10"))
        self.assertIsNone(validate_solver_command("/exact-cpsat 56 --k-plain 26 --timeout 5"))

        with patch.dict(sys.modules, {"ortools": None, "ortools.sat": None, "ortools.sat.python": None}):
            ns = self.parser.parse_args(["exact-cpsat", "56", "--k-plain", "26"])
            res = _dispatch_cli_subcommand(ns, self.ws, parser=self.parser)
            self.assertEqual(res["status"], "unavailable")
            self.assertIn("ortools", res["error"])


if __name__ == "__main__":
    unittest.main()
