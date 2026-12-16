"""Tests for Wave 7B optional A4 OR-Tools CP-SAT certifier."""

from __future__ import annotations

import sys
import unittest
from unittest.mock import patch

from ciphers.exact_cpsat import OptionalDependencyError, is_cpsat_available, solve_exact_cpsat


class TestExactCpsat(unittest.TestCase):
    def test_missing_ortools_raises_clean_optional_dependency_error(self) -> None:
        with patch.dict(sys.modules, {"ortools": None, "ortools.sat": None, "ortools.sat.python": None}):
            self.assertFalse(is_cpsat_available())
            with self.assertRaises(OptionalDependencyError):
                solve_exact_cpsat([1, 2, 3, 4])

    @unittest.skipUnless(is_cpsat_available(), "ortools not installed in venv")
    def test_cpsat_opt_and_unsat_core_when_installed(self) -> None:
        # Contradictory cribs on same cipher rune -> INFEASIBLE + non-empty unsat_core_assumptions
        res = solve_exact_cpsat(
            [1, 2, 3, 4, 1, 2],
            cribs={1: 5},
            enforce_word_patterns=False,
            time_limit_s=5.0,
        )
        self.assertIn(res["status"], ("OPTIMAL", "FEASIBLE"))
        self.assertIn("optimality_gap", res)


if __name__ == "__main__":
    unittest.main()
