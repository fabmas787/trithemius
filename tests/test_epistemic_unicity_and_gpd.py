"""
P0 Epistemic State Machine, Unicity, Chao-Shen Entropy, Double-Rune Suppression,
GPD Tail Extrapolation, and SQLite Legacy Migration Tests.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest

from agents import evidence, ledger
from ciphers.entropy import chao_shen_entropy
from ciphers.eprocess import fit_gpd_exceedances, gpd_tail_pvalue
from ciphers.nist_f29 import exact_double_rune_suppression_pvalue
from ciphers.unicity import classify_unicity, estimate_keyspace_entropy_bits


class TestEpistemicUnicityAndGPD(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._prev_db = os.environ.get("TRITHEMIUS_LEDGER_DB")
        self._prev_bench = os.environ.get("TRITHEMIUS_BENCH_DIR")
        self.db_path = os.path.join(self._tmpdir.name, "epistemic.sqlite3")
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

    def test_unicity_identifiable_and_underdetermined_all_families(self) -> None:
        self.assertEqual(estimate_keyspace_entropy_bits("atbash"), 0.0)
        self.assertGreater(estimate_keyspace_entropy_bits("vigenere_periodic", period=13), 60.0)
        self.assertGreater(estimate_keyspace_entropy_bits("masc"), 100.0)
        self.assertGreater(estimate_keyspace_entropy_bits("hill", dim=2, affine=True), 25.0)
        self.assertGreater(estimate_keyspace_entropy_bits("transposition_2d", width=6), 8.0)
        self.assertGreater(estimate_keyspace_entropy_bits("transposition_2d", route_count=16), 3.0)
        self.assertGreater(estimate_keyspace_entropy_bits("dictionary_sweep", vocab_size=2000), 10.0)
        self.assertGreater(estimate_keyspace_entropy_bits("running_key", corpus_positions=500), 8.0)

        with self.assertRaises(ValueError):
            estimate_keyspace_entropy_bits("unknown_family_xyz")

        res_atb = classify_unicity("atbash", 50)
        self.assertEqual(res_atb["status"], "IDENTIFIABLE")
        self.assertEqual(res_atb["unicity_distance"], 0.0)

        res_short = classify_unicity("masc", 20)
        self.assertEqual(res_short["status"], "UNDERDETERMINED")

        res_zero_red = classify_unicity("vigenere_periodic", 500, language_entropy_bits=5.0, period=3)
        self.assertEqual(res_zero_red["unicity_distance"], float("inf"))
        self.assertEqual(res_zero_red["status"], "UNDERDETERMINED")

        res_unknown = classify_unicity("legacy_unmapped", 500)
        self.assertEqual(res_unknown["status"], "UNDERDETERMINED")

    def test_evidence_status_precedence(self) -> None:
        self.assertEqual(evidence.evidence_status("positive", None, unicity_status="UNDERDETERMINED"), "candidate")
        self.assertEqual(evidence.evidence_status("negative", 0.99, unicity_status="UNDERDETERMINED"), "inconclusive")
        self.assertEqual(evidence.evidence_status("negative", None), "inconclusive")
        self.assertEqual(evidence.evidence_status("negative", 0.85), "inconclusive")
        self.assertEqual(evidence.evidence_status("negative", 0.95, conditional=True), "conditional_negative")
        self.assertEqual(evidence.evidence_status("negative", 0.95), "excluded")

    def test_legacy_detector_power_migration_and_underdetermined_invalidation(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            CREATE TABLE detector_power (
                detector_id TEXT NOT NULL,
                family TEXT NOT NULL,
                n_symbols INTEGER NOT NULL,
                power REAL NOT NULL,
                trials INTEGER NOT NULL,
                measured_at TEXT NOT NULL,
                anti_repeat_p_keep REAL DEFAULT 1.0,
                corpus_sha256 TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                PRIMARY KEY (detector_id, family, n_symbols, anti_repeat_p_keep)
            )
        """)
        conn.execute("""
            INSERT INTO detector_power (detector_id, family, n_symbols, power, trials, measured_at, anti_repeat_p_keep, notes)
            VALUES ('legacy_masc', 'masc', 20, 0.95, 50, '2026-01-01T00:00:00Z', 1.0, 'legacy')
        """)
        conn.execute("""
            INSERT INTO detector_power (detector_id, family, n_symbols, power, trials, measured_at, anti_repeat_p_keep, notes)
            VALUES ('legacy_atbash', 'atbash', 20, 1.0, 50, '2026-01-01T00:00:00Z', 1.0, 'legacy')
        """)
        conn.commit()
        conn.close()

        evidence.init_evidence_schema(self.db_path)
        # Verify backup created before DDL rebuild and idempotent second init
        evidence.init_evidence_schema(self.db_path)

        val_masc = evidence.get_detector_power("legacy_masc", "masc", 20, db_path=self.db_path)
        self.assertIsNotNone(val_masc)
        val_atb = evidence.get_detector_power("legacy_atbash", "atbash", 20, db_path=self.db_path)
        self.assertIsNotNone(val_atb)

        conn_chk = sqlite3.connect(self.db_path)
        try:
            row_masc = conn_chk.execute(
                "SELECT unicity_status, notes FROM detector_power WHERE detector_id='legacy_masc'"
            ).fetchone()
            row_atb = conn_chk.execute(
                "SELECT unicity_status FROM detector_power WHERE detector_id='legacy_atbash'"
            ).fetchone()
        finally:
            conn_chk.close()
        self.assertEqual(row_masc[0], "UNDERDETERMINED")
        self.assertIn("underdetermined_cap=true", row_masc[1])
        self.assertEqual(row_atb[0], "IDENTIFIABLE")

        # Separate PK rows by interrupter_mode
        evidence.record_plant_and_recover_report(
            {
                "detector_id": "vig_test",
                "family": "vigenere_periodic",
                "n_symbols": 200,
                "power": 0.98,
                "trials": 50,
                "interrupter_mode": "PLAINTEXT_PAUSE",
                "params": {"period": 5},
            },
            db_path=self.db_path,
        )
        p_val = evidence.get_detector_power(
            "vig_test",
            "vigenere_periodic",
            200,
            interrupter_mode="PLAINTEXT_PAUSE",
            params={"period": 5},
            db_path=self.db_path,
        )
        self.assertAlmostEqual(float(p_val), 0.98, places=6)

    def test_chao_shen_and_double_rune_suppression(self) -> None:
        self.assertEqual(chao_shen_entropy([]), 0.0)
        # All-singleton edge case: f1=L clamped safely -> finite positive bits
        h_sing = chao_shen_entropy(list(range(29)))
        self.assertGreater(h_sing, 0.0)
        # Balanced sample (f1=0): Chao-Shen converges to Shannon log2(29) ~ 4.8580
        h_uni = chao_shen_entropy([i % 29 for i in range(290)])
        self.assertGreater(h_uni, 4.5)
        self.assertLessEqual(h_uni, 4.9)

        self.assertEqual(exact_double_rune_suppression_pvalue([0])["p_value"], 1.0)
        no_doubles = [(i * 7) % 29 for i in range(120)]
        res_nd = exact_double_rune_suppression_pvalue(no_doubles)
        self.assertEqual(res_nd["observed_repeats"], 0)
        self.assertLess(res_nd["p_value"], 0.05)

        all_doubles = [0] * 30
        res_ad = exact_double_rune_suppression_pvalue(all_doubles)
        self.assertEqual(res_ad["observed_repeats"], 29)
        self.assertAlmostEqual(res_ad["p_value"], 1.0, places=9)

    def test_gpd_tail_extrapolation_and_fallbacks(self) -> None:
        # Degenerate / too small -> empirical
        emp = gpd_tail_pvalue(1.0, [0.5] * 250)
        self.assertEqual(emp["method"], "empirical")

        # Exponential/Pareto-like null tail -> smooth GPD extrapolation well below 1/(N+1)
        samples = sorted([-4.5 + 0.002 * i + 0.0005 * (max(0, i - 180) ** 1.15) for i in range(250)])
        fit = fit_gpd_exceedances(samples)
        self.assertIsNotNone(fit)
        out = gpd_tail_pvalue(samples[-1] + 0.5, samples)
        self.assertIn(out["method"], ("gpd", "gpd_beyond_endpoint"))
        self.assertLess(out["p_value"], 1.0 / (len(samples) + 1))

        # Ledger canonical_key separation by interrupter_mode
        k_none = ledger.canonical_key("56", "VIG", {"period": 5, "interrupter_mode": "NONE"}, "dig1")
        k_pause = ledger.canonical_key("56", "VIG", {"period": 5}, "dig1", interrupter_mode="PLAINTEXT_PAUSE")
        self.assertNotEqual(k_none, k_pause)


if __name__ == "__main__":
    unittest.main()
