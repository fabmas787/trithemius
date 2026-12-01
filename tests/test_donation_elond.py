import math
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from agents import evidence, ledger


def _brute_force_donation_elond(e_values, delta: float):
    """Reference brute-force implementation of Donation e-LOND (Eq. 8)."""
    history = []  # list of (e_val, gamma_i, rejected)
    results = []
    for idx, e_val in enumerate(e_values):
        t = idx + 1
        gamma_t = 6.0 / (math.pi ** 2 * (t ** 2))
        r_prev = sum(1 for _, _, rej in history if rej)
        w_bar = 0.0
        for e_i, gamma_i, rej_i in history:
            if rej_i:
                contrib = gamma_i * max(
                    0.0, min(1.0, e_i - 1.0 / (delta * gamma_i * (r_prev + 1)))
                )
            else:
                contrib = gamma_i * min(1.0, e_i)
            w_bar += contrib

        num = delta * gamma_t * (r_prev + 1)
        denom = 1.0 - delta * (r_prev + 1) * w_bar
        alpha_t = 1.0 if denom <= num else (num / denom)
        threshold_e = 1.0 / alpha_t
        rejected = bool(float(e_val) >= threshold_e)
        history.append((float(e_val), gamma_t, rejected))
        results.append(
            {
                "scope_step": t,
                "gamma_t": gamma_t,
                "wealth_donated": w_bar,
                "alpha_t": alpha_t,
                "threshold_e": threshold_e,
                "rejected": rejected,
            }
        )
    return results


class TestDonationELOND(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmpdir.name, "test_ledger.sqlite3")

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_brute_force_50_steps(self):
        # Mix of small, moderate, and large e-values across 50 steps
        e_values = [
            0.5 if i % 5 != 0 else (500.0 if i % 10 == 0 else 2500.0)
            for i in range(1, 51)
        ]
        expected = _brute_force_donation_elond(e_values, delta=0.01)

        for idx, e_val in enumerate(e_values):
            res = ledger.evaluate_and_record_donation_elond(
                scope="page_56:vigenere",
                page=56,
                family="vigenere",
                e_value=e_val,
                delta=0.01,
                db_path=self.db_path,
            )
            exp = expected[idx]
            self.assertEqual(res["scope"], "page_56:vigenere")
            self.assertEqual(res["scope_step"], exp["scope_step"])
            self.assertAlmostEqual(res["delta"], 0.01, places=12)
            self.assertAlmostEqual(res["gamma_t"], exp["gamma_t"], places=12)
            self.assertAlmostEqual(res["wealth_donated"], exp["wealth_donated"], places=12)
            self.assertAlmostEqual(res["alpha_t"], exp["alpha_t"], places=12)
            self.assertAlmostEqual(res["threshold_e"], exp["threshold_e"], places=12)
            self.assertEqual(res["rejected"], exp["rejected"])
            self.assertTrue(res["supfdr_controlled"])

    def test_singularity_free_when_wealth_exhausts_denominator(self):
        # Large delta + e_value >= 1.0 causes delta * (r_prev + 1) * w_bar >= 1.0
        res1 = ledger.evaluate_and_record_donation_elond(
            scope="singularity_scope",
            page="page_01_runes.md",
            family="caesar",
            e_value=10.0,
            delta=0.9,
            db_path=self.db_path,
        )
        self.assertTrue(res1["rejected"])

        # Step 2: w_bar > 0, r_prev = 1, delta * 2 * w_bar can exceed 1.0
        for _ in range(5):
            res = ledger.evaluate_and_record_donation_elond(
                scope="singularity_scope",
                page="01",
                family="caesar",
                e_value=10.0,
                delta=0.9,
                db_path=self.db_path,
            )
            self.assertGreater(res["alpha_t"], 0.0)
            self.assertLessEqual(res["alpha_t"], 1.0)
            self.assertGreaterEqual(res["threshold_e"], 1.0)

    def test_independent_scopes_and_canonical_page(self):
        r_a1 = ledger.evaluate_and_record_donation_elond(
            scope="scope_a",
            page="corpus/page_56_runes.md",
            family="vigenere",
            e_value=1.2,
            db_path=self.db_path,
        )
        r_b1 = ledger.evaluate_and_record_donation_elond(
            scope="scope_b",
            page=57,
            family="autokey",
            e_value=2.5,
            db_path=self.db_path,
        )
        r_a2 = ledger.evaluate_and_record_donation_elond(
            scope="scope_a",
            page=56,
            family="vigenere",
            e_value=0.8,
            db_path=self.db_path,
        )
        self.assertEqual(r_a1["scope_step"], 1)
        self.assertEqual(r_b1["scope_step"], 1)
        self.assertEqual(r_a2["scope_step"], 2)

        conn = sqlite3.connect(self.db_path)
        pages = [
            row[0]
            for row in conn.execute(
                "SELECT page FROM online_e_stream ORDER BY row_id ASC"
            ).fetchall()
        ]
        conn.close()
        self.assertEqual(pages, ["56", "57", "56"])

    def test_concurrent_threadpool_safety(self):
        def worker(i: int):
            return ledger.evaluate_and_record_donation_elond(
                scope="concurrent_scope",
                page=10,
                family="vigenere",
                e_value=1.0 + 0.1 * i,
                delta=0.05,
                db_path=self.db_path,
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(20)))

        steps = sorted(r["scope_step"] for r in results)
        self.assertEqual(steps, list(range(1, 21)))

    def test_evidence_record_plant_and_recover_donation_rejected(self):
        report = {
            "detector_id": "ic_z29",
            "family": "vigenere",
            "n_symbols": 120,
            "power": 0.92,
            "trials": 100,
            "notes": "baseline",
        }
        evidence.record_plant_and_recover_report(
            report,
            db_path=self.db_path,
            donation_rejected=True,
        )
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT notes FROM detector_power WHERE detector_id = 'ic_z29'"
        ).fetchone()
        conn.close()
        self.assertIsNotNone(row)
        self.assertIn("donation_rejected=True", row[0])

        power = evidence.get_detector_power(
            "ic_z29", "vigenere", 120, db_path=self.db_path
        )
        self.assertAlmostEqual(power, 0.92, places=6)


if __name__ == "__main__":
    unittest.main()
