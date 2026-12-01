"""Unit tests for Wave 0 epistemic rigor, corpus pinning, JSON export, and 64-bit Miller-Rabin."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from agents.evidence import (
    evidence_status,
    get_detector_power,
    init_evidence_schema,
    record_detector_power,
    record_plant_and_recover_report,
)
from agents.ledger import compute_corpus_manifest_sha256, export_ledger_json
from ciphers.agrippa import is_emirp_mr64, is_prime, is_prime_mr64


class TestWave0EpistemicAndMR64(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="trithemius_w0_")
        self.addCleanup(self._tmp.cleanup)
        self.db_path = os.path.join(self._tmp.name, "ledger.sqlite3")

    def test_conditional_negative_status(self) -> None:
        self.assertEqual(evidence_status("negative", 0.99, conditional=True), "conditional_negative")
        self.assertEqual(evidence_status("positive", 0.20, conditional=True), "candidate")
        self.assertEqual(evidence_status("negative", 0.95, conditional=False), "excluded")
        self.assertEqual(evidence_status("negative", 0.50, conditional=False), "inconclusive")

    def test_idempotent_schema_migration_and_report_persistence(self) -> None:
        # Simulate pre-Wave-0 table lacking new columns
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """
            CREATE TABLE detector_power (
                detector_id TEXT NOT NULL,
                family TEXT NOT NULL,
                n_symbols INTEGER NOT NULL,
                power REAL NOT NULL,
                trials INTEGER NOT NULL,
                measured_at TEXT NOT NULL,
                PRIMARY KEY (detector_id, family, n_symbols)
            );
            """
        )
        conn.commit()
        conn.close()

        # Run migration twice to ensure idempotency
        init_evidence_schema(self.db_path)
        init_evidence_schema(self.db_path)

        conn = sqlite3.connect(self.db_path)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(detector_power)").fetchall()}
        conn.close()
        self.assertTrue({"anti_repeat_p_keep", "corpus_sha256", "notes"}.issubset(cols))

        record_plant_and_recover_report(
            {
                "detector_id": "skip_beam",
                "family": "anti_repeat_stream",
                "n_symbols": 200,
                "power": 0.95,
                "trials": 20,
                "anti_repeat_p_keep": 0.18,
                "notes": "planted test",
            },
            db_path=self.db_path,
            corpus_sha256="abc123",
        )
        self.assertAlmostEqual(get_detector_power("skip_beam", "anti_repeat_stream", 200, db_path=self.db_path), 0.95)

    def test_corpus_manifest_and_export_ledger_json(self) -> None:
        manifest = compute_corpus_manifest_sha256()
        self.assertGreater(manifest["file_count"], 50)
        self.assertEqual(len(manifest["manifest_sha256"]), 64)
        self.assertEqual(manifest["manifest_sha256"], compute_corpus_manifest_sha256()["manifest_sha256"])

        record_detector_power("mr_test", "stream", 100, 0.92, 25, db_path=self.db_path, corpus_sha256=manifest["manifest_sha256"])
        out_json = Path(self._tmp.name) / "LEDGER.json"
        exported = export_ledger_json(out_json, db_path=self.db_path)
        self.assertTrue(out_json.is_file())
        parsed = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(parsed["corpus_manifest"]["manifest_sha256"], manifest["manifest_sha256"])
        self.assertEqual(len(parsed["detector_power"]), 1)
        self.assertEqual(exported["detector_power"][0]["detector_id"], "mr_test")

    def test_is_prime_mr64_and_emirp(self) -> None:
        # Cross-check against is_prime on small range
        for n in range(0, 500):
            self.assertEqual(is_prime_mr64(n), is_prime(n), f"Mismatch at {n}")

        # Carmichael & strong pseudoprimes must be rejected
        for comp in (561, 1105, 1729, 2465, 2821, 6601, 8911, 341550071728321):
            self.assertFalse(is_prime_mr64(comp), f"Carmichael/pseudoprime {comp} accepted")

        # Large 64-bit primes: 2^61 - 1 (Mersenne M61) and 18446744073709551557 (largest < 2^64)
        self.assertTrue(is_prime_mr64((1 << 61) - 1))
        self.assertTrue(is_prime_mr64(18446744073709551557))
        self.assertFalse(is_prime_mr64(18446744073709551559))

        with self.assertRaises(ValueError):
            is_prime_mr64(1 << 64)

        self.assertTrue(is_emirp_mr64(761))
        self.assertTrue(is_emirp_mr64(1033))
        self.assertFalse(is_emirp_mr64(131))  # palindrome prime is not emirp
        self.assertFalse(is_emirp_mr64(2))


if __name__ == "__main__":
    unittest.main()
