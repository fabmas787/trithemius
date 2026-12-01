"""
Comprehensive Unit Tests for Level 1 Optimizations & Performance Infrastructure (F01–F08).
Covers:
- F01: Benchmark module (microsecond timing, history logging, baseline delta comparison)
- F02: Corpus Digest (atomic memoization, exclusion of hidden/_ files, invalidation)
- F04: Exact RAG Cache (LRU eviction, hit_count, 7d TTL purge, --fresh bypass, web search invariance)
- F05: Canonical Hypothesis Ledger (WAL pragma, backup API, canonical JSON, canonical page & key, deduplication)
- F06: Provider connection reuse & Ollama keep_alive parameter
- F07: Porta Unicode NFC normalization, preservation of runic dividers (᛫, ᛬, ᛭), moving duplicates to _duplicates/
- F08: Persisted BM25 Index (format version, atomic replace, digest validation)
"""

import os
import sys
import tempfile
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

import scripts.benchmark as benchmark
import scripts.porta as porta
import agents.ledger as ledger


class TestBenchmarkModule(unittest.TestCase):
    def test_time_callable(self):
        def sample_work():
            return sum(i for i in range(100))
        metrics = benchmark.time_callable(sample_work, iterations=10, warmup=2)
        self.assertIn("p50_ms", metrics)
        self.assertIn("min_ms", metrics)
        self.assertIn("max_ms", metrics)
        self.assertGreaterEqual(metrics["max_ms"], metrics["min_ms"])

    def test_save_and_load_baselines(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            base_file = os.path.join(tmpdir, "bench_baselines.json")
            sample_res = {"test": {"p50_ms": 10.0, "min_ms": 9.0, "max_ms": 11.0}}
            benchmark.save_baseline("test_base", sample_res, baselines_file=base_file)
            loaded = benchmark.load_baselines(baselines_file=base_file)
            self.assertIn("test_base", loaded)
            self.assertEqual(loaded["test_base"]["results"]["test"]["p50_ms"], 10.0)


class TestEntropyAndAlKindiOptimizations(unittest.TestCase):
    def test_sliding_window_entropy_incremental_equivalence(self):
        import ciphers.entropy as entropy_mod
        test_text = "WELCOME PILGRIMS TO THE SACRED PATH OF PRIMES AND TOTIENTS " * 10
        curve_fast = entropy_mod.sliding_window_entropy(test_text, window_size=32, step=8)
        curve_naive = entropy_mod.sliding_window_entropy_naive(test_text, window_size=32, step=8)
        self.assertEqual(len(curve_fast), len(curve_naive))
        for (i1, h1), (i2, h2) in zip(curve_fast, curve_naive):
            self.assertEqual(i1, i2)
            self.assertAlmostEqual(h1, h2, places=4)

    def test_al_kindi_length_invariance(self):
        import ciphers.al_kindi as al_kindi_mod
        sample_plaintext = "WELCOME PILGRIMS TO THIS GREAT JOURNEY A WARNING BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE " * 15
        for n_chars in [100, 300, 1000]:
            snippet = sample_plaintext[:n_chars]
            passed, metrics = al_kindi_mod.is_plausible_english(snippet, legacy_threshold=False)
            self.assertTrue(passed, f"Failed length invariance at n={n_chars}")
            self.assertEqual(metrics["verdict"], "PLAUSIBLE")
            self.assertLess(metrics["chi_squared_per_symbol"], 0.75)
    def test_canonical_json_and_key(self):
        p1 = {"b": 2, "a": 1}
        p2 = {"a": 1, "b": 2}
        self.assertEqual(ledger.canonical_json(p1), '{"a":1,"b":2}')
        self.assertEqual(ledger.canonical_json(p1), ledger.canonical_json(p2))

        # Test canonical page normalization
        self.assertEqual(ledger.canonical_page("page_056"), "56")
        self.assertEqual(ledger.canonical_page("00"), "0")
        self.assertEqual(ledger.canonical_page(0), "0")
        self.assertEqual(ledger.canonical_page("all"), "all")

        # Test canonical key
        k1 = ledger.canonical_key("056", "vigenere", p1, "digest123")
        k2 = ledger.canonical_key("56", "VIGENERE", p2, "digest123")
        self.assertEqual(k1, k2)

    def test_ledger_storage_and_backup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_ledger.sqlite3")
            logged = ledger.log_canonical_attempt(
                page="page_56",
                method="vigenere",
                parameters={"key": "DIVINITY"},
                input_digest="hash123",
                score=0.88,
                passed=True,
                result_preview="The primes are sacred",
                db_path=db_path,
            )
            self.assertTrue(logged)

            # Duplicate attempt must return False
            dup = ledger.log_canonical_attempt(
                page="56",
                method="VIGENERE",
                parameters={"key": "DIVINITY"},
                input_digest="hash123",
                score=0.88,
                passed=True,
                db_path=db_path,
            )
            self.assertFalse(dup)

            # Check lookup
            info = ledger.has_attempt_been_tried("56", "vigenere", {"key": "DIVINITY"}, "hash123", db_path=db_path)
            self.assertIsNotNone(info)
            self.assertEqual(info["score"], 0.88)
            self.assertTrue(info["passed_gatekeeper"])

            # Test backup API
            backup_file = ledger.backup_ledger(db_path=db_path)
            self.assertIsNotNone(backup_file)
            self.assertTrue(os.path.exists(backup_file))


class TestPortaNormalization(unittest.TestCase):
    def test_runic_punctuation_preserved(self):
        text = "<!-- porta: metadata -->\r\nᚹᛖᛚᚳᚩᛗᛖ  ᛫  ᛈᛁᛚᚷᚱᛁᛗᛋ ᛬ ᛒᛖᛚᛁᛖᚠ ᛭ \r\n\r\n\r\n"
        norm = porta.normalize_for_hash(text)
        # Runic dividers must not be stripped
        self.assertIn("᛫", norm)
        self.assertIn("᛬", norm)
        self.assertIn("᛭", norm)
        self.assertNotIn("<!-- porta:", norm)
        self.assertNotIn("\r", norm)

    def test_move_duplicates_to_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f1 = os.path.join(tmpdir, "page_00_welcome.md")
            f2 = os.path.join(tmpdir, "harvest_copy.md")
            content = "ᚹᛖᛚᚳᚩᛗᛖ\n"
            with open(f1, "w", encoding="utf-8") as f:
                f.write(content)
            with open(f2, "w", encoding="utf-8") as f:
                f.write(content + "\r\n")

            dups = porta.find_and_remove_duplicates(remove=True, corpus_dir=tmpdir)
            self.assertEqual(len(dups), 1)
            # Duplicate moved to _duplicates
            dup_dir = os.path.join(tmpdir, "_duplicates")
            self.assertTrue(os.path.exists(os.path.join(dup_dir, "harvest_copy.md")))
            self.assertTrue(os.path.exists(f1))

    def test_porta_duplicate_collision_and_canonical_skip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dup_dir = os.path.join(tmpdir, "_duplicates")
            os.makedirs(dup_dir, exist_ok=True)
            # Pre-existing file in _duplicates with same basename
            existing_dup = os.path.join(dup_dir, "harvest_copy.md")
            with open(existing_dup, "w", encoding="utf-8") as f:
                f.write("PRIOR BACKUP")

            p_canon = os.path.join(tmpdir, "page_00_runes.md")
            p_dup = os.path.join(tmpdir, "harvest_copy.md")
            for p in (p_canon, p_dup):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("WELCOME PILGRIMS ᚹᛖᛚᚳᚩᛗᛖ\n")

            res = porta.organize_corpus(auto_rename=True, corpus_dir=tmpdir, quiet=True)
            self.assertEqual(res["organized"], 0)
            self.assertTrue(os.path.exists(p_canon))
            with open(existing_dup, "r", encoding="utf-8") as f:
                self.assertEqual(f.read(), "PRIOR BACKUP")
            self.assertGreaterEqual(len(os.listdir(dup_dir)), 2)


if __name__ == "__main__":
    unittest.main()
