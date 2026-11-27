"""
Unit tests for performance harness safety and golden master normalization.
"""

import os
import gc
import sys
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from scripts.benchmark import time_callable
from tests.golden.record import normalize


class TestBenchmarkSafety(unittest.TestCase):
    """Test suite ensuring benchmark timing harness safety and metric completeness."""

    def test_gc_state_restored_on_exception(self) -> None:
        def raising_callable() -> None:
            raise RuntimeError("Synthetic benchmark fault")

        initial_gc_state = gc.isenabled()
        with self.assertRaises(RuntimeError):
            time_callable(raising_callable, iterations=5, warmup=1)

        self.assertEqual(gc.isenabled(), initial_gc_state)

    def test_benchmark_metrics_structure(self) -> None:
        def harmless_work() -> int:
            return sum(x * x for x in range(50))

        metrics = time_callable(harmless_work, iterations=15, warmup=2)
        for key in ("p50_ms", "p95_ms", "min_ms", "max_ms", "mean_ms", "iterations"):
            self.assertIn(key, metrics)
        self.assertGreaterEqual(metrics["p95_ms"], metrics["p50_ms"])
        self.assertGreaterEqual(metrics["max_ms"], metrics["p95_ms"])
        self.assertGreaterEqual(metrics["p50_ms"], metrics["min_ms"])
        self.assertEqual(metrics["iterations"], 15)


class TestGoldenMasterNormalization(unittest.TestCase):
    """Test diagnostic normalization in golden master subprocess runner."""

    def test_onnx_and_runtime_telemetry_stripped(self) -> None:
        raw = "2026-01-01 [W:onnxruntime:Default] noise\nreal output\n"
        self.assertIn("real output", normalize(raw))


class TestBenchmarkCLIExecution(unittest.TestCase):
    """Ensure standalone scripts/benchmark.py CLI runs without TypeError or repo writes."""

    def test_benchmark_cli_runs_isolated(self) -> None:
        import subprocess
        import tempfile

        script_path = os.path.join(BASE_DIR, "scripts", "benchmark.py")
        hist_path = os.path.join(BASE_DIR, "vectordb", "bench_history.jsonl")
        before_size = os.path.getsize(hist_path) if os.path.exists(hist_path) else -1

        with tempfile.TemporaryDirectory() as tmpdir:
            env = {**os.environ, "TRITHEMIUS_BENCH_DIR": tmpdir}
            proc = subprocess.run(
                [sys.executable, script_path],
                cwd=BASE_DIR,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
            self.assertIn("TRITHEMIUS PERFORMANCE BENCHMARK", proc.stdout)
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, "bench_history.jsonl")))

        after_size = os.path.getsize(hist_path) if os.path.exists(hist_path) else -1
        self.assertEqual(before_size, after_size)


if __name__ == "__main__":
    unittest.main()
