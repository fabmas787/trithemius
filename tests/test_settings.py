import os
import unittest
from unittest.mock import patch
from workstation.settings import Settings, current, set_current
from workstation.core.workstation import TerminalWorkstation


class TestSettingsSingleSourceOfTruth(unittest.TestCase):
    """Verify workstation.settings single source of truth and profile propagation."""

    def setUp(self):
        self.original_settings = current()
        set_current(Settings.from_env_and_args(low_spec=False))

    def tearDown(self):
        set_current(self.original_settings)

    def test_from_env_and_args_low_spec_override(self):
        with patch.dict(os.environ, {"TRITHEMIUS_LOW_SPEC": "1"}):
            s = Settings.from_env_and_args()
            self.assertTrue(s.low_spec)
            s_override = Settings.from_env_and_args(low_spec=False)
            self.assertFalse(s_override.low_spec)

    def test_workstation_and_profile_update_settings_singleton(self):
        ws = TerminalWorkstation(low_spec=True)
        self.assertTrue(ws.low_spec)
        self.assertTrue(current().low_spec)

        ws.run_profile("standard")
        self.assertFalse(ws.low_spec)
        self.assertFalse(current().low_spec)

        ws.run_profile("low-spec")
        self.assertTrue(ws.low_spec)
        self.assertTrue(current().low_spec)

    def test_benchmark_dir_monkeypatch_and_corrupt_json_guard(self):
        import tempfile
        import scripts.benchmark as bm

        with tempfile.TemporaryDirectory() as tmp:
            orig_bench = bm.BENCH_DIR
            try:
                bm.BENCH_DIR = tmp
                self.assertEqual(bm.get_bench_dir(), tmp)
                bfile = os.path.join(tmp, "bench_baselines.json")
                with open(bfile, "w", encoding="utf-8") as f:
                    f.write("{corrupt json")
                with self.assertRaises(ValueError):
                    bm.save_baseline("new", {"a": {"p50_ms": 1.0, "min_ms": 1.0, "max_ms": 1.0}})
            finally:
                bm.BENCH_DIR = orig_bench


if __name__ == "__main__":
    unittest.main()
