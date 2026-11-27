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


if __name__ == "__main__":
    unittest.main()
