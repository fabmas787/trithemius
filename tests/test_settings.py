import unittest
from workstation.settings import Settings, current, set_current
import config


class TestSettingsSingleSourceOfTruth(unittest.TestCase):
    """Verify bidirectional synchronization between Settings and legacy config."""

    def setUp(self):
        self.original_settings = current()
        set_current(Settings.from_env_and_args(low_spec=False))

    def tearDown(self):
        set_current(self.original_settings)

    def test_settings_to_config_propagation(self):
        s = current()
        s.low_spec = True
        self.assertTrue(config.LOW_SPEC_MODE)

    def test_config_setter_to_settings_propagation(self):
        config.LOW_SPEC_MODE = True
        self.assertTrue(current().low_spec)


if __name__ == "__main__":
    unittest.main()
