"""
Workstation Settings — Single source of truth for runtime configuration.
Zero external dependencies (stdlib only).
"""

import os
from dataclasses import dataclass
from typing import Optional


@dataclass
class Settings:
    """Runtime workstation settings and active hardware profiles."""
    low_spec: bool = False

    @classmethod
    def from_env_and_args(
        cls,
        low_spec: Optional[bool] = None,
    ) -> "Settings":
        env_low_spec = os.environ.get("TRITHEMIUS_LOW_SPEC", "false").lower() in ("true", "1", "yes")
        is_low_spec = low_spec if low_spec is not None else env_low_spec
        return cls(low_spec=is_low_spec)


_CURRENT_SETTINGS: Optional[Settings] = None


def current() -> Settings:
    """Retrieve the global active Settings singleton."""
    global _CURRENT_SETTINGS
    if _CURRENT_SETTINGS is None:
        _CURRENT_SETTINGS = Settings.from_env_and_args()
    return _CURRENT_SETTINGS


def set_current(s: Settings):
    """Set the active Settings singleton."""
    global _CURRENT_SETTINGS
    _CURRENT_SETTINGS = s
