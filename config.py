"""
Config — legacy shim providing a read/write view onto workstation.settings.current().
"""

import os
import sys
import types

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class _LegacyConfig(types.ModuleType):
    """Dynamic module proxy redirecting legacy config attributes to workstation.settings.current()."""

    @property
    def LOW_SPEC_MODE(self) -> bool:
        from workstation.settings import current
        return current().low_spec

    @LOW_SPEC_MODE.setter
    def LOW_SPEC_MODE(self, val: bool):
        from workstation.settings import current
        current().low_spec = bool(val)


_orig_mod = sys.modules[__name__]
_proxy = _LegacyConfig(__name__)
_proxy.__dict__.update(_orig_mod.__dict__)
_proxy.__file__ = __file__
sys.modules[__name__] = _proxy
