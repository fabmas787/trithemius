"""
Workstation domain services package.
"""

__all__ = [
    "CipherService",
    "CorpusService",
    "SystemService",
]


def __getattr__(name: str):
    if name == "CipherService":
        from .cipher_service import CipherService
        return CipherService
    if name == "CorpusService":
        from .corpus_service import CorpusService
        return CorpusService
    if name == "SystemService":
        from .system_service import SystemService
        return SystemService
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
