#!/usr/bin/env python3
"""
Trithemius — Unified Terminal Cryptanalytic Workstation.
Backward-compatible entrypoint facade.
Named for Johannes Trithemius (1462–1516), father of steganography and cryptography.
"""

import os
import sys

# Ensure project root is in sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from workstation.cli.parser import main, build_parser, cli_dispatch

CORPUS_DIR = os.path.join(BASE_DIR, "corpus")
DB_DIR = os.path.join(BASE_DIR, "vectordb")


def __getattr__(name: str):
    if name in ("TerminalWorkstation", "ConsoleRenderer"):
        from workstation.core import workstation as _ws
        return getattr(_ws, name)
    if name == "COMMAND_DOCS":
        from workstation.ui.formatters import ConsoleRenderer
        return ConsoleRenderer.COMMAND_DOCS
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    sys.exit(main())
