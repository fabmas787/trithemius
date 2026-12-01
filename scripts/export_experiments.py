#!/usr/bin/env python3
"""Export recorded experiment runs from the SQLite ledger into the Obsidian vault."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

_BASE_DIR = Path(__file__).resolve().parent.parent
if str(_BASE_DIR) not in sys.path:
    sys.path.insert(0, str(_BASE_DIR))

from agents.experiment_journal import export_experiments_to_vault


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for experiment vault export."""
    parser = argparse.ArgumentParser(
        description="Export experiment_runs from SQLite ledger to Obsidian vault Markdown notes."
    )
    parser.add_argument("--db-path", default=None, help="Path to SQLite ledger DB (default: TRITHEMIUS_LEDGER_DB or vectordb/ledger.sqlite3)")
    parser.add_argument("--vault-dir", default=None, help="Path to Obsidian vault directory (default: TRITHEMIUS_VAULT_DIR or Trithemius-Knowledge)")
    parser.add_argument("--run-id", action="append", dest="run_ids", default=None, help="Specific run_id to export (repeatable)")
    parser.add_argument("--method", default=None, help="Filter by method name")
    parser.add_argument("--outcome", default=None, help="Filter by outcome (running, completed, failed, interrupted)")
    parser.add_argument("--since", default=None, help="Filter runs with started_at >= ISO timestamp")
    parser.add_argument("--include-sweeps", action="store_true", help="Also export sweep_summaries rows")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON summary")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for exporting experiments to the Obsidian vault."""
    args = build_parser().parse_args(argv)
    summary = export_experiments_to_vault(
        db_path=args.db_path,
        vault_dir=args.vault_dir,
        run_ids=args.run_ids,
        method=args.method,
        outcome=args.outcome,
        since=args.since,
        include_sweeps=args.include_sweeps,
    )
    if args.as_json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"Exported {summary['exported_runs']} experiment run(s) "
            f"and {summary['exported_sweeps']} sweep(s) to {summary['vault_dir']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
