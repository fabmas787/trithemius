# workstation/ui

## Overview
Presentation and interactive shell layer providing deterministic console formatting, machine-readable JSON rendering, the interactive text REPL, and the Textual TUI dashboard.

## Interface
- `ConsoleRenderer` (`formatters.py`): Pure-Python terminal formatter exposing `COMMAND_DOCS`, `print_command_list()`, `print_help()`, and `print_*` methods for all cryptanalytic and system results.
- `JsonRenderer` (`json_renderer.py`): Interchangeable JSON formatter exposing `render_json()`, `print_json()`, and `print_*` methods matching `ConsoleRenderer`.
- REPL (`repl.py`): `run_repl(self, ui_mode=None)`, `validate_solver_command(command)`, and `dispatch_repl_command(self, raw, progress_callback=None, cancel_event=None)`.
- Textual TUI (`tui_dashboard.py`, `tui_styles.tcss`): `CommandSuggester`, `HeaderBar`, and `TrithemiusApp` with 2-tab workspace (`Console & Assistant` / `Solver & Calculation Trace`), live `DataTable` leaderboard, `RichLog` calculation trace, and `@work(thread=True)` worker execution.

## Invariants
- `ConsoleRenderer.print_crack` truncates `plaintext_latin` previews to 56 characters, branches on `diagnostic_tool` for P3 summaries, and renders `Unicity: UNDERDETERMINED` or non-`'NONE'` `interrupter_mode` only when applicable; `JsonRenderer` emits full un-truncated payloads.
- `validate_solver_command` validates `/crack`, `/running-key-scan`, `/key-sweep`/`/keysweep`, `/hill`, `/sbox`, and `/nist-f29` arguments before `TrithemiusApp` switches to the Solver tab.
- REPL argument parsers reject unknown flags and invalid numeric bounds explicitly without swallowing errors.
- `TrithemiusApp.run_worker_thread` uses `_ConsoleStream` so only worker-thread writes (never main-thread writes) are forwarded via `call_from_thread(...)`, guarded by `self.is_running`.

## Side Effects
- `ConsoleRenderer` and `JsonRenderer` write formatted output or JSON to `sys.stdout` or the configured `stream`.
- `repl.py` invokes `os.system("clear" | "cls")` on `/clear`, configures `readline` completion, and records cryptanalytic runs via `agents.experiment_journal.record_experiment_run`.
- `TrithemiusApp` probes `corpus/` and Metal/ANE availability in a background thread on mount, redirects `sys.stdout`/`sys.stderr` during worker execution, and mutates Textual UI widgets.

## Verification
- Run: `./venv/bin/python -m pytest`
