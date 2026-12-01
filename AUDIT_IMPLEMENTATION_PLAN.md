# Trithemius Audit — Implementation Plan

Scope: read-only audit of the GF(29) workstation. No production source was modified.
Only items below were reproduced or measured.

## 1. Verification summary

| Check | Result |
|---|---|
| Test suite (`unittest discover -s tests`, temp `TRITHEMIUS_LEDGER_DB` / `TRITHEMIUS_BENCH_DIR`) | 494 run, 1 failure (environment, see F-0) |
| Native running-key scorer vs. pure-Python reference (300 random cases, both `f_skip` modes, 3 modes, step 1–3) | 0 mismatches |
| Ledger/native/dylib SHA-256 before vs. after | identical (`vectordb/ledger.sqlite3`, `ciphers/*.dylib`) |
| Repo changes caused by audit | none (no files modified in the last 15 min outside `.git`) |

## 2. Findings

Severity: **High** = wrong results or silent data loss; **Medium** = silent failure or thread-safety violation; **Low** = parity / hygiene.

### F-0 — Test failure caused by working-tree state (Environment, not code)
- **Test:** `tests/test_layout.py:215` `test_prefer_solved_manuscript_toggle`
- **Symptom:** `AssertionError: 273 != 91`
- **Root cause:** `git status` shows `D corpus/page_56_solved.md`, `D corpus/page_57_solved.md`, `D corpus/page_73_solved.md`. The loader falls back to the raw transcript (273 symbols) when the solved page is missing.
- **Fix:** Restore the three files from git (`git checkout -- corpus/page_56_solved.md corpus/page_57_solved.md corpus/page_73_solved.md`) **only after you confirm the deletion was unintended.** No code change.
- **Test coverage:** existing test already covers it.

### F-1 — Medium: TUI worker thread touches widgets directly
- **File:** `workstation/ui/tui_dashboard.py`
- **Lines:** worker decorated at `393` (`@work(thread=True, exclusive=True)`); direct `self.query_one(...)` at `408`, and as arguments evaluated in the worker thread at `458`, `460`, `461`, `492`.
- **Root cause:** Textual widgets must be accessed on the app thread. `query_one` is evaluated in the worker before `call_from_thread` runs.
- **Reproduction:** Code-level: `query_one` appears inside the `@work(thread=True)` body. Not yet reproduced under load.
- **Fix design:** Pass a callable to `call_from_thread` that performs the lookup on the app thread, e.g. `self.call_from_thread(lambda: self.query_one("#leaderboard", DataTable).clear())`, or cache widget references in `on_mount`.
- **Test coverage:** Unit test that patches `query_one` to fail when called off the main thread and drives the worker with a stub command.

### F-2 — Medium: Ledger readers hide SQL errors and return "nothing tested"
- **File:** `agents/ledger.py`
- **Lines:** `get_tested_words` (`1067`, swallow at `1141`); `get_tested_cribs_by_mode` (`1150`, swallow at `1196`).
- **Root cause:** Broad `except Exception: pass` and `except sqlite3.Error: pass` turn any SQL failure into an empty set. The caller then re-runs cribs that were already tested.
- **Reproduction (verified):** A DB file with only an unrelated table `junk` → `get_tested_words(1) == set()` and `get_tested_cribs_by_mode(1, db_path=…) == {'sub': set(), 'beaufort': set(), 'add': set()}`, with no warning.
- **Fix design:** Catch only `sqlite3.OperationalError` with "no such table" and return empty; log other errors with `logger.warning` and re-raise or return a flagged result. Do not use `pass`.
- **Test coverage:** Test with a DB missing `canonical_attempts` (expect empty + "no such table" path) and with a corrupt/locked DB (expect a warning, not silent empty).

### F-3 — Low: REPL accepts `--zlead` for `/running-key-scan` and discards it
- **File:** `workstation/ui/repl.py`, lines `306–307`.
- **Root cause:** `elif norm_flag in ("zlead", "z-lead"): pass`. The flag is valid only for `/crack` (`224`); the CLI `running-key-scan` parser has no such flag. The REPL silently accepts an unsupported flag, violating the project rule to reject unknown flags.
- **Fix design:** Delete the branch so the flag falls through to `unknown option '--zlead'`.
- **Test coverage:** Parity test: `/running-key-scan 5 --zlead` must return the same error class as the CLI.

### F-4 — Low: REPL `/crack` accepts flags the CLI does not define
- **File:** `workstation/ui/repl.py` (`_parse_crack_args`, `metal`/`gpu` at `220`, `ane` at `222`, plus aliases `limit`, `k`, `ext-dict`, `fskip`).
- **Verified:** `workstation/cli/parser.py` has no `--metal`, `--gpu`, `--ane`, `--ext-dict` or `--fskip` for `crack` (0 matches). Only `--f-skip` exists (7 matches).
- **Root cause:** Duplicated, hand-maintained flag tables between REPL and argparse.
- **Fix design:** Derive REPL flag validation from the single source of truth (`COMMAND_SPECS` / parser), per `AGENTS.md`.
- **Test coverage:** Golden/parity test comparing the accepted flag set of each command in REPL and CLI.

### F-5 — Low: Positional page silently dropped when `--page` is also given
- **File:** `workstation/ui/repl.py`, line `314`: `page = flag_page or pos_page`.
- **Reproduction:** `/running-key-scan 5 --page 7` → page 7 is used and `5` is ignored with no message.
- **Fix design:** Reject if both are supplied and differ.
- **Test coverage:** Assert the error for conflicting page values.

### F-6 — Low: Broad `except Exception: pass` in ledger and experiment journal
- **Files:** `agents/ledger.py` (lines `87, 115, 187, 217, 360, 519, 553, 948, 1010, 1060, 1118, 1141, 1255`), `agents/experiment_journal.py` (`96, 103, 253, 697, 1068`), `ciphers/hill29.py` (`229`), `workstation/ui/tui_dashboard.py` (`184`, `195`, `321`), `workstation/ui/repl.py` (`56`).
- **Root cause:** Violates the project standard (no `try/except: pass`). Some sites hide real errors (see F-2).
- **Fix design:** Narrow exception types; log via `logger.debug` for expected-optional paths.
- **Test coverage:** Per-site unit test where the error path changes behaviour; otherwise lint rule.

## 3. Semantics to decide (no change proposed)

- **S-1: Fehu skip rule differs between two decoders.** The running-key scorer (Python `ciphers/running_key.py:153`, C `native_engine.c` `rk_scan_fskip_z29`) pauses the key when the *plaintext* is Fehu (index 0). The Vigenère interrupter decoder (`ciphers/interrupter.py:376–420`) pauses on *ciphertext* Fehu positions (pass-through). Both are internally consistent with their docstrings and the scorer's C and Python paths agree (0 mismatches). Confirm which model is intended for Liber Primus pages before changing either.

## 4. Performance

- **P-1: Ledger `_connect` overhead.** Measured `0.65 ms` per call over 300 calls on an existing DB (`agents/ledger.py`, runs DDL and PRAGMAs each call). Not a bottleneck for the workflow; do not optimise unless profiling shows it on a hot path.
- **P-2: Native running-key scan.** Converts the 841-entry bigram table to a ctypes array per chunk. Negligible against 131 072 offsets per chunk. No change.
- **Not measured:** `/crack` end-to-end, `/key-sweep`, and `scripts/benchmark.py --profile`. These require the full benchmark harness, which was not run in this pass.

## 5. Phased roadmap (for approved items only)

1. **Phase A (no-behaviour-change):** F-0 restore decision; F-6 narrowing with tests.
2. **Phase B (correctness):** F-2 ledger error surfacing with tests; F-3 and F-5 REPL parity.
3. **Phase C (parity):** F-4 single-source flag validation; add parity golden test; regenerate `tests/golden/ref/` only after all edits, per `AGENTS.md`.
4. **Phase D (threading):** F-1 TUI widget access off the worker thread, with a unit test.
5. **Open:** S-1 decision.

Each phase: write failing test first (TDD), run `./venv/bin/python -m unittest discover -s tests -v` with temp `TRITHEMIUS_LEDGER_DB` / `TRITHEMIUS_BENCH_DIR`, verify `vectordb/` SHA-256 unchanged.
