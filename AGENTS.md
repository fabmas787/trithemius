# Trithemius Workstation — Engineering & Cryptanalytic Invariants

## Runtime & Environment
- Run Python via `./venv/bin/python` with repo-relative paths only; never hardcode machine-local paths (`/Users/...`) in code, tests, or scripts.
- Never commit generated runtime state (`vectordb/ledger.sqlite3*`, `*.bak`, `*.dylib`, `*.so`, `.DS_Store`, `.env`). Verify gitignored state paths are unchanged after tests via SHA-256 checksums, not `git status` alone.
- Resolve mutable paths (`TRITHEMIUS_LEDGER_DB`, `TRITHEMIUS_BENCH_DIR`) dynamically via getter helpers (`agents.ledger.get_db_path()`, `scripts.benchmark.get_history_file()`), using `Optional[str] = None` defaults while preserving direct module-attribute monkeypatches.

## Z_29 / GF(29) Cryptanalytic Correctness
- Preserve the canonical 29-rune *Gematria Primus* alphabet (`ciphers/agrippa.py`). Never slice or cyclically rotate keys in Latin strings (which splits digraphs `TH`, `ING`, `EO`, `OE`, `AE`, `IA`, `IO`, `EA`); convert keys to rune shift indices first and align periodic shifts modulo period `p`.
- Match canonical solved pages against raw encrypted transcripts (`prefer_solved=False`) and derived shift streams verified round-trip against `SOLVED_PAGES_REGISTRY`.

## CLI, REPL & Textual TUI Parity
- Maintain a single validation source of truth across `workstation/commands.py`, `workstation/cli/parser.py`, `workstation/ui/repl.py`, and `workstation/ui/tui_dashboard.py`. Reject invalid or unknown flags explicitly; never swallow `ValueError` or skip unknown tokens.
- Validate solver arguments *before* switching TUI tabs. Inside `@work(thread=True)` workers (`tui_dashboard.py`), never forward non-worker or main-thread `sys.stderr`/`sys.stdout` writes to `app.call_from_thread(...)`.
- Whenever CLI `--help`, REPL `/help`, `CommandSpec`, or `StatusResult` changes intentionally, regenerate `tests/golden/ref/` in an isolated temp `TRITHEMIUS_LEDGER_DB` / `TRITHEMIUS_BENCH_DIR` and inspect `git diff tests/golden/ref/`.
- Standard `/crack` terminal output truncates `plaintext_latin` previews to 56 characters (`workstation/ui/formatters.py`); pass `--json` when full candidate plaintexts are required.
- Re-record `tests/golden/ref/` (`./venv/bin/python tests/golden/record.py`) only *after* all code edits are finalized so golden files never capture transient errors.

## Corpus & Ledger Page Nomenclature
- Keep `corpus/` page files standardized as `page_XX_runes.md` or `page_XX_solved.md` (zero-padded 2-digit `00`–`73`) with `# Liber Primus — Page XX: ...` and `<!-- cicada:page=XX -->` headers; name external scrapes with `harvest_...` prefixes.
- Normalize all ledger `page` identifiers via `agents.ledger.canonical_page()` (including `log_attempt()`), stripping quotes, paths, extensions, and trailing flags so attempts are never fragmented across keys.

## Native C99 & GPU Fallbacks
- Keep pure-Python / `numpy=None` and missing-`.dylib` CPU fallbacks functional. In C99 fixed-capacity tables (`ciphers/native_engine.c`), avoid stale tombstones (use Knuth backward-shift deletion and bounds checks) and compile shared libraries atomically via temp file + `os.replace`.
