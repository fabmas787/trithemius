# Trithemius — Liber Primus Research Workstation

A 100% offline, terminal-centric $\text{GF}(29)$ cryptanalysis workstation for investigating the Cicada 3301 mystery and the *Liber Primus*.

Each core module is named after a historical cryptographer, philosopher, or scholar whose work matches its purpose:
- **Trithemius** (Johannes Trithemius, 1462–1516): Father of Western steganography & cryptography — Unified terminal workstation (`trithemius.py`) & service coordinator.
- **Agrippa** (Heinrich Cornelius Agrippa, 1486–1535): Occult philosopher & numerologist — 29-rune Gematria Primus & sacred number theory.
- **Kasiski** (Friedrich Kasiski, 1805–1881): Pioneer of polyalphabetic cryptanalysis — Modulo-29/26 Vigenère solvers & keystream generators.
- **Al-Kindi** (Abu Yusuf Al-Kindi, 801–873): Inventor of frequency analysis — Length-invariant KL divergence, reduced $\chi^2_\nu$, and n-gram statistical gatekeeper.
- **Zimmermann** (Phil Zimmermann, b. 1954): Creator of PGP — Native RFC 4880 v4 OpenPGP + RSA signature verification (`7A35090F`).
- **Porta** (Giambattista della Porta, 1535–1615): Renaissance author of *De Furtivis Literarum Notis* — Corpus classifier, standardized renaming & SHA-256 deduplication.

---

## Architecture Overview

```text
[Master Transcript & Curated Corpus] ──► [scripts/split_master_transcript.py]
                                                          │
                                                          ▼
                                                 [corpus/ Directory]
                                                          │
                         ┌────────────────────────────────┴────────────────────────────────┐
                         ▼                                                                 ▼
               [scripts/porta.py]                                                  [ciphers/opsec.py]
          (Classify & Dedup, 0 Network)                                       (PGP 7A35090F Verification)
                         │                                                                 │
                         └────────────────────────────────┬────────────────────────────────┘
                                                          ▼
                                     [vectordb/ (SQLite Ledger & Cached Tables)]
                                                          │
                                                          ▼
                                     [Trithemius Terminal Workstation & TUI]
                                      (trithemius.py / workstation/ / ciphers/)
```

> [!NOTE]
> **100% Offline & Deterministic Pipeline**: Corpus indexing, cryptanalysis, hardware acceleration, and hypothesis tracking operate completely offline with zero external network dependencies, zero LLM runtime overhead, and deterministic reproducible outputs.

### Key Components
1. **`trithemius.py`, `pyproject.toml` & `workstation/`** — Unified terminal cryptanalytic workstation (`./venv/bin/trithemius` CLI entrypoint or `python3 trithemius.py`) featuring an interactive **Textual TUI Dashboard** (`--tui`), a readline **REPL**, direct **CLI subcommands**, unattended batch runner (`workstation/services/batch_crack_service.py`), optional `trithemius.toml` runtime defaults, and machine-readable **`--json`** output, with **37 canonical commands** in `workstation/commands.py`.
2. **`corpus/`** — Curated Liber Primus rune transcripts (`page_XX_runes.md`), solved page references (`page_XX_solved.md`), page metadata index (`pages_index.json`), and philosophical reference literature (`reference_texts/`).
3. **`wordlists/`** — Deduplicated uppercase English wordlists (`00_sacred_lexicon.txt`, `01_english_dictionary.txt`, `02_english_ngrams_extra.txt`) totaling **1,248,755** words via `get_extended_dictionary()` for `/key-sweep` and T-table sweeps.
4. **`scripts/split_master_transcript.py`** — Partitions the master Liber Primus runic transcription into standardized per-page rune files while preserving delimiters.
5. **`scripts/porta.py`** — Corpus librarian (page number detection, standardized file naming, and SHA-256 deduplication).
6. **`scripts/normalize_runes.py`** — Futhorc rune normalization (`᛫`, `᛬`, `᛭`) and OCR cleanup.
7. **`scripts/solve_canonical.py`** — Standalone solver and formal verifier for all 9 historically solved Liber Primus pages.
8. **`scripts/totient_stream.py`** — Standalone encoder/decoder for the Prime Totient Stream Cipher ($\phi(p) = p - 1 \pmod{29}$) with cleartext Fehu pause (`--f-skip`) support.
9. **`scripts/cryptanalyze_page56.py`** — Exhaustive cascade solver for Page 56 / 73 (offset Euler totients, Pisano orbits in $\mathbb{F}_{29}$, syntactic interrupter Vigenère, and SQLite ledger logging).
10. **`scripts/benchmark.py`** — Microsecond-precision latency benchmarking (including F-skip Viterbi, skip-aware beam, and MASC beam micro-benchmarks), baseline comparison, and `cProfile` hotspot profiling.
11. **`scripts/export_experiments.py`** — Exports SQLite ledger experiment summaries to the `Trithemius-Knowledge/` Obsidian vault.
12. **`ciphers/` (40 Python modules + 3 C/Obj-C sources) & `trithemius_rs/` (5 Rust modules)** — Complete $\text{GF}(29)$ cryptanalysis suite:
    - `agrippa.py` (29-rune Gematria Primus + Futhorc dual-reading wiki orthography `to_wiki_reading()`), `kasiski.py`, `al_kindi.py`, `solved_pages.py`, `entropy.py`, `opsec.py`, `zimmermann.py`, `provenance.py`
    - `taxonomy.py` (10-stage automated cascade solver + deferred ledger writes + Donation e-LOND online FDR), `solvers_ext.py` (selective Fehu-skip DP, autokey, columnar transposition, rail-fence, MASC simulated annealing, Trithemius progressive/word-reset sweeps)
    - `unicity.py`, `sprt.py`, `eprocess.py`, `difference.py`, `lagcoinc.py`, `interrupter.py`, `running_key.py`, `affine.py`, `fingerprint.py`, `container.py`, `layout.py`, `lexicon.py`, `keymap.py`, `hash_hunt.py`, `telemetry.py`
    - `hill29.py` ($\text{GL}_d(\mathbb{F}_{29})$ Hill/Affine Hill), `spectral_sbox.py`, `spectral_masc.py` (5/6-gram Stupid Backoff + Generalized Skip Kneser-Ney GLM + MASC beam search), `book_xor.py`, `lattice29.py`, `nist_f29.py`, `oracle_eval.py`, `segmentation.py`, `skip_beam.py`, `transposition_2d.py`, `stego_dct.py` (`stego_dct_native.c`, OutGuess 0.2 / JSteg / F5 JPEG DCT & whitespace steganalysis)
    - **Hardware Acceleration**: `metal_accel.py` (`metal_engine.m`, Apple Silicon Metal GPU with ARC, ABI v3), `ane_engine.py` (Apple Neural Engine via CoreML), `native_accel.py` (`native_engine.c`, Tier-2 C99/clang GIL-free kernels, ABI v4), and `rust_accel.py` (`trithemius_rs/`, Tier-2C PyO3/rayon native Rust kernels for packed-u32 N-gram LM, MASC beam + 2-opt, skip-aware beam, and exact F-skip Viterbi, `abi3-py310`), all with transparent pure-Python/NumPy CPU fallbacks.
13. **`agents/`** — Bayesian epistemic evidence ledger (`evidence.py`), persistent SQLite deduplication & batch-checkpoint ledger with compressed `TestedKeySet` bitsets (`ledger.py`), and Obsidian experiment journal sync (`experiment_journal.py`).

---

## Installation by Operating System

Trithemius includes **1-click automated setup and launch scripts** for both **macOS/Linux** and **Windows**, which verify prerequisites, create a `venv` virtual environment, and install all dependencies from `requirements.txt`.

### macOS & Linux (Apple Silicon, Intel, or x86_64)

#### 1. Prerequisites
- **Python 3.10 – 3.13** (Python 3.11 recommended via Homebrew on macOS for optimal compatibility):
  ```bash
  brew install python@3.11
  ```
- **NumPy $\ge 1.24.0$** (included in `requirements.txt`): Enables Apple Silicon Metal GPU acceleration, Apple Neural Engine (CoreML), and FFT lag-coincidence calculations.

#### 2. Automated Setup (1-Click)
From the project root directory, run:
```bash
./install.sh
```
The script will:
- Locate a compatible Python interpreter (3.10–3.13).
- Create the isolated virtual environment `venv/`.
- Install all dependencies from `requirements.txt`.
- Compile optional local native acceleration libraries (`ciphers/native_engine.dylib` when `clang` is available, `ciphers/metal_engine.dylib` on macOS, and the Tier-2C Rust extension `trithemius_rs` when `cargo` and `maturin` are installed).

#### 3. Launch the Workstation
```bash
./start.sh
```

---

### Windows (10/11 — CPU / Pure Python)

#### 1. Prerequisites
- **Python $\ge 3.10$**: Download the installer from [python.org/downloads](https://www.python.org/downloads/).
  > **Important**: During Python installation, check **"Add python.exe to PATH"**.

#### 2. Automated Setup (1-Click)
Double-click `install.bat` (or run `install.bat` in Command Prompt / PowerShell). It detects Python, creates `venv\`, and installs `requirements.txt`.

#### 3. Launch the Workstation
Double-click `start.bat` (or run `start.bat` from Command Prompt / PowerShell).

---

### Manual Installation (Cross-Platform)

```bash
# 1. Create and activate a virtual environment (Python 3.10 - 3.13)
# macOS/Linux:
python3 -m venv venv
source venv/bin/activate

# Windows (CMD or PowerShell):
python -m venv venv
venv\Scripts\activate

# 2. Install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 3. Launch the Terminal Workstation
python3 trithemius.py
```

> [!IMPORTANT]
> **Python & Hardware Acceleration Notes**:
> - **Python $\ge 3.10$**: The codebase uses modern generic type hints (e.g. `frozenset[str]`) and native modular inverse arithmetic (`pow(base, -1, mod)`).
> - **NumPy $\ge 1.24.0$**: Enables Apple Silicon Metal GPU compute shaders, Apple Neural Engine (CoreML) scoring, and FFT autocorrelation/lag-coincidence. Without NumPy, pure-Python standard library fallbacks are used automatically.
> - **C99 Native Acceleration**: `ciphers/native_accel.py` compiles `ciphers/native_engine.c` with `clang` for GIL-free $\mathbb{Z}_{29}$ running-key scans, batch trigram+AC scoring, MASC SA, and sliding-window entropy, falling back to Python/NumPy if unavailable.
> - **Rust Tier-2C Acceleration (`trithemius_rs`)**: Optional PyO3/rayon native crate (`VIRTUAL_ENV="$PWD/venv" ./venv/bin/python -m maturin develop --release -m trithemius_rs/Cargo.toml`) accelerating packed-u32 N-gram LMs, MASC beam search + 2-opt polish, skip-aware beam decoding, and exact F-skip Viterbi. Set `TRITHEMIUS_NO_RUST=1` to force the pure-Python path.

---

## Guide 1: Using the Terminal Workstation (`trithemius.py`)

Trithemius operates as a high-performance **Terminal Workstation** with three interface modes:
1. **Textual TUI Dashboard** (auto-launched on interactive TTYs when `textual` is installed, or forced with `--tui`): 3-pane split interface with live telemetry header, Console / Solver & Live Calculation Trace tabs, and command bar with inline auto-completion.
2. **Classic Interactive REPL** (forced with `--no-tui`): `trithemius>` prompt with GNU readline tab-completion and command history.
3. **Direct CLI & Headless JSON**: Execute any subcommand directly from the shell, optionally with `--json` for machine-readable output.

```bash
./venv/bin/trithemius                # Launch TUI (or REPL if non-TTY / --no-tui)
./venv/bin/trithemius --no-tui       # Launch classic text REPL
./venv/bin/trithemius status --json  # Direct CLI with JSON output (global flags work before or after subcommands)
```

### Workstation Commands (37 Registered Commands)

- **Corpus Navigation & Maintenance**:
  - `/corpus <page|organize|split|normalize>`: Unified corpus namespace (`/corpus page 56`, `/corpus organize [--dedup]`, `/corpus split [--dry-run] [--force]`, `/corpus normalize <input> [-o FILE]`).
  - `/page <page_num>`: Inspect metadata, raw Futhorc runes, and English transcription preview for a page (e.g. `/page 56`, `/page 00`, `/page 73`).
  - `/organize [--dedup]`: Deduplicate and classify corpus files via Porta.

- **Gematria & Classical Ciphers**:
  - `/gematria <runes_or_latin>`: Bidirectional Latin/Futhorc transliteration, sacred prime sum (2..109), primality test, prime factorization, Euler totient $\phi(n)$, and Atbash reflection.
  - `/atbash <target> [--shift N]`: Atbash reflection in $\mathbb{F}_{29}$ with optional Caesar shift (e.g. `/atbash 00`, `/atbash 06 --shift 3` for Koan 1).
  - `/vigenere <enc|dec> <target> <key> [--f-skip] [--skip-indices ...]`: Modulo-29 (Futhorc) or Modulo-26 (Latin) Vigenère cipher with cleartext Fehu keystream pauses (`--f-skip`) and Al-Kindi statistical verification.
  - `/totient-stream` (alias `/totient`) `<enc|dec> <target> [--offset N] [--f-skip] [--skip-indices ...] [--no-separators] [-o FILE] [-q] [--no-log]`: Prime Totient Stream Cipher ($\phi(p_k) = p_k - 1 \pmod{29}$) with offset and Fehu pause support (e.g. `/totient-stream dec 71 --f-skip`).
  - `/solve [page_id|all] [--verbose] [--no-log]`: Execute and verify all 9 canonical solved Liber Primus pages (e.g. `/solve welcome`, `/solve 71`, `/solve all`).

- **Advanced Cryptanalysis & Statistical Rigor**:
  - `/crack <target> [--preset auto|fast|standard|deep|exhaustive] [--stage STAGE,...] [--timeout SEC] [--top-k N] [--seed N] [--interrupter-mode MODE]`: 10-stage $\text{GF}(29)$ cascade solver with presets (`auto` runs 4-tier adaptive escalation), composable `--stage` overrides (`deep`, `compound`, `f-skip`, `rotations`, `anti-repeat`, `route-2d`, `sbox`, `extended-dict`, `randomize`, `hill:2|3|4`), dual-reading Futhorc wiki orthography (`plaintext_latin_wiki`), and advanced statistical/crib tuning flags (`/help crack --advanced`). Global hardware/output flags (`--no-metal`, `--no-ane`, `--low-spec`, `--json`) apply across commands.
  - `/algebraic <target> [--max-degree N] [--max-monomials N] [--timeout SEC] [--seed N]`: Bounded Macaulay/XL algebraic solver over $\text{GF}(29)$ on JSON polynomial systems.
  - `/rsa-audit <target> [--max-steps N] [--timeout SEC] [--seed N]`: Bounded RSA/OpenPGP audit (Wiener, Fermat, Pollard $\rho$/$p-1$, Batch GCD).
  - `/ecc-stream <target> [--ecc-prime P] [--ecc-curve A,B] [--max-steps N] [--timeout SEC] [--seed N]`: Bounded short-Weierstrass $E(\mathbb{F}_p)$ coordinate keystream sweep.
  - `crack-batch [--timeout SEC] [--pages SPEC] [--dry-run] [--max-pages N] [--resume] [--batch-id ID] [--retry-timed-out] [--export-report] [--seed N] [--no-metal] [--no-ane] [--json]` (CLI only): Unattended sequential batch sweep across unsolved `corpus/page_XX_runes.md` files with per-page `spawn` timeout isolation, crash-safe SQLite checkpointing, Benjamini-Hochberg cross-page FDR reconciliation, and atomic JSON/Markdown reports in `reports/`.
  - `/key-sweep` (alias `/keysweep`) `<target> [--wordlist FILE] [--mode sub|add|beaufort] [--period N] [--f-skip] [--rotations] [--variants] [--top-k N] [--force] [--no-metal]`: Batch-test large wordlists or the full **1,248,755-word** extended dictionary using Metal GPU acceleration and compressed `TestedKeySet` deduplication in `vectordb/ledger.sqlite3`.
  - `/triage <target>`: Statistical triage classifying cipher family (unigram IC, normalized $\kappa = 29 \cdot \text{IC}$, bigram IC, conditional entropy).
  - `/period <target> [max_period]`: Consensus key-length estimation combining Kasiski weighted GCD voting, difference periodogram comb filtering, and column IoC.
  - `/crib <target> <crib_word>`: Crib dragging with $\mathbb{F}_{29}$ Berlekamp-Massey linear complexity and $O(1)$ stream hash bank matching.
  - `/layout [target|calibrate]`: Layout side-channel mutual information analysis (word/line lengths, separators `᛫`, `᛬`, `᛭`, Fehu positions) with Miller-Madow bias correction and Besag-Clifford Monte Carlo null testing.
  - `/running-key <page> <text_file> [--mode sub|add|beaufort] [--f-skip] [--offset N]`: $\text{GF}(29)$ running-key decryption against reference literature.
  - `/running-key-scan <page> [--ref-dir DIR] [--step N] [--top-k N] [--force] [--f-skip]`: Sliding-window scan across all works in `corpus/reference_texts/` with $O(1)$ `batch_digest` deduplication.
  - `/lexicon [phrases|words|extended|all] [--limit N]`: Inspect curated philosophical phrases, master vocabulary, and the extended dictionary.
  - `/hill <text_filepath_or_page> [--dim N] [--no-affine] [--phase-all] [--top-k N]`: Ciphertext-only projective $\text{GL}_d(\mathbb{F}_{29})$ Hill and Affine Hill solver.
  - `/sbox <text_filepath_or_page> [--top-k N]`: Disjoint non-linear $\mathbb{F}_{29}$ S-Box sweep (inverse, power, Möbius).
  - `/stego-dct <filepath> [--no-native] [--incompat]`: Fridrich OutGuess 0.2 JPEG DCT, incompatible-block detection (`--incompat`), and text whitespace steganalysis.
  - `/nist-f29 <text_filepath_or_page> [--dim 4] [--perm 200]`: Calibrated $\text{GF}(29)$ matrix-rank binomial and AR(1) blue-noise FFT suite.
  - `/oracle <text_filepath_or_page> [--surrogates 100] [--calibrated-controls]`: 5-register runic statistical oracle (Modern/Archaic English, Latin, Vowel-Dropped, Greek) with optional calibrated control & split-half generalization gaps.

- **OpSec, Epistemic Ledger & Telemetry**:
  - `/opsec <target>`: Authenticate Cicada 3301 PGP signature (`7A35090F`), inspect container headers, and compute alphabet-aware Shannon entropy $H(X)$.
  - `/ledger [page_id_or_word]`: Inspect persistent SQLite attempt records, deduplication counts, and substring hypothesis matches.
  - `/hardware` (aliases `/gpu`, `/metal`, `/ane`): Query and benchmark Apple Silicon Metal GPU throughput (M keys/sec) and Apple Neural Engine status.
  - `/explain` (alias `/trace`): Inspect step-by-step mathematical calculation events and formulas from the last solver run.
  - `/profile [standard|low-spec]`, `/status`, `/bench [--profile] [--compare BASELINE] [--save-baseline NAME] | /bench calibrate [options]`, `/export [options]`, `/clear`, `/help [command] [--advanced]`, `/exit` (`/quit`): Hardware memory profile, offline telemetry, microsecond benchmarking & power calibration, Obsidian vault export, manual, and session control.

---

## Guide 2: Standalone Solvers & Corpus Tools

### 1. Canonical Solved Pages Suite (`scripts/solve_canonical.py`)
Verifies and reproduces all 9 historically solved *Liber Primus* pages:
```bash
python3 scripts/solve_canonical.py          # Verify all 9 canonical solved pages
python3 scripts/solve_canonical.py welcome  # Solve/inspect Welcome
python3 scripts/solve_canonical.py 56       # Solve/inspect An End (56.jpg / LP 73)
python3 scripts/solve_canonical.py --json   # Machine-readable JSON output
```

### 2. Prime Totient Stream Cipher (`scripts/totient_stream.py`)
Implements the $\phi(p_k) = p_k - 1 \pmod{29}$ stream cipher with cleartext Fehu pause (`--f-skip`) support:
```bash
python3 scripts/totient_stream.py dec corpus/page_71_runes.md --f-skip
python3 scripts/totient_stream.py dec "ᚪᚾ᛫ᛖᚾᛞ..." --offset 0
python3 scripts/totient_stream.py enc "AN END WITHIN THE DEEP WEB" --f-skip
```

### 3. Page 56 Cascade Cryptanalysis (`scripts/cryptanalyze_page56.py`)
Evaluates the 273-rune transcript of Page 56 against three prioritized hypotheses (offset Euler totients, Pisano recurrence orbits in $\mathbb{F}_{29}$, and syntactic interrupter / clause-reset Vigenère) with Monte Carlo surrogate testing and SQLite ledger persistence:
```bash
python3 scripts/cryptanalyze_page56.py
python3 scripts/cryptanalyze_page56.py --top-k 10
python3 scripts/cryptanalyze_page56.py --json --no-log
```

### 4. Corpus Organizer (`scripts/porta.py`)
Reorganizes, classifies, and deduplicates `corpus/` files at **0% VRAM**:
- **Content Classification**: Detects Liber Primus page numbers and rune signatures.
- **Standardized Naming**: Normalizes irregular filenames into consistent `page_XX_*.md` names.
- **SHA-256 Deduplication**: Moves identical duplicates to `corpus/_duplicates/` while preserving `pages_index.json`.
```bash
python3 scripts/porta.py          # Classify, rename, and deduplicate
python3 scripts/porta.py --dedup  # Run duplicate cleanup only
```

---

## Recommended Offline Research Workflow

1. **Partition the Master Transcript** (if updated from raw transcription):
   ```bash
   python3 scripts/split_master_transcript.py
   ```
2. **Organize & Deduplicate the Corpus (Porta)**:
   ```bash
   python3 scripts/porta.py
   ```
3. **Launch the Workstation**:
   ```bash
   python3 trithemius.py
   ```
   Or invoke commands directly: `python3 trithemius.py solve all` or `python3 trithemius.py crack 56`.

---

## Canonical Solved Pages Reference

Trithemius verifies all 9 historically solved pages documented on the Uncovering Cicada wiki ([How the solved pages were solved](https://uncovering-cicada.fandom.com/wiki/How_the_solved_pages_of_the_Liber_Primus_were_solved)):

1. **Page 00** (`01.jpg`): Atbash in $\mathbb{F}_{29}$ ($C_i \to (28 - C_i) \pmod{29}$).
2. **Welcome** (`03.jpg - 04.jpg`): Modulo-29 Vigenère with key `DIVINITY` and cleartext Fehu pauses (F-skips).
3. **Some wisdom** (`05.jpg`): Direct Gematria Primus transliteration.
4. **Koan 1** (`06.jpg - 09.jpg`): Atbash followed by Caesar shift $+3$ in $\mathbb{F}_{29}$ (self-inverse involution).
5. **The loss of divinity** (`10.jpg - 13.jpg`): Direct Gematria Primus transliteration.
6. **Koan 2** (`14.jpg - 15.jpg`): Modulo-29 Vigenère with key `FIRFUMFERENFE` and cleartext F-skips.
7. **An instruction** (`16.jpg`): Direct Gematria Primus transliteration.
8. **An end** (`56.jpg` / LP `73.jpg`): Prime Totient Stream Cipher ($C_i \to (C_i - (p_i - 1)) \pmod{29}$) with F-skip at index 56.
9. **Parable** (`57.jpg`): Direct Gematria Primus transliteration.

```bash
python3 trithemius.py solve
python3 trithemius.py solve welcome
python3 trithemius.py atbash 00
python3 trithemius.py atbash 04 --shift 3
python3 trithemius.py vigenere dec 01 DIVINITY --f-skip
python3 trithemius.py totient-stream dec 71 --f-skip
```

---

## Verification & Regression Test Suite

Run the full unit and integration test suite (**554 tests across 63 test modules**, Python $\ge 3.10$):
```bash
./venv/bin/python -m unittest discover -s tests
```

---

## Local Interface & Invariants

Root entrypoint (`trithemius.py`) acts as a lightweight, lazy-loading CLI/REPL/TUI facade:
- `trithemius.py:BASE_DIR`, `CORPUS_DIR`, `DB_DIR`: Project root, `corpus/`, and `vectordb/` path constants.
- `trithemius.py:__getattr__(name)`: PEP 562 lazy exports for `TerminalWorkstation`, `ConsoleRenderer`, and `COMMAND_DOCS` without eager imports of heavy cipher/UI modules.
- `trithemius.py:__main__`: Ensures `BASE_DIR` is on `sys.path` and delegates to `workstation.cli.parser:main()`.

## Subdirectories & System Boundaries

- **agents**: [./agents/README.md](./agents/README.md) — Persistent SQLite cryptanalytic accounting (`ledger.py`, `TestedKeySet`, Donation e-LOND online FDR, resumable batch checkpoints), statistical evidence tracking (`evidence.py`), and Obsidian-exported experiment journaling (`experiment_journal.py`).
- **ciphers**: [./ciphers/README.md](./ciphers/README.md) — Offline GF(29) cryptanalysis, statistical rigor, steganalysis, and hardware-accelerated solver package (40 Python modules + 3 native C/Objective-C sources).
- **scripts**: [./scripts/README.md](./scripts/README.md) — Standalone CLI utilities and operational harnesses for corpus ingestion/deduplication, canonical and exploratory cryptanalysis, microsecond benchmarking, and Obsidian vault export.
- **trithemius_rs**: [./trithemius_rs/README.md](./trithemius_rs/README.md) — Native Rust `cdylib` PyO3/maturin extension crate (`abi3-py310`) accelerating GF(29) N-gram language modeling and MASC/skip-aware/Viterbi decoders.
- **workstation**: [./workstation/README.md](./workstation/README.md) — Unified terminal workstation package providing declarative command metadata (`commands.py`), runtime settings (`settings.py`), and subpackages (`cli`, `core`, `services`, `ui`).

## Global Invariants

- **Canonical 29-Rune GF(29) Alphabet**: `ciphers/agrippa.py` (`RUNE_TABLE`, indices `0..28`, primes `2..109`) is the single source of truth; keys are converted to rune shift indices before periodic indexing or rotation rather than slicing Latin strings (which splits digraphs `TH`, `ING`, `EO`, `OE`, `AE`, `IA`, `IO`, `EA`).
- **Orthography Separation**: `agrippa.decode_runes` emits canonical transliteration; `FUTHORC_VARIANT_MAP` is applied only at presentation (`to_wiki_reading`) and statistical scoring (`al_kindi._wiki_reading`), never in the cipher/index layer.
- **Single Validation Source of Truth**: `workstation/commands.py` (`COMMAND_SPECS`, `CRACK_PRESETS`, `VALID_CRACK_STAGES`, `resolve_crack_preset_and_stages()`, `validate_crack_auto_conflicts`, `validate_crack_p3_options`) governs CLI (`workstation/cli/parser.py`), REPL (`workstation/ui/repl.py`), and Textual TUI (`workstation/ui/tui_dashboard.py`); invalid, conflicting, or unknown flags are rejected explicitly while preserving `< 50 ms` CLI cold start via lazy P3/Rust loading.
- **Normalized Ledger & Dynamic Paths**: `agents/ledger.py:canonical_page()` normalizes all page identifiers before indexing or checkpointing; `TRITHEMIUS_LEDGER_DB` and `TRITHEMIUS_BENCH_DIR` resolve dynamically via getter helpers while honoring direct module-attribute monkeypatches.
- **Pure-Python / NumPy Fallbacks**: Native C99 (`ciphers/native_engine.c`), Metal (`ciphers/metal_engine.m`), CoreML (`ciphers/ane_engine.py`), and Rust (`trithemius_rs/`) backends degrade transparently to pure-Python/NumPy CPU paths when disabled or unavailable.

## Global Side Effects

- **Local Filesystem & Corpus**: Reads `corpus/`, `wordlists/`, and reference texts with zero network calls; corpus maintenance scripts (`scripts/porta.py`, `scripts/split_master_transcript.py`) move duplicates to `corpus/_duplicates/` and write `corpus/page_XX_runes.md` atomically.
- **SQLite Ledger & Checkpoints**: `agents/ledger.py` and `agents/evidence.py` initialize/migrate `vectordb/ledger.sqlite3` in WAL mode, write timestamped `.bak` backups before legacy migrations, and commit batch/attempt records.
- **Experiment Journal & Reports**: `agents/experiment_journal.py` writes Markdown notes into `Trithemius-Knowledge/Experiments/`; `workstation/services/batch_crack_service.py` writes atomic JSON/Markdown reports to `reports/`; `scripts/benchmark.py` writes telemetry to `vectordb/`.
- **On-Demand Native Compilation & Subprocesses**: `ciphers/native_accel.py`, `ciphers/metal_accel.py`, and `ciphers/stego_dct.py` compile `.dylib` artifacts atomically via `clang`; `batch_crack_service.py` spawns isolated `multiprocessing` workers.

## System Verification

- Run: `./venv/bin/python -m unittest discover -s tests`
- Run (Rust extension): `cargo test --manifest-path trithemius_rs/Cargo.toml`
