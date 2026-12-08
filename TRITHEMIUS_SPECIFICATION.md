# Trithemius Cryptanalytic Workstation: Technical Specification & Feature Synthesis

This document provides a comprehensive technical overview of the Trithemius cryptanalytic workstation, detailing its architecture, cryptographic subsystems, corpus utilities, hardware acceleration, and persistence layers. It is designed to provide complete context for engineers and cryptanalysts reviewing, auditing, or contributing to the project.

---

## 1. System Overview & Core Philosophy

Trithemius is a 100% offline, terminal-centric cryptanalytic research workstation purpose-built for investigating the Cicada 3301 mystery and deciphering the unsolved pages of the *Liber Primus* manuscript. Named after Johannes Trithemius (1462–1516), the Benedictine abbot who authored *Steganographia* and *Polygraphia*, the software combines classical Renaissance polyalphabetic cryptanalysis, sacred number theory, statistical hypothesis testing, and native hardware acceleration.

All corpus processing, cryptanalysis, hardware-accelerated sweeps, and SQLite attempt tracking operate deterministically with zero external network calls or LLM runtime dependencies.

---

## 2. Architecture & Component Inventory

The codebase is organized into modular libraries, each named after a historical scholar or cryptographer whose historical contributions match the component's domain.

```mermaid
flowchart TD
    subgraph UI ["Interface Layer"]
        CLI["CLI Subcommands & Batch Runner (trithemius.py, batch_crack_service.py)"]
        REPL["Interactive Terminal REPL (workstation/ui/repl.py)"]
        TUI["Textual TUI Dashboard (workstation/ui/tui_dashboard.py)"]
    end

    subgraph CoreEngine ["Cryptanalytic & Math Engines (CPU / Metal GPU / ANE / C99 / Rust)"]
        Agrippa["Agrippa (ciphers/agrippa.py)\nGematria Primus, Wiki Dual-Reading & Sacred Math"]
        Kasiski["Kasiski (ciphers/kasiski.py)\nMod-29/26 Vigenère & Keystreams"]
        AlKindi["Al-Kindi (ciphers/al_kindi.py)\nKL Divergence, Chi-Squared & N-Gram Gatekeeper"]
        Taxonomy["Taxonomy & Ciphers (ciphers/taxonomy.py + 39 modules + trithemius_rs)\nGF(29) Solver Suite & Hardware Accel"]
        OpSec["OpSec & Entropy (ciphers/opsec.py, zimmermann.py, entropy.py)\nPGP 7A35090F & Signal Analysis"]
    end

    subgraph CorpusLayer ["Offline Corpus & Persistence"]
        Corpus["Corpus Files (corpus/page_XX_runes.md, page_XX_solved.md)"]
        Porta["Porta (scripts/porta.py)\nLibrarian, Classifier & SHA-256 Dedup"]
        SplitMaster["SplitMaster (scripts/split_master_transcript.py)\nRunic Master Partitioning"]
        Normalize["Normalize (scripts/normalize_runes.py)\nFuthorc Standardization"]
        Ledger["SQLite Ledger & Journal (agents/ledger.py, evidence.py, experiment_journal.py)\nTestedKeySet, Batch Checkpoints & Obsidian Export"]
    end

    subgraph Solvers ["Standalone Solvers, Exports & Benchmarks"]
        SolveCanonical["Solve Canonical (scripts/solve_canonical.py)\n9 Solved Pages Suite"]
        TotientStream["Totient Stream (scripts/totient_stream.py)\nPrime Totient F-Skip Engine"]
        Page56["Page 56 (scripts/cryptanalyze_page56.py)\nCascade Solver Pipeline"]
        ExportExp["Export Experiments (scripts/export_experiments.py)\nObsidian Vault Exporter"]
        Bench["Benchmark (scripts/benchmark.py)\ncProfile & Latency Suite"]
    end

    CLI --> CoreEngine
    REPL --> CoreEngine
    TUI --> CoreEngine
    Porta --> Corpus
    SplitMaster --> Corpus
    Normalize --> Corpus
    CoreEngine --> Corpus
    CoreEngine --> Ledger
    CoreEngine --> Solvers
```

### 2.1 Complete Script & Utility Inventory

The `scripts/` directory houses corpus transformation utilities, standalone cryptanalytic solvers, and benchmarking harnesses:

- **Corpus Normalization & Management**:
  - `scripts/porta.py`: Corpus librarian and normalizer executing SHA-256 deduplication, automatic document classification, standardized naming, and cryptographic metadata injection.
  - `scripts/split_master_transcript.py`: Liber Primus runic master partitioning utility parsing master transcription (`corpus/liber-primus__transcription--master.txt`) into standardized individual page files (`corpus/page_{XX}_runes.md`) with delimiter preservation (interpuncts `᛫`, triple dots `᛭`, clause colons `᛬`, paragraph breaks `&`, section separators `$`, and line breaks `/`).
  - `scripts/normalize_runes.py`: Futhorc rune standardization and OCR cleaning utility that resolves inconsistent Unicode transliterations and validates characters against the official 29 Gematria Primus runes.
- **Standalone Cryptanalytic Solvers, Exports & Benchmarks**:
  - `scripts/solve_canonical.py`: Verification and automated solving suite faithfully reproducing the exact mathematical decryptions for all 9 historically solved Liber Primus pages against official Uncovering Cicada wiki reference plaintexts.
  - `scripts/totient_stream.py`: Standalone CLI decoder/encoder for the Liber Primus Prime Totient Stream cipher ($\phi(p_i) = p_i - 1 \bmod 29$) with cleartext Fehu pause (F-skip) handling and strict flag validation.
  - `scripts/cryptanalyze_page56.py`: Automated cascade cryptanalysis pipeline targeting the authentic 273-rune transcript of Page 56 / 73, evaluating offset Euler totient streams, Pisano recurrence orbits in $\mathbb{F}_{29}$, and syntactic interrupters.
  - `scripts/export_experiments.py`: Exports recorded `experiment_runs` and `sweep_summaries` from the SQLite ledger into idempotent Markdown notes inside the `Trithemius-Knowledge/` Obsidian vault.
  - `scripts/benchmark.py`: Performance benchmark suite and profiling harness measuring cryptographic primitive latencies (including F-skip Viterbi, skip-aware beam, and 5-gram MASC beam micro-benchmarks) with microsecond precision, GC-safe execution, atomic baseline persistence, and Python `cProfile` hotspot analysis.

---

## 3. Cryptographic & Sacred Arithmetic Engines

All core cryptographic algorithms are implemented in native Python with LRU caching, operating in sub-millisecond execution times with zero mandatory external or GPU dependencies, ensuring full portability across Linux, macOS, and Windows. 

For high-throughput combinatorial key searches, compound phrase sweeps, beam search, and local neural plaintext scoring, Trithemius incorporates a multi-tier optional hardware acceleration stack:
- **Tier-1 Apple Silicon Metal GPU Compute Engine** (`ciphers/metal_accel.py`, `ciphers/metal_engine.m`, compiled with `-fobjc-arc`, ABI v3): Leverages Apple Silicon Metal compute shaders and Unified Memory Architecture (UMA) for parallel T-table key scoring, 2-word/3-word compound sweeps, Stage-1 running-key scans, and Monte Carlo surrogate shuffles.
- **Tier-1 Apple Neural Engine (ANE) Interface** (`ciphers/ane_engine.py`): Utilizes the 16-core NPU via ONNX Runtime `CoreMLExecutionProvider` for local, zero-network candidate semantic reranking.
- **Tier-2 C99 Native CPU Engine** (`ciphers/native_accel.py`, `ciphers/native_engine.c`, ABI v4): GIL-free, thread-safe clang shared library providing running-key scans, $O(1)$ sliding-window entropy, batch bigram/trigram + bounded Aho-Corasick lexical scoring, and MASC simulated annealing kernels, compiled atomically via temp file + `os.replace`.
- **Tier-2C Rust Native Extension** (`ciphers/rust_accel.py`, `trithemius_rs/`, PyO3 `abi3-py310` + rayon, ABI v1): GIL-free parallel Rust kernels for packed-`u32` high-order Stupid Backoff N-gram LMs (`ngram_lm.rs`), MASC beam search + 2-opt polish (`masc_beam.rs`), skip-aware anti-repeat beam decoding (`skip_beam.rs`), and exact $O(n \cdot p)$ F-skip Viterbi decoding (`viterbi_fskip.rs`). Disable via `TRITHEMIUS_NO_RUST=1`.
- **Transparent CPU Fallback**: On Linux, Windows, or non-Apple environments (or when `numpy` / native libraries are absent), all modules automatically and transparently fall back to pure-Python and NumPy CPU execution paths with identical mathematical semantics.

### 3.1 Agrippa: Gematria Primus & Number Theory (`ciphers/agrippa.py`)
Agrippa encodes the official 29-rune Anglo-Saxon Futhorc alphabet used by Cicada 3301 in the *Liber Primus*, where each rune maps to an index ($0$ to $28$) and a sacred prime number ($2$ to $109$).
- **Bidirectional Transliteration & Dual-Reading Orthography**: Converts Latin text to runes and runes to Latin, preserving runic word separators (`᛫`), clause dividers (`᛬`), and section breaks (`᛭`). Handles multi-character English digraphs (`TH` $\to$ `ᚦ`, `ING` $\to$ `ᛝ`, `EO` $\to$ `ᛇ`, `OE` $\to$ `ᛟ`, `AE` $\to$ `ᚫ`, `IA`/`IO` $\to$ `ᛡ`, `EA` $\to$ `ᛠ`), and projects canonical `IA` decodes to the Uncovering Cicada wiki orthography (`to_wiki_reading()`, e.g., `INSTRUCTIAN` $\to$ `INSTRUCTION`).
- **Gematria Prime Sums**: Calculates prime value sums for entire texts and individual words ($\sum \text{prime}(r)$).
- **Runic Atbash**: Applies runic alphabet inversion ($\text{index} \to 28 - \text{index}$).
- **Sacred Arithmetic**:
  - Deterministic $6k \pm 1$ primality testing with caching up to 32,768 entries.
  - Prime factorization via trial division and square root bounding.
  - Euler totient function $\phi(n)$ computation, essential for Cicada totient key derivations.

### 3.2 Kasiski: Vigenère Solver & Keystream Generator (`ciphers/kasiski.py`)
Named after Friedrich Kasiski, this module handles polyalphabetic substitution for both classical Latin alphabets and runic scripts.
- **Modulo-29 Runic Vigenère**: Encodes and decodes ciphertexts directly in rune space ($\text{mod } 29$). Supports word keys (e.g. `DIVINITY`) or numeric keystreams.
- **Modulo-26 Classical Vigenère**: Encodes and decodes standard A–Z English ciphertexts.
- **Dynamic Keystream Generators**: Generates mathematical keystreams used in Cicada puzzles: prime sequences ($2, 3, 5, 7, \dots$), Fibonacci sequences ($1, 1, 2, 3, 5, \dots$), and Euler totient streams ($\phi(1), \phi(2), \dots$).
- **Statistical Cryptanalysis**: Calculates Index of Coincidence (IoC), estimates key length across column slices, and recovers Caesar shifts using Chi-squared frequency minimization.

### 3.3 Al-Kindi: Statistical Gatekeeper (`ciphers/al_kindi.py`)
Named after the 9th-century polymath who invented frequency analysis, Al-Kindi verifies whether a candidate decryption is plausible English or random noise.
- **Length-Invariant Kullback-Leibler Divergence**:
  Computes relative entropy $D_{\text{KL}}(P_{\text{obs}} \parallel P_{\text{ref}})$ against standard English monogram distributions:
  $$D_{\text{KL}}(P \parallel Q) = \sum_{x \in \Sigma} P(x) \ln\left(\frac{P(x) + \epsilon}{Q(x) + \epsilon}\right)$$
  enforcing Gibbs non-negativity with a strict lower bound clamp ($D_{\text{KL}} \ge 0.0$). Standard $\chi^2$ scales linearly with sequence length $N$ (causing false rejection of authentic decryptions when $N > 800$), whereas length-invariant KL divergence ensures scale-independent linguistic scoring (typical English yields $D_{\text{KL}} \in [0.10, 0.40]$, whereas uniform noise exceeds $1.5$).
- **Reduced Chi-Squared ($\chi^2_\nu$)**:
  Normalizes the goodness-of-fit statistic by degrees of freedom:
  $$\chi^2_\nu = \frac{\chi^2}{25}$$
  where $\nu = 26 - 1 = 25$ for English monograms ($\chi^2_\nu \approx 1.0$ for natural language; random permutations yield $\chi^2_\nu > 10.0$).
- **Analytical $p$-Value via Wilson-Hilferty Transformation**:
  Evaluates upper-tail significance using the Wilson-Hilferty transformation implemented strictly in the Python standard library via `math.erfc` (zero external `scipy` dependencies):
  $$z = \frac{(\chi^2 / \nu)^{1/3} - \left(1 - \frac{2}{9\nu}\right)}{\sqrt{\frac{2}{9\nu}}}, \quad p = \frac{1}{2} \operatorname{erfc}\left(\frac{z}{\sqrt{2}}\right)$$
- **N-Gram Log-Likelihood**:
  Evaluates high-frequency trigrams (`THE`, `AND`, `ING`) and quadgrams (`TION`, `THAT`, `WITH`), scoring candidate structure between $0.0$ and $1.0$.
- **High-Performance $O(1)$ Master Dictionary Search**:
  Validates plaintext tokens and unspaced character substrings against an immutable $O(1)$ `frozenset` (`CORE_WORDS_FROZEN`) combining core English vocabulary with the comprehensive Cicada master philosophical and cryptanalytic lexicon (`get_master_dictionary_set()`).
- **Composite Verdict**:
  Synthesizes KL divergence, per-symbol $\chi^2 / N$, n-gram likelihood, and dictionary hit ratio to assign deterministic verdicts (`PLAUSIBLE`, `UNCERTAIN`, `IMPLAUSIBLE`).

### 3.4 Taxonomy: Advanced $\mathbb{Z}_{29}$ Cryptanalytic Suite (`ciphers/taxonomy.py`)
Implements the comprehensive mathematical cryptanalysis taxonomy over the linear channel $\text{GF}(29)$ for recovering keys and deciphering unsolved Liber Primus pages:
- **Calibrated Hybrid $\mathbb{Z}_{29}$ Bigram Language Model**:
  Combines empirical transition frequencies from verified Liber Primus solved pages ($P_{\text{lp}}$) with background historical English reference literature ($P_{\text{bg}}$) mapped into Futhorc space:
  $$P_{\text{hybrid}}(r_2 \mid r_1) = 0.35 P_{\text{lp}}(r_2 \mid r_1) + 0.65 P_{\text{bg}}(r_2 \mid r_1)$$
  incorporating add-$k$ Laplace/Lidstone smoothing.
- **Persistent Model Caching**:
  Background transition matrix $P_{\text{bg}}$ is persistently cached at `vectordb/z29_background_bigrams.json`. The loader checks the maximum modification time (`mtime`) of corpus texts in `corpus/reference_texts/`, achieving $< 2\text{ms}$ cold-start load times without re-parsing reference corpora.
- **Statistical Triage Engine**:
  Computes unigram IC, normalized $\kappa = 29 \cdot \text{IC}$, bigram IC, and conditional entropy $H(X_n \mid X_{n-1})$ to diagnose Monoalphabetic, Periodic Polyalphabetic, Transposition, or Stream/OTP cipher families.
- **Consensus Period Detection**:
  Ensembles Kasiski weighted GCD voting on repeated $n$-grams, a Difference Periodogram comb filter measuring $\chi^2$ divergence across all 29 difference bins, and column-IoC scans with BIC penalty.
- **Separable Per-Column & T-Table Solvers**:
  Precomputes matrix $T[m][29]$ to recover optimal unigram keys in $O(29 \cdot m)$ time, Mutual Index of Coincidence (MIC) column alignment with 29-way gauge shift scans, and coupled hill climbing.
- **$O(m)$ Fast Dictionary Matching**:
  Screens thousands of candidate word keys in microseconds using the T-table trick.
- **Crib Dragging & Linear Recurrence**:
  Evaluates implied key fragments via Berlekamp–Massey over $\text{GF}(29)$, detects constant and linear finite differences, and matches fragments against an $O(1)$ precomputed stream hash bank (primes, totients, Fibonacci).
- **Seed-Isolated Surrogate Shuffle Testing**:
  Monte Carlo surrogate-data null distribution tests (`surrogate_shuffle_test`) instantiate a dedicated, local PRNG instance via `random.Random(seed)` (default seed 3301), ensuring mathematical reproducibility and zero pollution of Python's global `random` state.
- **Two-Stage Multi-Testing Control**:
  Enforces strict family-wise error rate control against candidate over-searching:
  - For batch candidate trials ($n_{\text{trials}} > 1$), applies Bonferroni correction:
    $$p_{\text{adj}} = \min(1.0, p_{\text{emp}} \times n_{\text{trials}})$$
  - For single candidate evaluations ($n_{\text{trials}} = 1$), applies Šidák correction against cumulative historical hypothesis attempts $K$ recorded in the ledger:
    $$p_{\text{adj}} = 1 - (1 - p_{\text{emp}})^K$$
  Significance requires ($Z \ge 3.5$ or $p_{\text{adj}} < 0.01$) alongside a composite score $\ge -3.40$.
- **Persistent Ledger Integration**:
  Automatically records all explored hypotheses, parameters, and decryptions into the SQLite database (`agents/ledger.py`) with canonical SHA-256 deduplication.

### 3.5 Unicity: Identifiability Budget & Shannon Unicity Distance (`ciphers/unicity.py`)
Computes the theoretical limits of cryptanalysis over $\mathbb{Z}_{29}$:
- **Language Redundancy**: Determines per-symbol redundancy $D = \log_2(29) - H_L$ in bits per symbol.
- **Shannon Unicity Distance**: Calculates the theoretical minimum ciphertext length $U = H(K) / D$ required to uniquely resolve a candidate key.
- **Maximum Resolvable Period**: Estimates maximum solvable periodic key length $m_{\max} = N \cdot D / \log_2(29)$ for a given ciphertext length $N$.

### 3.6 SPRT: Sequential Probability Ratio Test (`ciphers/sprt.py`)
Wald's Sequential Probability Ratio Test for calibrated $\mathbb{Z}_{29}$ bigram language models:
- **Hypothesis Testing**: Discriminates between null noise hypothesis $H_0$ (uniform distribution) and natural language hypothesis $H_1$ (calibrated bigram model).
- **Early-Stopping Boundaries**: Terminates candidate scoring as soon as cumulative log-likelihood crosses Wald's decision thresholds $A = \ln((1-\beta)/\alpha)$ or $B = \ln(\beta/(1-\alpha))$, delivering high-throughput candidate filtering.

### 3.7 Difference: Difference-Domain Constraint Solving & Sacred Sequences (`ciphers/difference.py`)
Difference-domain cryptanalysis and extended number-theoretic sequence generation:
- **Difference Transformations**: Transforms ciphertexts to difference representations $\Delta_i = (c_i - c_{i-1}) \bmod 29$.
- **Keystream Constraint Satisfaction (CSP)**: Prunes candidate keystreams using the zero-hole constraint ($\Delta c_i \neq 0$), filtering shifts that would produce invalid consecutive symbols.
- **Extended Sacred Sequences**: Computes Möbius $\mu(n)$, Liouville $\lambda(n)$, Carmichael $\lambda(n)$, and divisor functions $\sigma(n), d(n), \omega(n), \Omega(n)$ with SHA-256 sequence fingerprint deduplication.

### 3.8 LagCoinc: Exact Coincidence Spectrum via 29-Channel FFT (`ciphers/lagcoinc.py`)
Vectorized computation of the complete coincidence spectrum $\kappa(d) = \sum I(c_i = c_{i+d})$ across all lags $d \in [1, L-1]$:
- **Indicator FFT**: Decomposes text into 29 binary indicator channels and uses Fast Fourier Transforms for $O(29 \cdot N \log N)$ complexity.
- **NumPy & Pure-Python Modes**: Automatic fallback between vectorized NumPy operations and pure-Python FFT implementations.

### 3.9 Interrupter: Dynamic Keystream Interrupter Engine (`ciphers/interrupter.py`)
Modular, dynamic keystream mutation and scheduling engine modeling the mechanisms in solved Liber Primus pages (Pages 03–04, 14–15):
- **Canonical 29-Rune Alignment**: Corrects flawed literature by preserving all 29 Futhorc runes and canonical key shifts (`DIVINITY`, `FIRFUMFERENFE`).
- **Dynamic Interrupter Modes**: Bijective bidirectional encoding and decoding with 5 interrupt configurations, supporting cleartext Fehu preservation, ciphertext matching, key pausing vs. advancing, and positional masks.
- **Cleartext Fehu Periodicity Diagnostic (`analyze_f_skip_periodicity`)**:
  Diagnostic testing across cleartext Fehu pause intervals via column-slice $\chi^2$ divergence. Evaluates whether intervals between Fehu occurrences ($\text{index } 0$) or cleartext F-skips exhibit modular periodicity, tracking exact Fehu positions, inter-Fehu interval deltas, mean recurrence intervals, and local segment boundaries.
- **Consecutive Double Runes Detection (`detect_double_runes`)**:
  Computes the empirical rate of consecutive duplicate runes $c_i = c_{i+1}$:
  $$\text{Rate}_{\text{doubles}} = \frac{\sum_{i=1}^{N-1} I(c_i = c_{i+1})}{N - 1}$$
  and evaluates it against the theoretical uniform expectation over $\mathbb{Z}_{29}$ ($1/29 \approx 0.03448$ or $3.45\%$), yielding an elevation ratio:
  $$\text{Elevation Ratio} = \frac{\text{Rate}_{\text{doubles}}}{1/29}$$
  Natural English plaintext digraph doubling (e.g. `LL`, `EE`, `SS`, `OO`) produces an elevated ratio ($> 1.5$), whereas periodic polyalphabetic and pseudorandom keystream ciphers suppress consecutive duplicate runes.

### 3.10 Running Key: Running-Key & Book Cipher Engine (`ciphers/running_key.py`)
Cryptanalysis engine for running-key and book ciphers over $\text{GF}(29)$ Futhorc:
- **Multi-Mode Decryption**: Supports standard subtraction, addition, and variant Beaufort modes.
- **Dynamic Fehu-Skip Propagation**: Accurately pauses keystream pointers when encountering cleartext Fehu (0).
- **Sliding-Window Corpus Scanning**: Scans candidate reference literature and historical texts against unsolved target pages with automated linguistic evaluation.

### 3.11 Affine: Semantic Normal Form & Group Reductions (`ciphers/affine.py`)
Group-theoretic reduction of modular pipelines over $\mathbb{Z}_{29}$:
- **Canonical Form Collapse**: Reduces arbitrary chains of Atbash, Caesar shifts, and affine mappings into their unique canonical irreducible $(a, b)$ form: $x \mapsto (ax + b) \bmod 29$ with $\gcd(a, 29) = 1$.
- **Group Structures**: Encodes cyclic shifts $C_{29}$, dihedral group $D_{29}$ (order 58), and the full 812-element affine group $\text{Aff}(\mathbb{Z}_{29})$.

### 3.12 Fingerprint: Statistical Fingerprint & Forward Simulation (`ciphers/fingerprint.py`)
Likelihood-free inference (Analysis-by-Synthesis) for $\mathbb{Z}_{29}$ ciphertexts:
- **Empirical Manuscript Profiles**: Forward-simulates candidate cipher families on known plaintext and compares summary feature vectors (doublet rate, $Z$-score, $N \cdot \text{IoC}$, consecutive difference zero suppression) against the empirical Liber Primus unsolved manuscript baseline.

### 3.13 Container: Polyglot Container Grammar & Overlay Analysis (`ciphers/container.py`)
Deep container-layer inspection, logical EOF detection, and hidden payload extraction:
- **Grammar Parsers**: Walks structure to true logical EOF for JPEG (JFIF/EXIF), PNG (chunk CRCs to `IEND`), GIF (trailer `0x3B`), ZIP (`EOCD`), and PDF (`%%EOF`).
- **Overlay & Steganography**: Isolates appended overlay bytes, computes Shannon entropy, extracts nested containers, and identifies ASCII-armored PGP messages embedded in media headers.

### 3.14 Layout: Layout Side-Channel Mutual Information (`ciphers/layout.py`)
Analyzes Liber Primus pages as multiplexed streams of symbols and physical layout features:
- **Carrier Mutual Information**: Estimates mutual information $I(\text{layout} ; \text{keystream shift})$ between layout boundaries (separators `᛫`, `᛬`, `᛭`, word lengths, line breaks) and candidate shifts.
- **Statistical Validation**: Applies Miller-Madow bias correction and Besag-Clifford sequential Monte Carlo permutation tests.

### 3.15 Lexicon: Master Keyword & Candidate Vocabulary Engine (`ciphers/lexicon.py`)
Centralized candidate wordlist and mathematical transformation engine:
- **Curated Vocabularies**: Aggregates philosophical, mathematical, occult, and historical Cicada 3301 keywords.
- **Multi-Vector Transforms**: Generates forward, reversed, Atbash, prime mod 29, and variant Beaufort representations for fast $O(1)$ prefix and set-membership tests during crib dragging.

### 3.16 Zimmermann: Native RFC 4880 OpenPGP Verification (`ciphers/zimmermann.py`)
Native implementation of RFC 4880 OpenPGP signature verification:
- **Zero-Dependency Cryptography**: Pure Python implementation of RSA signature verification and PKCS#1 v1.5 padding checks using constant-time comparison (`hmac.compare_digest`).
- **Hash Support**: Validates SHA-256, SHA-384, SHA-512, SHA-224, and SHA-1 against pinned Cicada 3301 public keys.

### 3.17 KeyMap: Canonical Byte $\to \mathbb{Z}_{29}$ Keystream Mapping (`ciphers/keymap.py`)
Mathematical pipelines for translating arbitrary byte sequences (PGP blocks, hash digests, binary headers) into $\mathbb{Z}_{29}$ keystreams:
- **Mapping Modes**: Supports naive modulo (`mod29`), rejection sampling for bytes $< 232$ (`reject232`) for uniform distribution, and big-integer positional base-29 expansion (`base29`).

### 3.18 HashHunt: Local 512-bit Hash Combinatorial Lattice (`ciphers/hash_hunt.py`)
Combinatorial search engine targeting the 512-bit digest on Page 56 / 73:
- **Normalization Lattice**: Screens candidate text against target digests across SHA-512, SHA3-512, and BLAKE2b, systematically permuting encodings (UTF-8, ASCII, UTF-16) and line-ending styles (LF, CRLF, stripped).

### 3.19 Canonical Solvers & Forensic Provenance (`ciphers/solved_pages.py`, `ciphers/provenance.py`)
- **`solved_pages.py`**: Exact implementations and test vectors for all 9 historically solved Liber Primus pages.
- **`provenance.py`**: Container-layer image scan provenance gate for Liber Primus manuscript scans. Operates via standard library `struct` and `hashlib` in sub-millisecond execution without full pixel decompression. Validates candidate image scans against known physical and structural invariants from the original 2014 Liber Primus release:
  - **Geometry**: Validates exact image dimensions of $2400 \times 3600$ pixels via SOF0/SOF1/SOF2 segment headers.
  - **JFIF Density Markers**: Verifies APP0 segment specifying 400 DPI density ($X_{\text{density}}=400, Y_{\text{density}}=400, \text{density\_unit}=1$).
  - **ICC Profile Segments**: Validates APP2 segment containing profile description string `'Artifex Software 2011'`.
  - **Integrity & Re-encoding Detection**: Computes SHA-1 and SHA-256 digests against published pristine scan hashes; detects altered quantization tables, dimension scaling, or stripped ICC markers.

### 3.20 Extended Solvers, Algebraic/Spectral Cryptanalysis & Steganalysis
Beyond the core taxonomy cascade, `ciphers/` provides dedicated modules wired directly into `/crack` flags and standalone subcommands:
- **`ciphers/solvers_ext.py`**: Selective Fehu-skip Viterbi DP, autokey sweeps, columnar & rail-fence transposition, MASC simulated annealing (with C99 kernel), and Trithemius progressive-shift / word-reset sweeps.
- **`ciphers/hill29.py`**: Ciphertext-only projective $\text{GL}_d(\mathbb{F}_{29})$ Hill and Affine Hill solver ($d \in \{2, 3, 4\}$) using chunked projective IoC screening and directed bigram-graph beam assembly.
- **`ciphers/spectral_sbox.py`**: Vectorized sweep across 31,668 disjoint non-linear $\mathbb{F}_{29}$ bijections (inverse, power, Möbius) with Walsh-Hadamard spectral diagnostics and $Z_{\text{crit}}(N_{\text{eff}})$ gating.
- **`ciphers/spectral_masc.py`**: High-order (up to 6-gram) Stupid Backoff and Generalized Skip Kneser-Ney (`GeneralizedSkipKneserNeyLM`) $\mathbb{Z}_{29}$ language models, spectral vowel-consonant partitioning, and A*-bounded MASC beam search + 2-opt polish (accelerated by `trithemius_rs`).
- **`ciphers/skip_beam.py`**: Anti-repeat skip-aware beam/Viterbi decoder (`strict_rejection` and `unconstrained` models) and unified FST sweep (`unified_fst_sweep`) for Fehu, collision, and word-end state transitions.
- **`ciphers/transposition_2d.py`**: 2D grid/route transposition sweeps, Largo split routes, repeating-bigram period scans, and lag-repulsion diagnostics.
- **`ciphers/book_xor.py` & `ciphers/lattice29.py`**: Book-cipher indexing, Chu-Valenti-Knight Beta-interpolated `AnchorWordLattice`, multi-stream XOR/modular combiners, SHAKE/SHA3 XOF keystreams, exact integer LLL lattice reduction, Gematria linear-relation search, and truncated LCG mod-29 recovery.
- **`ciphers/eprocess.py`**: Anytime-valid binomial-mixture betting e-processes (`--betting-mc`), exact incomplete beta utilities, and Donation e-LOND sequential FDR helpers (`--fdr`).
- **`ciphers/nist_f29.py`, `ciphers/oracle_eval.py`, `ciphers/segmentation.py`**: $\text{GF}(29)$ matrix-rank binomial & AR(1) blue-noise FFT diagnostics; 5-register runic statistical oracle (Modern/Archaic English, Latin, Vowel-Dropped, Greek) with exact 2nd-order trigram transcription-uncertainty marginalization and calibrated control gaps; and word-boundary segmentation scoring.
- **`ciphers/stego_dct.py` (`ciphers/stego_dct_native.c`)**: Fridrich OutGuess 0.2 self-calibrating JPEG DCT blockiness ($\hat{\beta}$), JSteg PoV, F5 shrinkage, incompatible $8\times 8$ block detection (`--incompat`), pure-Python SOF0 / optional `libjpeg` C bridge, and text whitespace steganalysis.
- **`ciphers/telemetry.py`**: Thread-safe structured telemetry events (`PhaseEvent`, `CalcStepEvent`, `CandidateEvent`, `CandidateUpdateEvent`) powering the Textual TUI live calculation trace.

---

## 4. Signal Intelligence & OpSec Verification

### 4.1 Cicada 3301 PGP Signature Verification (`ciphers/opsec.py`)
Cicada 3301 established that any communication not signed with their official PGP key is counterfeit.
- **PGP Block Inspection**: Detects complete armored ASCII PGP signed blocks (`PGP_SIGNED_REGEX`) and validates signatures via `ciphers/zimmermann.py` (enforcing single-primary-key pinning and hashed-subpacket integrity).
- **Key Authentication**: Verifies references and signatures against the official Cicada 3301 PGP Key ID `7A35090F` and pinned primary key fingerprint `6D85 4CD7 9333 22A6 01C3 286D 181F 01E5 7A35 090F`.
- **File Header Magic Bytes**: Inspects file headers to identify file formats (PNG, JPEG, GIF, PDF, ZIP, ELF, Mach-O, Windows PE) and delegates container EOF / overlay analysis to `ciphers/container.py`.

### 4.2 Shannon Entropy & Signal Profiling (`ciphers/entropy.py`)
Calculates information density to distinguish plaintext from encrypted or compressed data.
- **Alphabet-Aware Normalization Across 4 Distinct Alphabets**:
  Automatically detects and normalizes entropy across 4 discrete symbol alphabets with cardinality $|\Sigma|$:
  1. Futhorc Runes ($\mathbb{Z}_{29}$, $|\Sigma| = 29$, maximum theoretical entropy $\log_2(29) \approx 4.8580$ bits)
  2. Hexadecimal Strings ($|\Sigma| = 16$, maximum theoretical entropy $\log_2(16) = 4.0$ bits)
  3. Latin Alphabetic Characters ($|\Sigma| = 26$, maximum theoretical entropy $\log_2(26) \approx 4.7004$ bits)
  4. Raw Binary Bytes & Arbitrary Payloads ($|\Sigma| = 256$, maximum theoretical entropy $\log_2(256) = 8.0$ bits)
- **Automatic Rune Separator Filtering**:
  Prior to entropy computation, runic clause/word delimiters (`᛫` U+16EB, `᛬` U+16EC, `᛭` U+16ED), whitespace, and newlines are stripped from the input stream. This ensures punctuation does not artificially suppress entropy or distort symbol frequency distributions.
- **Miller-Madow Sample Bias Correction**:
  Corrects for sample length $N$ and observed unique symbols $m$ using the first-order Miller-Madow bias expansion:
  $$\hat{H}_{\text{MM}}(X) = H_{\text{obs}}(X) + \frac{m - 1}{2N \ln 2}$$
  clamped strictly to the theoretical upper bound $\log_2(|\Sigma|)$.
- **Normalized Entropy Metric**:
  Calculates scale-invariant normalized entropy:
  $$\hat{H}_{\text{norm}} = \frac{\hat{H}_{\text{MM}}(X)}{\log_2(|\Sigma|)} \in [0.0, 1.0]$$
  providing a uniform basis for comparing information density across diverse encodings (e.g. runes vs. hex digests).
- **4D Signal Feature Vector**: Extracts entropy, index of coincidence, chi-squared deviation, and byte variance to classify data as `CIPHERTEXT_OR_COMPRESSED`, `STRUCTURED_DATA`, or `NATURAL_LANGUAGE`.
- **Sliding-Window Boundary Detection**: Scans continuous binary streams for entropy transitions that indicate hidden payloads.

---

## 5. Corpus Management & Execution Profiles

### 5.1 Porta: Corpus Librarian & Normalizer (`scripts/porta.py`)
Named after Giambattista della Porta, author of *De Furtivis Literarum Notis* (1563).
- **Deduplication**: Generates SHA-256 digests to identify and clean redundant or duplicate files.
- **Automatic Classification & Renaming**: Inspects document contents, detects Liber Primus page numbers, and standardizes corpus page files (`page_XX_runes.md`, `page_XX_solved.md` for `00`–`73`, with external scrapes prefixed `harvest_...`).
- **Header Enrichment**: Injects standardized metadata (page number, rune counts, Gematria prime sum, PGP verification status).

### 5.2 Low-Spec Hardware Profile
For resource-constrained machines:
- Activating `--low-spec` or `/profile low-spec` configures `workstation/settings.py` to cap batch sizes and worker caches for reduced peak memory footprint.
- Lazy UI loading defers importing heavy optional packages (`textual`) so headless CLI commands start cleanly with low baseline RAM.

---

## 6. Epistemic Accounting & Persistent Ledger (`agents/`)

Trithemius records explored hypotheses, statistical power, and negative-trial exclusions in a persistent SQLite ledger (`vectordb/ledger.sqlite3` by default, or `$TRITHEMIUS_LEDGER_DB` when overridden) with canonical deduplication:

- **`agents/evidence.py` (Epistemic Evidence Register & Bayesian Accounting)**: Enforces formal statistical rigor in cryptanalytic accounting. A negative trial is informative only in proportion to the empirical statistical power of the detector:
  - **Three-Tier Outcome Classification**:
    - Detections with positive signal $\to$ `'candidate'`.
    - Negative outcome with empirical detector power $\ge 0.90$ $\to$ `'excluded'`.
    - Negative outcome with detector power $< 0.90$ $\to$ `'inconclusive'` (preventing premature hypothesis dismissal on under-powered tests).
  - **Bayesian Posterior Probability Updates**: Computes Bayesian posterior odds and probabilities following negative trials with prior $P(H)$ and detector power $1 - \beta$:
    $$\text{Posterior Odds} = \text{Prior Odds} \times (1 - \text{detector\_power})$$
    $$P(H \mid \text{negative}) = \frac{\frac{P(H)}{1 - P(H)} \times (1 - \text{detector\_power})}{1 + \frac{P(H)}{1 - P(H)} \times (1 - \text{detector\_power})}$$
  - **Persistent Evidence Schema**: Manages the `detector_power` table (`detector_id`, `family`, `n_symbols`, `power`, `trials`, `measured_at`), tracking detector sensitivity across cipher families and text lengths.
- **`agents/ledger.py` (Persistent SQLite Cryptanalytic Ledger)**: Stores historical decryption attempts (`attempts` and `canonical_attempts` tables), sweep summaries (`sweep_summaries` with `batch_digest`), zlib-compressed `TestedKeySet` SHA-256 prefix chunks (`tested_key_chunks`), Donation e-LOND sequential streams (`online_e_stream`), experiment audit rows (`experiment_runs`), and crash-safe batch checkpoints (`batch_runs`, `batch_page_checkpoints`).
- **`agents/experiment_journal.py` (Reproducible Experiment Journal & Obsidian Sync)**: Records CLI, REPL, and script cryptanalysis runs with signal-safe interruption handling, path/command sanitization, git revision capture, and idempotent Markdown export to `Trithemius-Knowledge/`.
- **`workstation/services/batch_crack_service.py` (Adaptive Escalation & Unattended Batch Runner)**: Implements 4-tier signal-driven adaptive escalation (`--auto`), `spawn` process isolation with two-stage timeout deadlines (`--timeout`), parent-only SQLite checkpoint commits, cross-page Benjamini-Hochberg FDR reconciliation, and atomic JSON/Markdown reports in `reports/`.

---

## 7. User Interfaces & Command Reference

### 7.1 Registered Workstation Commands (32 Canonical Commands)
Launching `python3 trithemius.py` or `./start.sh` opens the Textual TUI (on interactive TTYs) or classic REPL (`--no-tui`). All 32 canonical commands are registered in `workstation/commands.py` (with `crack-batch` CLI-only):

| Command | Syntax | Description |
|---|---|---|
| `/page` | `/page <page_num>` | Inspect transcript and previews of a specific Liber Primus page from corpus |
| `/organize` | `/organize` | Deduplicate and classify corpus documents via Porta |
| `/gematria` | `/gematria <runes_or_latin>` | Gematria Primus prime sum, totient, prime check & Atbash reflection |
| `/atbash` | `/atbash <text_filepath_or_page> [--shift N]` | Modulo-29 Atbash and Caesar-shifted Atbash reflection cipher |
| `/vigenere` | `/vigenere <enc\|dec> <text_filepath_or_page> <key> [--f-skip] [--skip-indices ...]` | Modulo-29 (Futhorc) or Modulo-26 (Latin) Vigenère cipher solver with cleartext Fehu pause |
| `/totient-stream` | `/totient-stream <enc\|dec> <text_filepath_or_page> [--offset N] [--f-skip] [--skip-indices ...]` | Liber Primus Prime Totient Stream Cipher ($\phi(p_i) = p_i - 1 \bmod 29$, alias `/totient`) with Fehu skip |
| `/solve` | `/solve [page_id\|all]` | Solve and verify all 9 canonical Liber Primus solved pages from official wiki |
| `/crack` | `/crack <target> [--auto] [--timeout SEC] [--deep] [--compound] [--randomize] [--rotations] [--f-skip] [--extended-dict] [--force-retest-cribs] [--unaligned-cribs] [--anti-repeat] [--hill-dim N] [--sbox] [--route-2d] [--crib-limit N] [--top-k N] [--seed N] [--no-metal] [--no-ane] [--zlead] [--betting-mc] [--glm] [--fdr] [--json]` | Automated 10-stage Liber Primus $\text{GF}(29)$ cryptanalytic cascade solver & 4-tier adaptive escalation |
| `crack-batch` | `crack-batch [--timeout SEC] [--pages SPEC] [--dry-run] [--max-pages N] [--resume] [--batch-id ID] [--retry-timed-out] [--export-report] [--seed N] [--no-metal] [--no-ane] [--json]` | CLI-only unattended sequential batch sweep across unsolved corpus pages with SQLite checkpoints & BH FDR |
| `/key-sweep` | `/key-sweep <page_or_file> [--wordlist FILE] [--mode sub\|add\|beaufort] [--period N] [--f-skip] [--rotations] [--variants] [--top-k N] [--force] [--no-metal]` | Batch-test large wordlists or the 1.25M-word extended dictionary (alias `/keysweep`) |
| `/hardware` | `/hardware (aliases: /gpu, /metal, /ane)` | Query and benchmark Apple Silicon Metal GPU and Apple Neural Engine acceleration |
| `/ledger` | `/ledger [page_id_or_word]` | Inspect recorded cryptanalytic attempts in the SQLite ledger (alias `/attempts`) |
| `/triage` | `/triage <text_filepath_or_page>` | Statistical triage & cipher family classification (IC, kappa, entropy) |
| `/period` | `/period <text_filepath_or_page> [max_period]` | Key length consensus & difference periodogram comb filter estimation |
| `/crib` | `/crib <text_filepath_or_page> <crib_word>` | Slide crib word to extract & analyze implied key fragments (Berlekamp-Massey, stream hash bank) |
| `/layout` | `/layout [target\|calibrate]` | Layout side-channel mutual information analysis & calibration |
| `/opsec` | `/opsec <text_or_filepath>` | Verify Cicada 3301 PGP `7A35090F` signature, container headers & Shannon entropy |
| `/running-key` | `/running-key <page> <text_file> [--mode sub\|add\|beaufort] [--f-skip] [--offset N]` | $\text{GF}(29)$ running-key decryption against reference text |
| `/running-key-scan` | `/running-key-scan <page> [--ref-dir DIR] [--step N] [--top-k N] [--force] [--f-skip]` | Sliding window running-key scan across canonical reference texts |
| `/lexicon` | `/lexicon [phrases\|words\|extended\|all] [--limit N]` | Inspect master vocabulary, philosophical phrases, and extended wordlists |
| `/hill` | `/hill <text_filepath_or_page> [--dim N] [--no-affine] [--phase-all] [--top-k N]` | Ciphertext-only projective $\text{GL}_d(\mathbb{F}_{29})$ Hill & Affine Hill solver |
| `/sbox` | `/sbox <text_filepath_or_page> [--top-k N]` | Disjoint non-linear $\mathbb{F}_{29}$ S-Box sweep (31,668 maps) |
| `/stego-dct` | `/stego-dct <filepath> [--no-native] [--incompat]` | Fridrich OutGuess 0.2 JPEG DCT, incompatible blocks & text whitespace steganalysis |
| `/nist-f29` | `/nist-f29 <text_filepath_or_page> [--dim N] [--perm N]` | Calibrated $\text{GF}(29)$ matrix-rank binomial & AR(1) blue-noise FFT suite |
| `/oracle` | `/oracle <text_filepath_or_page> [--surrogates N] [--calibrated-controls]` | 5-register runic statistical oracle & calibrated control gaps |
| `/profile` | `/profile [standard\|low-spec]` | Toggle hardware profile between standard and low-spec memory footprint |
| `/status` | `/status [--json]` | Display offline system telemetry, corpus count & PGP identity |
| `/bench` | `/bench [--profile] [--compare BASELINE] [--save-baseline NAME]` | Run microsecond latency benchmark suite & hotspot profiling |
| `/clear` | `/clear` | Clear terminal screen buffer |
| `/help` | `/help [command]` | Display command manual or detailed help for a specific command |
| `/explain` | `/explain (alias: /trace)` | Inspect mathematical calculation steps and formulas from the last solver operation |
| `/exit` | `/exit  OR  /quit` | Safely exit and disconnect from Trithemius Workstation |

### 7.2 Direct CLI Subcommands
Individual commands can be executed directly from shell scripts without entering the REPL or TUI:
```bash
# Automated Cryptanalytic Taxonomy & Autonomous Batch Solvers
./venv/bin/python trithemius.py crack 56 --auto --timeout 180
./venv/bin/python trithemius.py crack-batch --dry-run
./venv/bin/python trithemius.py triage 56
./venv/bin/python trithemius.py period 56
./venv/bin/python trithemius.py crib 56 DIVINITY

# Classical & Runic Cipher Analysis
./venv/bin/python trithemius.py gematria "ᚹᛖᛚᚳᚩᛗᛖ"
./venv/bin/python trithemius.py vigenere dec "ᚹᛖᛚᚳᚩᛗᛖ" "DIVINITY"
./venv/bin/python trithemius.py opsec corpus/page_71_solved.md

# Low-spec headless status in JSON
./venv/bin/python trithemius.py --low-spec --json status
```

---

## 8. Automated Test & Regression Baseline

The test suite contains **554 automated unit and integration tests** executing across **63 test modules** in `tests/`:
- **Canonical Solvers & Solved Pages**: `test_canonical_solved_pages.py`, `test_solved_pages.py`, `test_exact_solver_and_statistical_rigor.py`, `test_cryptanalyze_page56.py`, `test_futhorc_orthography.py`.
- **Advanced Cryptanalysis, Statistical Rigor & $\text{GF}(29)$ Taxonomy**: `test_cryptanalysis_taxonomy.py`, `test_taxonomy_hybrid_model.py`, `test_crack_optimizations_and_rigor.py`, `test_al_kindi_statistical_rigor.py`, `test_sprt.py`, `test_eprocess.py`, `test_donation_elond.py`, `test_difference.py`, `test_lagcoinc.py`, `test_unicity.py`, `test_affine.py`, `test_entropy_z29.py`, `test_nist_f29.py`, `test_oracle_eval.py`, `test_calibrated_controls.py`, `test_arxiv_integration.py`.
- **Algebraic, Spectral, Beam, Lattice & Steganalysis Engines**: `test_hill29.py`, `test_spectral_sbox.py`, `test_spectral_masc.py`, `test_glm_and_segmentation.py`, `test_skip_beam.py`, `test_transposition_2d.py`, `test_book_xor_and_lattice.py`, `test_book_lattice_and_incompat.py`, `test_stego_dct.py`.
- **Ciphers, Keystreams, Interrupters & Key Management**: `test_interrupter.py`, `test_running_key.py`, `test_keymap.py`, `test_lexicon_rotation.py`, `test_lexicon_wordlists.py`, `test_fingerprint.py`, `test_hash_hunt.py`, `test_zimmermann.py`.
- **Hardware Acceleration, Differential Parity & Optimizations**: `test_metal_accel.py`, `test_differential_accel.py`, `test_rust_accel.py`, `test_level1_optimizations.py`, `test_audit_regressions.py`.
- **Containers, Layout, Epistemic Ledger & Experiment Journal**: `test_container_and_metadata.py`, `test_layout.py`, `test_provenance.py`, `test_evidence.py`, `test_epistemic_and_mr64.py`, `test_experiment_journal.py`, `test_corpus_enumeration.py`, `test_corpus_scripts.py`, `test_vector_attempts.py`.
- **Workstation UI, Batch Runner, Telemetry & Commands**: `test_terminal_workstation.py`, `test_telemetry_and_tui.py`, `test_commands.py`, `test_wave4_cli_wiring.py`, `test_batch_crack.py`, `test_settings.py`, `test_results_and_renderers.py`.
- **Architecture, Determinism & Golden Masters**: `test_golden_master.py`, `test_architecture.py`, `test_domain_services.py`, `test_import_determinism.py`.

Running the full suite across all 63 test modules:
```bash
./venv/bin/python -m unittest discover -s tests
# Alternatively, via system Python:
python3 -m unittest discover -s tests
```
