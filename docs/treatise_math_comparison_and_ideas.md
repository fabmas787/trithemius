# Treatise vs. Trithemius Implementation: Mathematical Comparison & Research Ideas

This document compares the mathematical models, cryptographic primitives, and statistical tests formalized in the *Comprehensive Treatise on Cryptographic Methodologies, Cryptanalytic Algorithms, and Mathematical-Statistical Foundations* against the actual algorithms implemented in `trithemius-cicada` (`ciphers/`, `scripts/`, and `agents/`). It catalogs exact matches, critical mathematical discrepancies, domain coverage gaps, and concrete ideas for extending the workstation.

---

## 1. Critical Mathematical Discrepancies in the Treatise

Comparing the Treatise's Liber Primus sections against the canonical tables and verification suites in `ciphers/agrippa.py`, `ciphers/interrupter.py`, `ciphers/solved_pages.py`, and `corpus/` reveals four substantive discrepancies. Notably, `ciphers/interrupter.py` already documents the historical source of two of these errors in external Cicada literature.

### 1.1 Corrupted Gematria Primus Table (Treatise §1.6 vs. `ciphers/agrippa.py`)

In Section 1.6, the Treatise's Gematria Primus table contains a 3-slot duplication bug:
- Indices **12–14** (`ᛇ EO`, `ᛈ P`, `ᛉ X`) are **duplicated** at indices **15–17** (`ᛇ EO`, `ᛈ P`, `ᛉ X`) with primes 53, 59, and 61.
- Runes `ᛋ` through `ᚫ` are shifted upward by 3 indices (**18–28** instead of **15–25**).
- The final three canonical runes are **omitted entirely**: `ᚣ` (`Y`, index `26`, prime `103`), `ᛡ` (`IA/IO`, index `27`, prime `107`), and `ᛠ` (`EA`, index `28`, prime `109`).

The actual software (`ciphers/agrippa.py` `RUNE_TABLE`, `corpus/gematria_primus_table.md`, and `ciphers/interrupter.py` `validate_canonical_alphabet()`) implements the canonical 29-rune bijective mapping (`0..28` to primes `2..109`), and `interrupter.py` explicitly warns against this exact duplication corruption.

### 1.2 Invalid `"DIVINITY"` Key Vector (Treatise §1.6)

Using its shifted table, the Treatise maps `"DIVINITY"` to `[26, 10, 1, 10, 9, 10, 19, 11] (mod 29)`—assigning `D -> 26`, `T -> 19`, and `Y -> 11` (`ᛄ J`). In the software (`ciphers/interrupter.py` `divinity_shifts()`), `"DIVINITY"` (`ᛞᛁᚢᛁᚾᛁᛏᚣ`) maps to canonical indices:

$$K_{\text{enc}} = [23, 10, 1, 10, 9, 10, 16, 26], \qquad K_{\text{dec}} = [6, 19, 28, 19, 20, 19, 13, 3] \pmod{29}$$

Using the Treatise's vector fails to decrypt Pages 01–02 (*Welcome*).

### 1.3 Positional Affine Exclusion Proof Premise Mismatch (Treatise §1.1)

In Section 1.1, the Treatise claims that singleton words `[ᚢ, ᚷ, ᚳ]` at position index 3 across Pages 2, 25, and 39 map to indices `{1, 6, 2}`. In `ciphers/agrippa.py`, however:
- `ᚢ = 1`, `ᚷ = 6`, and **`ᚳ = 5`** (index `2` is `ᚦ` / `TH`).
- Inspecting `corpus/page_02_runes.md`, `corpus/page_25_runes.md`, and `corpus/page_39_runes.md` shows different runes at character index 3 (`ᛇ`, `ᛈ`, `ᛖ`) and different singleton words in those transcripts (`page_02` singletons start at word 10 with `ᚫ`; `page_25` has `ᚳ` at word 0, `ᚷ` at word 50, `ᚢ` at word 64; `page_39` starts singletons at word 6 with `ᚪ`).

Algebraically, exhaustive evaluation over all 812 pairs $(a, b) \in \mathbb{Z}_{29}^* \times \mathbb{Z}_{29}$ confirms that **neither** `{1, 6, 2}` nor `{1, 6, 5}` is the affine image of `{24, 10, 3}` (`{A, I, O}`), so the exclusion conclusion holds in principle for both sets, though the cited manuscript coordinates and index for `ᚳ` do not match the repository's transcripts.

### 1.4 Fehu ($\mathcal{F}$) Interrupter Semantics (Treatise §1.6 vs. `ciphers/interrupter.py`)

The Treatise models Fehu ($\mathcal{F}$) solely as a key-phase **reset** (`k_{i+1} = k_0` when $c_i = \mathcal{F}$). In the canonical Liber Primus solutions implemented in `ciphers/interrupter.py` (`rune_vigenere_decode_f_skip`), `ciphers/solved_pages.py`, and `scripts/totient_stream.py`, Fehu on *Welcome*, *Koan 2*, and *An End* acts as a **cleartext pass-through + key-pointer pause** (`pass_through=True, pause_on_interrupt=True`):

$$p_i = c_i = 0, \quad k_{\text{ptr}}(i+1) = k_{\text{ptr}}(i)$$

(`InterrupterConfig.fehu_reset()` also exists in `ciphers/interrupter.py` alongside `PAUSE_KEY`, `ADVANCE_KEY`, and `OFFSET_SHIFT`, and `solve_interrupter_bigram_exact` in `ciphers/taxonomy.py` supports `j -> 0` reset edges.)

### 1.5 Verified Emirp Sums (Treatise §1.6)

Running `ciphers/agrippa.py:gematria_prime_sum` confirms the Treatise's emirp values: `"PATIENCE IS A VIRTUE"` sums to `761` (reversal `167`, both prime), and `"THE INSTAR EMERGENCE"` also sums to `761`.

---

## 2. Section-by-Section Coverage Matrix

| Treatise Section | Mathematical Topic | Status in `trithemius-cicada` | Implemented Modules & Notes |
| :--- | :--- | :--- | :--- |
| **§1.1** | Monoalphabetic shift, Atbash, Affine $\pmod{29}$, $\mathrm{Aff}(\mathbb{Z}_{29})$ | **Implemented** | `agrippa.py` (`rune_atbash`, `rune_atbash_shift`), `affine.py` (canonical $(a, b)$, closures for $C_{29}$, $D_{29}$, $\mathrm{Aff}(\mathbb{Z}_{29})$), `taxonomy.py` (`sweep_affine_mod29` over all 812 keys). Exact singleton-word algebraic exclusion proof is not wired as a pre-filter. |
| **§1.2** | Trithemius progressive shifts, Vigenère $\pmod{29}$ / $\pmod{26}$, IoC | **Implemented & Extended** | `kasiski.py`, `solvers_ext.py` (`sweep_progressive_and_word_reset_z29`: per-rune, per-block, word-reset, word-step), `lagcoinc.py` (29-channel FFT coincidence spectrum + Sinkov gate), `taxonomy.py` (Kasiski weighted GCD + difference periodogram comb + column IoC + F-skip segment IoC + BIC penalty). |
| **§1.3** | 4D Vector Book Ciphers $\langle s, l, w, c \rangle$ | **Gap** | `running_key.py` and `taxonomy.py` (`cross_page_running_key_scan`) only scan 1D contiguous character/rune windows across `corpus/reference_texts/`; multi-dimensional section/line/word/char indexing is absent. |
| **§1.4** | Bitwise XOR ($\oplus$) & multi-stream convolution / depth attacks | **Gap** | Arithmetic is modular ($\mathbb{Z}_{29}$ / $\mathbb{Z}_{26}$). No multi-stream XOR (`S1 ^ S2 ^ S3`) or crib-drag depth separation (`C1 ^ C2 = P1 ^ P2`) over byte/audio payloads. |
| **§1.5** | Steganography (OutGuess DCT 2-pass, whitespace, 8-bit grayscale) | **Partial** | `container.py`, `opsec.py`, `provenance.py` implement JPEG/PNG/GIF/ZIP/PDF grammar EOF walking, overlay entropy, polyglot scanning, lossless PNG/BMP pixel extraction, **LSB-Plane Autocorrelation**, **Westfeld-Pfitzmann PoV $\chi^2$**, and JPEG `Artifex Software 2011` / 400 DPI / `2400x3600` provenance checks. **Missing:** 2D $8 \times 8$ DCT coefficient/OutGuess histogram checks and trailing-whitespace (`0x20`/`0x09`) extraction. |
| **§1.6** | Gematria Primus, $\mathbb{Z}_{29}$, emirps, prime/totient streams, Fehu | **Implemented (More Accurate)** | `agrippa.py`, `interrupter.py`, `kasiski.py`, `difference.py` ($\mu, \lambda, \lambda_{\text{carm}}, \sigma, d, \omega, \Omega$), `scripts/totient_stream.py`, `scripts/cryptanalyze_page56.py` (Pisano orbits $\pi(29)=14$, clause resets). Fixes the Treatise's table & key errors. |
| **§1.7** | Historical homophonic ciphers, nulls, Z340 diagonal transposition | **Partial** | `solvers_ext.py` implements MASC (`solve_masc_z29`), columnar transposition ($w=2..12$), rail-fence ($r=2..12$), and reversals. **Missing:** 2D decimated diagonal transpositions ($\Delta r, \Delta c \pmod W$), homophonic (1-to-many) solvers, and null-symbol stripping. |
| **§2.1–2.2** | Sukhotin vowel/consonant matrix & Spectral Graph Laplacian ($\mathbf{L}_{\text{sym}}$, $\mathbf{v}_2$) | **Gap** | Not implemented anywhere in `ciphers/`. |
| **§2.3** | Beam Search, Simulated Annealing, HMMs | **Partial** | Simulated annealing exists for MASC (`solvers_ext.py`), and exact conditioned Viterbi MRF (`solve_periodic_bigram_exact`, `solve_interrupter_bigram_exact`, `viterbi_f_skip_decode`) solves cycle/chain models in $O(29^3 m)$ without heuristics. Beam search and general HMMs for homophonic/unspaced decoding are absent. |
| **§3.1–3.5** | RSA-OAEP, GNFS, Coppersmith, Wiener, Boneh-Durfee, ECC, Pairings | **Minimal / Different Domain** | `zimmermann.py` implements native RFC 4880 v4 RSA **signature verification** (PKCS#1 v1.5, SHA-1/224/256/384/512, `hmac.compare_digest`), not OAEP encryption, factorization, lattice root-finding, or ECC. |
| **§4.1–4.4** | Block-cipher S-Boxes, WHT, DDT, Matsui Piling-Up, Gröbner F4/F5 | **Not Implemented** | Unrelated to current $\mathbb{Z}_{29}$ pipeline (though $\mathbb{F}_{29}$ algebraic/character analogues are interesting—see §4 below). |
| **§5.1–5.4** | PQC (LLL/BKZ, ML-KEM/DSA, SPHINCS+, MinRank, Castryck-Decru) | **Not Implemented** | Only keyword `"LATTICE"` appears in `lexicon.py`. |
| **§6.1–6.3** | Fully Homomorphic Encryption (BGV/BFV/CKKS/TFHE, Bootstrapping) | **Not Implemented** | Out of scope for classical/LP cryptanalysis. |
| **§7.1–7.2** | NIST SP 800-22 (15 binary randomness tests + 2nd-level uniformity) | **Different Specialization** | `trithemius-cicada` implements $\mathbb{Z}_{29}$-tailored finite-sample rigor (`al_kindi.py`, `entropy.py`, `taxonomy.py`, `sprt.py`, `fingerprint.py`, `layout.py`, `agents/evidence.py`), including GPD tail p-values, Vovk-Wang e-values, Besag-Clifford sequential MC, optimizer-matched nulls, split-half holdout, and LOCO sensitivity—far stronger than NIST 800-22 for $\mathbb{Z}_{29}$ language detection, while lacking binary-level spectral/rank/compression/runs/2nd-level uniformity tests. |

---

## 3. Where the Software Already Exceeds the Treatise

Several mathematical subsystems implemented in `trithemius-cicada` go significantly beyond what the Treatise formalizes:

1. **Exact Pairwise MRF / Conditioned Viterbi Solvers (`taxonomy.py`)**: Instead of relying solely on unigram T-tables or heuristic hill-climbing, `solve_periodic_bigram_exact` and `solve_interrupter_bigram_exact` formulate periodic and dynamic-interrupter Vigenère over $\mathbb{Z}_{29}$ as a cycle/chain Markov Random Field and compute the exact MAP key in deterministic $O(29^3 m)$ time. Similarly, `solve_stream_selective_fskip` (`solvers_ext.py`) and `viterbi_f_skip_decode` (`taxonomy.py`) perform exact $O(n \cdot \#\text{Fehu})$ and $O(n \cdot p)$ dynamic programming to distinguish cleartext Fehu pass-throughs from accidental ciphertext Fehus.
2. **Finite-Sample Multiple-Testing & Anti-Overfitting Rigor (`taxonomy.py`, `agents/evidence.py`)**: The Phase 10 pipeline guards against the severe multiple-testing bias present in large-scale key sweeps using:
   - Doublet-preserving permutation repair (`_repair_doublet_excess`) matching the empirical unsolved Liber Primus doublet suppression (`0.66%` vs. uniform `3.45%` in `fingerprint.py` and `difference.py`).
   - Generalized Pareto Distribution (GPD) extreme-value tail estimation (`_fit_gpd_tail_pvalue`) when Monte Carlo exceedances equal zero.
   - Vovk-Wang admissible $p$-to-$e$ calibration (`_calibrated_e_value`), Šidák/Bonferroni $p_{\text{adj}}$, and adaptive $Z_{\text{crit}}(N_{\text{eff}}) = \max(4.0, \sqrt{2 \ln N_{\text{eff}}} + 2.5)$.
   - Optimizer-matched nulls (`_estimate_optimizer_matched_null`), split-half out-of-sample holdout (`validate_periodic_holdout`), Leave-One-Column-Out cliff checks (`validate_column_key_sensitivity`), and Bayesian posterior tracking after negative trials (`agents/evidence.py`).
3. **29-Channel Indicator FFT & Likelihood-Free Fingerprinting (`lagcoinc.py`, `fingerprint.py`)**: Exact coincidence spectra across all lags in $O(29 \cdot N \log N)$ and 4D summary feature matching against the `EMPIRICAL_UNSOLVED_LP` baseline (`doublet_rate = 0.00663785`, `doublet_z = -17.4`, `ioc_n = 1.000`, `diff_zero_ratio = 0.1924`).
4. **Hardware-Coherent Multi-Stage Screening (`metal_engine.m`, `native_engine.c`, `ane_engine.py`, `sprt.py`)**: Wald's SPRT early stopping, GPU/C99 Stage-1 screening, and ANE CoreML (`all-MiniLM-L6-v2`) semantic reranking.

---

## 4. Concrete Ideas to Bridge the Gaps & Extend `trithemius-cicada`

### Idea 1: Spectral Graph Bisection & Generalized Sukhotin Seeding for `solve_masc_z29`
**Source Inspiration:** Treatise §2.1 (Sukhotin) & §2.2 (Graph Laplacian $\mathbf{L}_{\text{sym}}$ and Fiedler Vector $\mathbf{v}_2$).

Currently, `solve_masc_z29` (`ciphers/solvers_ext.py`) initializes its first simulated annealing restart by unigram rank-matching and the remaining restarts with uniform random permutations. Over 29 symbols, $29! \approx 8.84 \times 10^{30}$ is vast, and pure unigram rank-matching often confuses mid-frequency vowels/consonants.
- **Implementation idea:** Compute the symmetric adjacency matrix $\mathbf{W}_{i,j} = C(i, j) + C(j, i)$ (with diagonal zeroed) on a target ciphertext and extract the Fiedler vector $\mathbf{v}_2$ of $\mathbf{L}_{\text{sym}} = \mathbf{I} - \mathbf{D}^{-1/2}\mathbf{W}\mathbf{D}^{-1/2}$ via `numpy.linalg.eigh` (only a $29 \times 29$ matrix—sub-millisecond), cross-checked with Sukhotin's greedy score $V(x)$.
- **Value:** Even without solving a cipher, $\lambda_2$ and the Fiedler partition test whether an unknown page preserves **any** monoalphabetic bipartite vowel/consonant graph structure (distinguishing MASC/homophonic layers from polyalphabetic scrambling), and directly provide a smart vowel/consonant-constrained initialization for `solve_masc_z29`.

### Idea 2: Discrete Fourier / Character-Sum & DDT Profiling of $\mathbb{Z}_{29}$ Bijections
**Source Inspiration:** Treatise §4.1 (Walsh-Hadamard Non-Linearity & Difference Distribution Table).

While binary WHT applies to $\mathbb{F}_2^n \to \mathbb{F}_2^m$ S-boxes, 29 is prime, so any candidate 29-symbol substitution map $S: \mathbb{Z}_{29} \to \mathbb{Z}_{29}$ (recovered by MASC or hypothesized as a key-schedule S-box) has an exact prime-field analogue:
- **$\mathbb{Z}_{29}$ Difference Distribution Table (DDT):** $\delta_S(a, b) = \#\{x \in \mathbb{Z}_{29} \mid S((x + a) \bmod 29) - S(x) \equiv b \pmod{29}\}$. For any affine map, $\Delta_S = 29$; for a multiplicative inverse / power map ($x^{-1} \bmod 29$), $\Delta_S \le 2$.
- **$\mathbb{Z}_{29}$ Additive Character Transform:** $\widehat{S}(u, v) = \sum_{x=0}^{28} \exp\!\left(\frac{2\pi i (v S(x) - u x)}{29}\right)$.
- **Value:** Gives a 10-line diagnostic in `affine.py` or `fingerprint.py` to test whether any candidate 29-symbol permutation or inter-page map is affine, almost-affine, or algebraically structured (e.g. $x^d \bmod 29$).

### Idea 3: 2D Decimated Diagonal & Route Transpositions (Z340-Style) in `solvers_ext.py`
**Source Inspiration:** Treatise §1.7 (Zodiac Z340 diagonal $(\Delta r = +1, \Delta c = +2) \pmod W$ transposition).

`sweep_transposition_z29` currently sweeps 1D columnar transpositions, Rail-Fence, and reversals. Liber Primus pages, however, have physical visual grids (line lengths recorded in `ciphers/layout.py`).
- **Implementation idea:** Add `2D_DIAGONAL_ROUTE` sweeps parameterized by `(width, delta_r, delta_c)` with $\gcd(\Delta c, W) = 1$ (plus spiral and boustrophedon readings), using both brute-force small widths ($W \in [5, 23]$) and the page's actual line-width mode from `layout.py`.
- **Note:** Because `empirical_unsolved_lp` has flat unigram IC ($\kappa \approx 1.000$), a pure transposition of English cannot explain the flat unigrams by itself—so 2D transposition should be paired with a downstream unigram/Caesar/Atbash or periodic Vigenère check (or tested via `coincidence_by_lag` on the untransposed stream).

### Idea 4: Adapting NIST SP 800-22 Concepts to Both Binary Overlays and $\mathbb{Z}_{29}$ Streams
**Source Inspiration:** Treatise §7.1–7.2 (15 NIST SP 800-22 tests & second-level uniformity).

Two distinct extensions make sense here:
1. **For binary container overlays & byte-key sources (`container.py`, `keymap.py`):** Implement lightweight pure-Python/NumPy versions of **DFT Spectral Peak Test**, **Binary Matrix Rank ($\mathbb{F}_2$)**, **Runs / Cusum**, and **Approximate Entropy** alongside `shannon_entropy_bytes` to detect structured non-randomness (e.g., OutGuess-like residual parity bias or PRNG periodicity) in image overlays or extracted payloads before mapping bytes via `keymap.py`.
2. **For $\mathbb{Z}_{29}$ unsolved runic streams (`lagcoinc.py`, `taxonomy.py`):**
   - **29-Channel Spectral (DFT) Test:** `lagcoinc.py` already computes the FFT of all 29 indicator channels. Inspecting the **normalized DFT magnitude spectrum** $|F_s(k)|$ (not just the inverse FFT autocorrelation) reveals non-integer or quasi-periodic modulation frequencies.
   - **$\mathbb{F}_{29}$ Matrix Rank Test:** Reshape consecutive runes into $4 \times 4$ or $5 \times 5$ matrices over $\mathbb{F}_{29}$ and evaluate rank distribution via Gaussian elimination over $\mathbb{F}_{29}$ to catch block-linear (Hill cipher) or low-rank LFSR streams.
   - **Second-Level $P$-Value Uniformity Across Unsolved Pages:** Apply the Treatise §7.2 10-bin $\chi^2$ uniformity test ($P_{\text{value}_T}$) to ensembles of per-page or per-segment $p$-values across all unsolved pages (`pages 15..70`) to detect weak global deviations from randomness that no single page crosses at $\alpha = 0.01$.

### Idea 5: Coordinate Vector Book-Cipher Engine $\langle s, l, w, c \rangle$ & XOR Multi-Stream Tooling
**Source Inspiration:** Treatise §1.3 (Vector Book Ciphers) & §1.4 (XOR Stream Arithmetic).

- **Vector Book Cipher (`running_key.py`):** Extend `corpus/reference_texts/` indexing to build `(section, line, word, char)` lookup tables so numeric sequences harvested from Cicada puzzles (such as the `204 812 934 280 1071` tuples in `corpus/runes_liber-primus__transcription--master.txt`) can be tested directly as 2D/3D/4D book coordinates rather than only linear character offsets.
- **XOR / GF(2) Overlay & Depth Analyzer (`container.py` / `keymap.py`):** Add a small utility for multi-file XOR convolution (`S1 ^ S2 ^ ...`) and crib-drag depth separation (`C1 ^ C2`) on binary/hex artifacts discovered in media overlays or PGP/hash payloads.

### Idea 6: JPEG DCT-Domain Steganalysis & Whitespace Channel Extraction
**Source Inspiration:** Treatise §1.5 (OutGuess DCT Coefficient Modulation & Trailing Whitespace Steganography).

`ciphers/provenance.py` and `ciphers/container.py` currently inspect JPEG markers (`APP0`, `APP2`, `SOF0..2`, `EOI`) and lossless PNG/BMP spatial LSBs, but cannot inspect JPEG quantized DCT coefficients. Adding a minimal JPEG Huffman/DCT-coefficient reader (or optional `jpegio` / `PIL` fallback when available) to compute **Westfeld-Pfitzmann PoV $\chi^2$ on AC DCT coefficients** and **histogram asymmetry $|\text{Hist}(2k) - \text{Hist}(2k+1)|$** would directly test for OutGuess-style two-pass embedding on Cicada JPEG carriers. Likewise, adding a 20-line trailing-whitespace (`0x20` = 0, `0x09` = 1) extractor in `container.py` covers text-carrier steganography.

### Idea 7: Algebraic / Lattice Solvers Over $\mathbb{F}_{29}$ for Linear Recurrence & Hill Hypotheses
**Source Inspiration:** Treatise §4.4 (Polynomial Systems) & §5.1 (LLL Lattice Reduction).

Because 29 is prime, $\mathbb{F}_{29}$ supports exact linear algebra and polynomial elimination without needing heavy generic Gröbner engines:
- **Known-Plaintext Hill Cipher Solver over $\mathbb{F}_{29}$:** Extend `drag_crib` in `taxonomy.py` so that when a crib aligns with a candidate key block of size $d \times d$ ($d = 2, 3, 4$), exact Gaussian elimination over $\mathbb{F}_{29}$ checks whether $\mathbf{C} \equiv \mathbf{K}\mathbf{P} \pmod{29}$ has a full-rank solution $\mathbf{K} \in \mathrm{GL}_d(\mathbb{F}_{29})$—testing polygraphic linear ciphers that per-column Vigenère solvers completely miss.
- **Short-Basis LLL for Modular Knapsack / Gematria Relations:** A lightweight pure-Python LLL (`ciphers/lattice29.py` or helper) on small dimensions ($n \le 20$) can search for hidden integer/modular relations among page prime sums (`14142`, `13555`, `13678`) and word Gematria weights.

### Idea 8: Unified FST Key-Scheduler & Single-Rune Algebraic Exclusion Gate
**Source Inspiration:** Treatise §1.1 (Affine Exclusion Proof) & §1.6 (Fehu Phase Reset vs. Pause).

- **Unified Finite-State Interrupter Search:** Combine `PAUSE_KEY`, `RESET_KEY` (Treatise §1.6), `OFFSET_SHIFT`, and affine key evolution $k_{i+1} = (a k_i + b) \bmod 29$ into a compact state-machine sweep in `interrupter.py` / `solvers_ext.py`, using `solve_interrupter_bigram_exact` whenever the transition graph stays chain/cycle-decomposable.
- **Exact Word-Length / Singleton Exclusion Filter:** Generalize the Treatise's §1.1 proof into a fast algebraic pre-check: given a page's 1-rune words (must map to `{A(24), I(10), O(3)}`) and 2-rune words (restricted to valid English 2-rune Futhorc words), immediately prune impossible $(\text{key}, \text{period})$ or $\mathrm{Aff}(\mathbb{Z}_{29})$ hypotheses before scoring full texts.

---

## 5. Summary Assessment

The Treatise provides a broad textbook survey of cryptography (classical, asymmetric, symmetric block, PQC, FHE, and NIST 800-22), whereas `trithemius-cicada` is a deeply specialized, empirically calibrated $\mathbb{F}_{29}$ cryptanalytic workstation. On Liber Primus–specific mathematics (`agrippa.py`, `interrupter.py`, `taxonomy.py`, `solvers_ext.py`, `lagcoinc.py`, `fingerprint.py`, `layout.py`), the software is both **more accurate** (catching the Gematria Primus duplication error and `DIVINITY` key bug present in the Treatise) and **statistically more rigorous** (exact conditioned Viterbi MRF, GPD tail p-values, Vovk-Wang e-values, optimizer-matched nulls, and split-half/LOCO validation). Conversely, the Treatise highlights concrete, high-leverage additions—particularly **spectral graph Fiedler clustering for MASC**, **2D diagonal transpositions**, **$\mathbb{F}_{29}$ DFT/Matrix-Rank/2nd-level uniformity diagnostics**, **$\mathbb{F}_{29}$ Hill/polygraphic crib solving**, **4D book-cipher indexing**, and **JPEG DCT / whitespace steganalysis**—that fit cleanly into the existing `ciphers/` architecture.
