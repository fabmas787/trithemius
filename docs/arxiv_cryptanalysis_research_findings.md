# arXiv Literature Synthesis: Cryptanalysis, Statistical Mathematics, Candidate Ranking & Steganalysis for `trithemius-cicada`

## 1. Purpose, Scope & Current Codebase Baseline

This report synthesizes peer-reviewed and preprint research retrieved from arXiv via the `literature-search-arxiv` workflow, filtered strictly against the problem domain of `trithemius-cicada`: offline, deterministic cryptanalysis of *Liber Primus* over $\mathbb{Z}_{29} / \mathbb{F}_{29}$, short-text statistical hypothesis testing ($N \approx 100\text{–}400$ symbols per page), candidate decryption ranking, and JPEG/container steganalysis. Prior to literature selection, the technical specification ([`TRITHEMIUS_SPECIFICATION.md`](../TRITHEMIUS_SPECIFICATION.md)), mathematical comparison notes ([`docs/treatise_math_comparison_and_ideas.md`](treatise_math_comparison_and_ideas.md)), carry-over architecture ([`CARRYOVER_CRACK.md`](../CARRYOVER_CRACK.md)), and active solver modules in `ciphers/` and `agents/` were audited so that methods already present in the codebase are not re-proposed as gaps.

Specifically, `trithemius-cicada` already implements several advanced techniques surveyed in the classical cryptanalysis literature: regularized Laplacian and asymmetric SVD vowel–consonant partitioning alongside Nuhn–Ney symbol-order beam search and AZdecrypt-style 2/3-cycle diagnostics ([`ciphers/spectral_masc.py`](../ciphers/spectral_masc.py)); $(n,m)$-decimated 2D route transpositions ([`ciphers/transposition_2d.py`](../ciphers/transposition_2d.py)); Mattson–Solomon transforms and Difference Distribution Tables over $\mathbb{F}_{29}$ ([`ciphers/spectral_sbox.py`](../ciphers/spectral_sbox.py)); ciphertext-only and known-plaintext $\mathbb{F}_{29}$ Hill solvers ([`ciphers/hill29.py`](../ciphers/hill29.py)); exact rational LLL lattice reduction ([`ciphers/lattice29.py`](../ciphers/lattice29.py)); skip-aware and FST beam decoding ([`ciphers/skip_beam.py`](../ciphers/skip_beam.py)); multi-register oracle evaluation and DECRYPT-style transcription uncertainty marginalization ([`ciphers/oracle_eval.py`](../ciphers/oracle_eval.py)); Parisel positional Jensen–Shannon divergence and Timm–Schinner self-citation diagnostics ([`ciphers/nist_f29.py`](../ciphers/nist_f29.py)); and OutGuess 0.2 self-calibrating blockiness, dual-histogram, and F5 DCT tests ([`ciphers/stego_dct.py`](../ciphers/stego_dct.py)).

The findings below isolate **only** mathematically grounded methods from arXiv that address real remaining limitations in the current software across four axes: (1) statistical hypothesis testing and sequential error control, (2) short-text candidate ranking and language modeling, (3) decryption and key-search architectures, and (4) JPEG DCT steganalysis.

---

## 2. Executive Summary of High-Value Proposals

| Priority | Axis | Proposed Method | Primary arXiv Source | Target Modules |
| :--- | :--- | :--- | :--- | :--- |
| **P1** | Statistical Maths | **Anytime-Valid Sequential Monte-Carlo by Betting** (Binomial Mixture $\bar{W}_t^{u_c}$ + Generalized Besag–Clifford e-process) | Fischer & Ramdas (`2401.07365v5`) | `ciphers/taxonomy.py`, `ciphers/layout.py` |
| **P1** | Statistical Maths | **Unnormalized Likelihood Ratio (ULR) Besag–Clifford E-Values** for weak signals & multi-page e-processes | Dombowsky, Engelhardt & Ramdas (`2603.15845v2`) | `ciphers/taxonomy.py`, `ciphers/oracle_eval.py` |
| **P1** | Candidate Ranking | **Generalized Language Model (GLM)**: All-Subset Skip $n$-Grams + Modified Kneser–Ney Continuation Smoothing | Pickhardt et al. (`1404.3377v1`) | `ciphers/spectral_masc.py`, `ciphers/taxonomy.py` |
| **P2** | Statistical Maths | **Donation e-LOND / Online SupFDR e-Closure** across cumulative SQLite ledger sessions | Xu, Fischer & Ramdas (`2603.24792v3`) | `ciphers/taxonomy.py`, `agents/ledger.py`, `agents/evidence.py` |
| **P2** | Candidate Ranking | **Entropy-Regularized N-Gram Objective + Viterbi DP Word Segmentation** prior to ANE/lexical scoring | Oranchak, Blake & Van Eycke (`2403.17350v1`) | `ciphers/taxonomy.py`, `ciphers/ane_engine.py`, `ciphers/transposition_2d.py` |
| **P2** | Statistical Maths | **Matched-Budget Non-Language & Edge-Coupling Permutation Controls** (anti-false-positive calibration) | Zhang & Sheng (`2610.34499v2`), Raghavendra (`2608.02999v1`) | `ciphers/fingerprint.py`, `ciphers/nist_f29.py`, `ciphers/oracle_eval.py` |
| **P3** | Decryption | **Symbol-Pooled Gumbel–Sinkhorn Bijective Decoding Head** (offline neural MASC/transposition warm-starter) | Shen & Smith (`2509.07282v2`) | `ciphers/ane_engine.py`, `ciphers/spectral_masc.py` |
| **P3** | Decryption | **Beta-Interpolated Anchor Word Lattice + Subword Trie Beam Search** for partial book/nomenclator codes | Chu, Valenti & Knight (`2010.04746v1`) | `ciphers/book_xor.py`, `ciphers/running_key.py` |
| **P3** | Decryption | **Noise-Tolerant BiLSTM + Self-Attention** for shared-pool homophonic substitution with transcription errors | Bruton, Beloucif & Megyesi (`2606.05078v1`) | `ciphers/oracle_eval.py`, `ciphers/spectral_masc.py` |
| **P3** | Steganalysis | **Incompatible $8 \times 8$ JPEG Block Detection** (A\* antecedent heuristic + LRT on QF100 scans) | Levecque, Butora & Bas (`2402.13660v2`) | `ciphers/stego_dct.py`, `ciphers/provenance.py` |

---

## 3. Statistical Mathematics & Sequential Hypothesis Testing

### 3.1 Anytime-Valid Sequential Monte-Carlo Testing by Betting (`2401.07365v5`)

**Current Gap in `trithemius-cicada`:** In [`ciphers/taxonomy.py`](../ciphers/taxonomy.py) (`sequential_mc_pvalue` and `surrogate_shuffle_test`), the workstation runs a classical Besag–Clifford stopping loop ($h=10$, $n_{\max}=1000$) over doublet-repaired permutations, computes $p_{\text{val}} = (\text{exceedances} + 1) / (\text{trials} + 1)$ (or an ad-hoc Method-of-Moments GPD tail fit when `exceedances == 0`), and converts that $p$-value into an e-value via the static Vovk–Wang $\kappa=0.5$ calibrator $e = 0.5\,p^{-0.5}$ (`_calibrated_e_value`). Two structural limitations follow from this design. First, classical Besag–Clifford only stops early for *futility* (once $h$ exceedances occur) and never stops early for *rejection*, forcing every plausible candidate to burn all 1,000 permutations (and making expensive optimizer-matched null sweeps in `_estimate_optimizer_matched_null` slow). Second, passing a discrete Besag–Clifford $p$-value through $0.5\,p^{-0.5}$ sacrifices substantial power relative to constructing an e-process directly during permutation sampling.

**Method from Literature:** Fischer & Ramdas (2024, *Sequential Monte-Carlo testing by betting*, [`arXiv:2401.07365v5`](https://arxiv.org/abs/2401.07365v5)) formalize permutation testing as a sequential betting game over binary exceedance indicators $I_t = \mathbb{1}\{Y_t \ge Y_0\}$ with cumulative loss count $L_t = \sum_{s=1}^t I_s$. Under exchangeability ($H_0$), any nonnegative bet satisfying

$$\mathbb{E}_{H_0}[B_t(I_t) \mid I_1^{t-1}] = B_t(0)\frac{t - L_{t-1}}{t+1} + B_t(1)\frac{1 + L_{t-1}}{t+1} = 1$$

produces a test martingale $W_t = \prod_{s=1}^t B_s(I_s)$ that is an **e-process** valid at *any* data-dependent stopping time $\tau$ ($\mathbb{E}_{H_0}[W_\tau] \le 1$), with anytime-valid $p$-process $Q_t = (\sup_{s \le t} W_s)^{-1}$. Crucially, their **Binomial Mixture Strategy** with uniform working prior $u_c(p) = \mathbb{1}\{p \le c\}/c$ ($0 < c < \alpha$) admits a simple closed-form wealth after $t$ permutations and $\ell = L_t$ exceedances (Proposition 5.2, Algorithm 3):

$$\bar{W}_t^{u_c}(\ell) = \frac{1 - \operatorname{Bin}(\ell;\, t+1,\, c)}{c}$$

where $\operatorname{Bin}(\ell; t+1, c)$ is the binomial CDF. Choosing $c$ slightly below $\alpha$ (e.g. $c = 0.0085$ for $\alpha = 0.01$) enables **bidirectional early stopping**—halting for rejection as soon as $\bar{W}_t^{u_c} \ge 1/\alpha$ (e.g., within ~40–80 shuffles on strong signals instead of 1,000) or for futility when $\bar{W}_t^{u_c} < \alpha$—while guaranteeing **zero resampling risk** for every limiting permutation $p$-value $Q_{\lim} \in [0, c)$ (Corollary 5.4). Furthermore, Section 6.3 (Proposition 6.4) provides an exact anytime-valid generalization of Besag–Clifford itself that allows continuing beyond $\gamma(h, T_{\max})$ without invalidating Type-I error control.

**Implementation Fit:** Replace or augment `_calibrated_e_value` and `sequential_mc_pvalue` in `ciphers/taxonomy.py` (and `estimate_mutual_information` in `ciphers/layout.py`) with a pure-Python `binomial_mixture_e_process` using `math.lgamma`/`math.comb` or regularized incomplete beta (`betainc`), immediately cutting permutation runtime on strong candidates and yielding true test-martingale e-values instead of post-hoc $p$-to-$e$ conversions.

---

### 3.2 Unnormalized Likelihood Ratio (ULR) Besag–Clifford E-Values (`2603.15845v2`)

**Current Gap in `trithemius-cicada`:** In `surrogate_shuffle_test`, two candidates that both achieve `0` exceedances out of $1000$ permutations—one barely clearing the null maximum and another sitting $15\sigma$ above it—receive identical rank-based exceedance statistics and rely on a MoM Generalized Pareto fit over the top 15% of null draws (`_fit_gpd_tail_pvalue`), which can fail or fall back to Gaussian normality when the finite-sample score distribution is skewed or heavy-tailed.

**Method from Literature:** Dombowsky, Engelhardt & Ramdas (2026, *Besag-Clifford e-values for unnormalized testing*, [`arXiv:2603.15845v2`](https://arxiv.org/abs/2603.15845v2)) construct exact **soft-rank / unnormalized likelihood ratio e-values** directly from any nonnegative test statistic $T(X) > 0$ using $M$ exchangeable Besag–Clifford null draws $Y^{(1)}, \dots, Y^{(M)}$:

$$\hat{U}_t(X) = \frac{(M + 1)\, T(X)}{T(X) + \sum_{m=1}^{M} T\bigl(Y^{(m)}\bigr)}$$

Because $(X, Y^{(1)}, \dots, Y^{(M)})$ are exchangeable under $H_0$, $\mathbb{E}_{H_0}[\hat{U}_t(X)] \le 1$ holds **exactly in finite samples** for any $M \ge 1$ without requiring knowledge of the normalizing constant of $T(X)$. Theorem 3 and Corollary 1 prove that when $T(X) = \exp(\eta \cdot S(X))$ (a power-likelihood or Boltzmann-weighted score, e.g., from `score_composite_runes` or `SparseNgramLM`), $\hat{U}_t(X)$ dominates binary rank indicators on weak signals near the null–alternative boundary because it preserves continuous score margins. Moreover, Section 4 defines a **Besag–Clifford e-process** across $t$ independent pages or disjoint segments $X_1, \dots, X_t$:

$$\hat{E}_t = \prod_{i=1}^{t} \bigl(1 - \lambda_{i-1} + \lambda_{i-1}\,\hat{U}_i(X_i)\bigr), \qquad \lambda_{i-1} \in [0, 1] \text{ predictable}$$

which asymptotically recovers the full KL growth rate $\mathrm{KL}(Q, P)$ as $M \to \infty$ (Proposition 7–8).

**Implementation Fit:** This fits `trithemius-cicada` in two places: (1) replacing ad-hoc GPD + Vovk–Wang calibration on weak single-page candidates with $\hat{U}(X)$ for $T(X) = \exp(\eta \cdot \text{score}(X))$ (calibrated so $\eta$ maximizes empirical e-power on `plant_and_recover_benchmark`), and (2) forming cross-page e-processes $\hat{E}_t$ across multi-page chapters (e.g., *Welcome* or *Koan* sections) instead of combining only fixed-horizon $p$-values in `second_level_uniformity_suite` (`ciphers/nist_f29.py`).

---

### 3.3 Online Multiple Testing Across Ledger Sessions via Donation e-LOND (`2603.24792v3`)

**Current Gap in `trithemius-cicada`:** In [`ciphers/taxonomy.py`](../ciphers/taxonomy.py) (lines 2680–2692), single-candidate evaluations pull the cumulative historical attempt count $K = \text{count\_attempts(family)}$ from [`agents/ledger.py`](../agents/ledger.py) and apply Šidák FWER adjustment $p_{\text{adj}} = 1 - (1 - p)^K$ alongside $e_{\text{adj}} = e / K$. Over weeks of cryptanalytic sweeps across 74 pages and 19 hypothesis families, $K$ grows into the tens or hundreds of thousands, driving $e_{\text{adj}} \to 0$ and collapsing discovery power for genuine signals tested later.

**Method from Literature:** Xu, Fischer & Ramdas (2026, *Improving online FDR procedures via online analogs of e-closure and compound e-values*, [`arXiv:2603.24792v3`](https://arxiv.org/abs/2603.24792v3)) solve the sequential accumulation problem under **arbitrary dependence** among hypotheses $H_1, H_2, \dots$ (critical when the same page is tested with overlapping keys, periods, and cipher families). They introduce **$\gamma$-online compound e-values via donation** (`donation e-LOND`, Section 2.2, Eq. 8, Theorem 8). Given any nonnegative discount sequence $\sum_{t=1}^\infty \gamma_t \le 1$ and target $\mathrm{SupFDR}$ bound $\delta$:

$$\bar{W}_t := \sum_{i \in R_{t-1}} \gamma_i \left(\left(E_i - \frac{1}{\delta \gamma_i (|R_{t-1}| + 1)}\right) \wedge 1\right) + \sum_{i \in [t-1] \setminus R_{t-1}} \gamma_i (E_i \wedge 1)$$

$$\alpha_t := \frac{\delta \gamma_t (|R_{t-1}| + 1)}{1 - \bigl(\delta (|R_{t-1}| + 1)\,\bar{W}_t \wedge 1\bigr)}$$

Past non-discoveries donate $\gamma_i (E_i \wedge 1)$ and strong past discoveries donate excess e-value mass above their rejection threshold to boost future test levels $\alpha_t$ while strictly controlling $\mathbb{E}[\sup_{t \in \mathbb{N}} \mathrm{FDP}(R_t)] \le \delta$ at all times under arbitrary dependence, computable in $O(\log t)$ per step using an augmented tree (or indexed summary columns in SQLite).

**Implementation Fit:** Store per-attempt $E_i$ and $\gamma_i$ weights in `agents/ledger.py` / `agents/evidence.py` and expose a `donation_elond` online FDR gate alongside the current Šidák FWER gate so cross-session sweeps retain high power as the ledger grows, while preserving strict anytime-valid error guarantees.

---

### 3.4 Matched-Budget Non-Language & Edge-Coupling Controls (`2610.34499v2`, `2608.02999v1`)

**Current Gap in `trithemius-cicada`:** Statistical validation in `ciphers/taxonomy.py`, `ciphers/oracle_eval.py`, and `ciphers/fingerprint.py` tests candidate plaintexts against *within-page random shuffles* (plus doublet repair). However, both Zhang & Sheng (2026) and Raghavendra (2026) demonstrate that non-linguistic structured processes (or overfitting key tables on short texts) routinely beat uniform/shuffled baselines on conditional entropy, Zipf slopes, and lexical hit ratios.

**Methods from Literature:**
1. Zhang & Sheng (2026, *Can Statistics Tell Whether an Undeciphered Text Is Language? Calibrated Tests on the Voynich Manuscript*, [`arXiv:2610.34499v2`](https://arxiv.org/abs/2610.34499v2)) formalize **calibrated decipherment-gap testing** (Section 6). Every solver $S$ is run with the **identical search budget** on (a) the target text, (b) held-out positive controls of known plaintext encrypted under the hypothesized cipher family (including miscopying/noise), (c) page-shuffled and line-position-shuffled versions, and (d) synthetic non-linguistic Markov/copying controls (`Copy-T`). Crucially, Section 6.1 and Section 6.4 introduce two sharp diagnostic controls: **boundary-preserving shuffles** (permuting only words sharing the same first and last symbol to test whether apparent order comes solely from local token-edge coupling rather than linguistic syntax) and **split-half table generalization gaps** (measuring bits-per-token gain of a learned symbol/word table on the held-out half against the *maximum* gain over twin non-plaintext controls that preserve symbol frequencies and choices).
2. Raghavendra (2026, *On the Non-Specificity of Statistical Measures Used in Script Decipherment*, [`arXiv:2608.02999v1`](https://arxiv.org/abs/2608.02999v1)) reinforces this with a **grouped 70/15/15 train/val/test evaluation protocol** (deduplicating repeated passages across splits so repeated phrases cannot leak into segmentation scores) and an explicit **method-level registry** distinguishing exact categorical tests from descriptive compatibility metrics.

**Implementation Fit:** Add a `calibrated_control_gap` evaluator to `ciphers/fingerprint.py` / `ciphers/oracle_eval.py` that pairs `plant_and_recover_benchmark` with non-linguistic Markov/anti-repeat copyist controls (`Copy-T` analogue in $\mathbb{Z}_{29}$) and boundary-preserving word shuffles, preventing false-positive claims on short, highly constrained candidate outputs.

---

## 4. Candidate Ranking & Short-Text Language Modeling

### 4.1 Generalized Language Model (GLM): All-Subset Skip $n$-Grams + Modified Kneser–Ney (`1404.3377v1`)

**Current Gap in `trithemius-cicada`:** [`ciphers/taxonomy.py`](../ciphers/taxonomy.py) scores candidates primarily with a first-order hybrid bigram table (`RUNIC_BIGRAM_LOGP`) plus an additive word-length bonus (`score_composite_runes`), while [`ciphers/spectral_masc.py`](../ciphers/spectral_masc.py) implements `SparseNgramLM` using 5-gram **Stupid Backoff** ($\alpha = 0.4$). Stupid Backoff suffers from two well-known defects in cryptanalysis: it omits Kneser–Ney continuation counts (overweighting frequent unigrams inside rare histories), and it backs off *strictly left-to-right* ($\partial_1$), meaning a single wrong key byte, F-skip perturbation, homophone, or transcription error anywhere inside a 5-rune window forces complete backoff past the corrupted position.

**Method from Literature:** Pickhardt et al. (2014, *A Generalized Language Model as the Combination of Skipped n-grams and Modified Kneser-Ney Smoothing*, [`arXiv:1404.3377v1`](https://arxiv.org/abs/1404.3377v1)) generalize Modified Kneser–Ney (MKN) smoothing by defining the positional skip operator $\partial_j$, which replaces symbol $j$ in the context $w_{i-n+1}^{i-1}$ with a wildcard rather than discarding only the oldest symbol $\partial_1$. At the highest order, the conditional probability interpolates across *all* $n-1$ single-skip lower-order models:

$$P_{\text{GLM}}(w_i \mid w_{i-n+1}^{i-1}) = \frac{\max\{c(w_{i-n+1}^i) - D(c(w_{i-n+1}^i)),\, 0\}}{c(w_{i-n+1}^{i-1})} + \gamma_{\text{high}}(w_{i-n+1}^{i-1}) \sum_{j=1}^{n-1} \frac{1}{n-1} \hat{P}_{\text{GLM}}(w_i \mid \partial_j w_{i-n+1}^{i-1})$$

Recursively, lower-order skip models use generalized **skip-continuation counts** $N_{1+}(\partial_j (w_{i-n}^i))$ and $N_{1+}(\partial_j (w_{i-n}^{i-1}\bullet))$ (Eqs. 5–6). Crucially for `trithemius-cicada`, Pickhardt et al. show empirically that perplexity reductions over standard MKN are largest when **training corpora are small and sparse**—reaching a **25.7% perplexity reduction** on their smallest training split (736 KB), directly mirroring the size scale of *Liber Primus* solved pages plus `corpus/reference_texts/`.

**Implementation Fit:** Over $|\Sigma| = 29$ Futhorc runes up to $n = 5$, there are only $2^{n-1} = 16$ bitmask skip patterns per context, making exact precomputation of all skip counts and MKN continuation counts compact in memory and fast at inference time. Replacing Stupid Backoff in `SparseNgramLM` (`ciphers/spectral_masc.py`) with a cached `GeneralizedSkipKneserNeyLM` will directly boost ranking accuracy on partially decrypted, F-skip-perturbed, and noisy short ciphertexts ($N \approx 100\text{–}300$).

---

### 4.2 Entropy-Regularized N-Gram Objective & Automatic DP Word Segmentation (`2403.17350v1`)

**Current Gap in `trithemius-cicada`:** In [`ciphers/taxonomy.py`](../ciphers/taxonomy.py) and [`ciphers/spectral_masc.py`](../ciphers/spectral_masc.py), solver objectives maximize mean n-gram log-likelihood plus an unspaced word-hit bonus, relying on a post-hoc `doublet_rate_plausibility` filter at $N \ge 120$ (`ciphers/al_kindi.py`) to catch degenerate outputs. Furthermore, `_format_decrypted_with_separators` copies word boundaries directly from the *ciphertext* (`target_text`). Whenever a transposition cipher (e.g., `sweep_2d_routes_z29`), unspaced transcript, or null-insertion cipher shifts or erases word boundaries, downstream word-coverage checks and `ane_engine.py` (`all-MiniLM-L6-v2` WordPiece tokenization) receive an unspaced character string and fail to recognize real English words.

**Method from Literature:** Oranchak, Blake & Van Eycke (2024, *The Solution of the Zodiac Killer's 340-Character Cipher*, [`arXiv:2403.17350v1`](https://arxiv.org/abs/2403.17350v1)) document two concrete ranking mechanisms inside AZdecrypt that proved decisive on Z340 (Sections 5.3–5.4, p. 24–25):
1. **Entropy-Regularized Composite Fitness (Footnote 6, p. 24):** High-order n-gram hill-climbers and beam searches frequently collapse onto repetitive high-probability motifs (*"n-gram spaghetti"*, e.g. repeating `EEEE` or `THETHE`). AZdecrypt counters this directly inside the search objective by combining n-gram log-likelihood with plaintext unigram Shannon entropy $H(P)$ (or an explicit KL penalty against expected English unigram entropy $\approx 4.18$ bits / rune-space equivalent) so degenerate low-diversity keys are penalized *during* optimization rather than filtered only in Phase 10.
2. **N-Gram / Lexicon DP Word Segmentation before Reranking (Section 5.4, p. 25):** Automatically inserting word boundaries into unspaced candidate plaintexts via dynamic programming / n-gram boundary likelihood was explicitly credited with surfacing the initial 23%-legible Z340 breakthrough (`HOPE YOU ARE`, `TRYING TO CATCH ME`, `THE GAS CHAMBER`).
3. **Period-$p$ Repeating Bigram Sieve & Multiplicity Scaling (Sections 5.2, 5.4):** Alongside lag-coincidence IoC, Z340 used the raw **repeating-bigram count** $R(p) = \sum_b \max(0, c_p(b) - 1)$ at distance $p$ (Algorithm 1) normalized against shuffled null distributions to rank 655,088 transposition candidates before running expensive substitution solvers, and tracked cipher **multiplicity** $\mu = |\Sigma_{\text{cipher}}| / N$ to adjust n-gram order ($5\text{-gram} \to 6/7\text{-gram}$) when multiplicity is high.

**Implementation Fit:** Add an inline unigram-entropy / KL regularizer term into `solve_masc_z29`, `solve_masc_beam_search`, and `sweep_2d_routes_z29`; add a fast $O(N \cdot L_{\max})$ Viterbi word segmenter using `wordlists/` frequencies before passing transposition or unspaced candidates into `ane_engine.py` (`score_candidate_naturalness_neural`) and `al_kindi.py`; and add systematic grid-split search ($a + b = H$, $a + b = W$) to `ciphers/transposition_2d.py` (extending `_split_largo_perms` beyond fixed Largo splits).

---

## 5. Decryption & Cryptanalysis Architectures

### 5.1 Symbol-Pooled Gumbel–Sinkhorn Bijective Decoding (`2509.07282v2`)

**Current Gap in `trithemius-cicada`:** Monoalphabetic and hybrid substitution solving (`ciphers/spectral_masc.py` and `ciphers/solvers_ext.py`) relies on discrete Nuhn–Ney symbol-order beam search and simulated annealing, which struggle when $N$ is short or when mild transposition/noise perturbs local bigrams before the beam locks early assignments. Meanwhile, [`ciphers/ane_engine.py`](../ciphers/ane_engine.py) uses CoreML/ANE solely for post-hoc cosine similarity reranking (`all-MiniLM-L6-v2`), not for decipherment itself.

**Method from Literature:** Shen & Smith (2025, *ALICE: An Interpretable Neural Architecture for Generalization in Substitution Ciphers*, [`arXiv:2509.07282v2`](https://arxiv.org/abs/2509.07282v2)) introduce an encoder-only Transformer with two cryptographically faithful inductive biases (Section 2, Figure 1):
1. **Symbol-Wise Token Pooling:** Before the decoding head, hidden representations are averaged across all occurrences of each unique ciphertext symbol $c \in \Sigma$, guaranteeing global key consistency across distant positions.
2. **Differentiable Bijective Decoding Head via Sinkhorn–Knopp / Linear Assignment:** Cross-attention with $M$ learnable queries maps pooled symbol embeddings to a $M \times M$ score matrix $X \in \mathbb{R}^{29 \times 29}$. During training, **Gumbel–Sinkhorn** normalization $P \sim \mathcal{S}((X + \epsilon)/\tau)$ produces a differentiable doubly stochastic relaxation; at inference time, exact **Hungarian / Jonker–Volgenant linear assignment** $P^* = \arg\max_{P \in \mathcal{P}_{29}} \langle X, P \rangle_F$ extracts an explicit, guaranteed-bijective 1-to-1 rune permutation matrix in $<1\text{ ms}$.

**Implementation Fit:** Because *Liber Primus* uses $M = 29$, an offline-trained compact ALICE-BIJECTIVE ONNX model exported to CoreML/ANE (`ane_engine.py`)—trained purely on synthetic $\mathbb{Z}_{29}$ plaintexts from `corpus/reference_texts/`—could generate high-quality initial bijections in milliseconds to warm-start `solve_masc_beam_search` and `solve_masc_z29` SA polish without any network access. Even without neural training, the **Sinkhorn-to-Hungarian matrix projection** is useful as a continuous relaxation step inside iterative key refinement.

---

### 5.2 Beta-Interpolated Anchor Word Lattice + Subword Trie Beam Search (`2010.04746v1`)

**Current Gap in `trithemius-cicada`:** [`ciphers/book_xor.py`](../ciphers/book_xor.py) implements `BookIndex` for exact 4D coordinate lookup `(section, line, word, char)`, and [`ciphers/running_key.py`](../ciphers/running_key.py) scans contiguous sliding windows. If an unsolved *Liber Primus* numeric sequence or word-level nomenclator uses an *unknown* dictionary/edition or partial crib anchors where indices are only approximately monotonic or partially known, exact lookup fails completely.

**Method from Literature:** Chu, Valenti & Knight (2020, *Solving Historical Dictionary Codes with a Neural Language Model*, [`arXiv:2010.04746v1`](https://arxiv.org/abs/2010.04746v1)) attack partially known alphabetic/ordered dictionary codes by combining known anchors with a **Beta-distribution positional word lattice** (Section 5, Figure 4–5). Given two known anchor entries bracketing an unknown code at relative fractional position $m \in (0, 1)$, each candidate word $i$ among $M$ dictionary entries between those anchors receives prior probability mass:

$$p_i = \int_{(i-1)/M}^{i/M} B'(x;\, m, \beta)\,dx, \qquad B'(x;\, m, \beta) = \operatorname{Beta}\!\left(x;\, \alpha = \frac{m\beta - 2m + 1}{1 - m},\, \beta\right)$$

with sharpness $\beta = 5$. Morphological inflections divide parent probability equally, and the resulting word lattice is searched via **beam search over a subword trie** scored by a language model (a local Kneser–Ney/GLM or ANE/local LM), allowing entire alphabetical neighborhoods to be pruned together when a prefix drops off the beam.

**Implementation Fit:** Directly extends `BookIndex` (`ciphers/book_xor.py`) and `transcription_uncertainty_score` (`ciphers/oracle_eval.py`) to handle ordered lexicon/nomenclator hypotheses (such as numeric sequences in *Liber Primus* transcripts or Gematria-ordered wordlists) when the exact source edition differs slightly from `corpus/reference_texts/`.

---

### 5.3 Noise-Tolerant BiLSTM + Self-Attention for Shared-Pool Homophonic Ciphers (`2606.05078v1`)

**Current Gap in `trithemius-cicada`:** While [`ciphers/skip_beam.py`](../ciphers/skip_beam.py) handles dynamic keystream skips (`anti_repeat`) and [`ciphers/spectral_masc.py`](../ciphers/spectral_masc.py) solves 1-to-1 MASC, `trithemius-cicada` has no general solver for **homophonic substitution** (many-to-one, or variable-length cipher codes) in the presence of transcription errors or symbol insertions/deletions.

**Method from Literature:** Bruton, Beloucif & Megyesi (2026, *Attention-Augmented LSTMs for Automatic Homophonic Ciphertext Decipherment*, [`arXiv:2606.05078v1`](https://arxiv.org/abs/2606.05078v1)) demonstrate that a multi-layer BiLSTM concatenated with Multi-Head Self-Attention ($[\overleftrightarrow{h}_t; a_t] \to \text{LayerNorm} \to \text{Linear}$) trained with 5% simulated transcription noise (substitutions/insertions) and variable-length symbol groupings achieves near-ceiling character F1 even on **50-character** ciphertexts when ciphertexts draw from a shared homophonic pool.

**Applicability & Caveat:** As Section 3.1 of the paper explicitly notes, this architecture assumes a **shared homophonic code pool** across training and target documents rather than per-document arbitrary assignments. For *Liber Primus*, it is therefore applicable only if multiple unsolved sections reuse a consistent extended glyph/number encoding or if trained synthetically to model transcription noise over known Futhorc/number mappings, whereas arbitrary per-page homophonic keys still require n-gram / EM / SA solvers (as in `2403.17350v1` and `2610.34499v2`).

---

## 6. Container & JPEG DCT Steganalysis

### 6.1 Incompatible $8 \times 8$ JPEG Block Detection (`2402.13660v2`)

**Current Gap in `trithemius-cicada`:** [`ciphers/stego_dct.py`](../ciphers/stego_dct.py) implements OutGuess 0.2 self-calibrating blockiness $\hat{\beta}$, dual histograms, Westfeld–Pfitzmann PoV $\chi^2$, and F5 zero-shrinkage detection, while [`ciphers/provenance.py`](../ciphers/provenance.py) checks JPEG SOF geometry (`2400x3600`), APP0 density (`400 DPI`), and APP2 ICC markers (`Artifex Software 2011`). None of these tests exploit **algebraic non-surjectivity** of the JPEG compression pipeline, which can prove steganographic modification with zero false alarms even when statistical histograms look natural (e.g., content-adaptive J-UNIWARD/UERD or ultra-low payloads).

**Method from Literature:** Levecque, Butora & Bas (2024, *Finding Incompatible Blocks for Reliable JPEG Steganalysis*, [`arXiv:2402.13660v2`](https://arxiv.org/abs/2402.13660v2)) observe that forward DCT followed by quantization $c = [f_{\text{DCT}}(x) / Q]$ is **not surjective** at high quality factors (specifically **QF100**; Section III-B notes compatibility becomes trivial at QF99 and below). An observed $8 \times 8$ DCT block $c$ is *incompatible* if no integer pixel block $\tilde{x} \in \{0, \dots, 255\}^{64}$ satisfies:

$$g_c(\tilde{x}) = \left\| c - \frac{f_{\text{DCT}}(\tilde{x})}{Q} \right\|_\infty < \frac{1}{2}$$

Two complementary detectors are formulated:
1. **A\*-Style Antecedent Search + Likelihood Ratio Test (Algorithm 1 & Section V-B):** Starting from the decompressed rounded block $x' = [f_{\text{IDCT}}(Q \times c)]$, a priority-queue search over $\pm 1$ pixel perturbations ordered by $g_c(\tilde{x})$ quickly finds antecedents for compatible cover blocks. Blocks are prioritized by **spatial rounding-error variance** (Section V-C) and scored over $n$ tested blocks via an LRT comparing timeout indicators $T = (t_1, \dots, t_n)$ under $H_0$ ($m_i = 0$) vs. $H_1$ ($m_i \ge 1$).
2. **Exact ILP Infeasibility Proof (Section III-D & V-A):** Under a linear floating-point DCT model, finding integer compression error $k \in \mathbb{Z}^{64}$ such that $|f_{\text{DCT}}(k - e)| \le \frac{1}{2}$ (where $e = x' - f_{\text{IDCT}}(c \cdot Q)$) yields a **zero-false-alarm proof** whenever the ILP is infeasible, achieving near-1.0 detection power by ~0.03 bpp on 1,024-block images.

**Implementation Fit & Scope Caveat:** `ciphers/stego_dct.py` already contains an exact orthonormal 2D FDCT/IDCT (`_fdct_2d_blocks`, `_idct_2d_blocks`) and pure-Python SOF0 Huffman parser. Adding Algorithm 1's priority-queue antecedent search + rounding-error-variance block ranking (`ciphers/stego_dct.py`) is self-contained and dependency-free. However, because incompatible blocks vanish below QF99, any integration in `provenance.py` / `stego_dct.py` should **gate on detected quantization table quality ($\text{QF} \approx 100$ / max $Q_{i,j} = 1$)** before running antecedent searches on *Liber Primus* JPEG scans.

---

## 7. Recommended Implementation Roadmap

1. **Immediate High-ROI Upgrades (Pure Math, Zero New Dependencies):**
   - Implement **Binomial Mixture Betting E-Process** (`2401.07365v5`) and **ULR Besag–Clifford E-Value** (`2603.15845v2`) in `ciphers/taxonomy.py`, cutting Monte Carlo runtime on true/strong hits while eliminating MoM GPD fallback fragility.
   - Implement **Generalized Skip $n$-Gram Modified Kneser–Ney LM** (`1404.3377v1`) in `ciphers/spectral_masc.py` (with cached continuation tables in `vectordb/`), replacing Stupid Backoff.
   - Add **unigram entropy regularization** and **DP word segmentation** (`2403.17350v1`) before `ane_engine.py` reranking and inside `sweep_2d_routes_z29` / `solve_masc_beam_search`, plus systematic grid-split enumeration in `ciphers/transposition_2d.py`.
2. **Epistemic & Ledger Accounting Upgrades:**
   - Integrate **Donation e-LOND** (`2603.24792v3`) into `agents/ledger.py` and `agents/evidence.py` as an online FDR alternative to cumulative Šidák FWER punishment.
   - Add **matched-budget non-language (`Copy-T`) & boundary-preserving shuffle controls** (`2610.34499v2`, `2608.02999v1`) to `ciphers/fingerprint.py` and `ciphers/oracle_eval.py`.
3. **Exploratory Solver & Steganalysis Extensions:**
   - Prototype **QF100 Incompatible Block LRT** (`2402.13660v2`) in `ciphers/stego_dct.py` gated on quantization-table inspection.
   - Evaluate **Beta-interpolated anchor word lattices** (`2010.04746v1`) in `ciphers/book_xor.py` and an offline **ALICE-BIJECTIVE Gumbel–Sinkhorn** warm-start model (`2509.07282v2`) for `ciphers/ane_engine.py`.

---

## 8. Referenced arXiv Papers

All findings in this document were derived using the `literature-search-arxiv` skill by searching the arXiv API and inspecting the downloaded full-text PDFs of the papers below (subject to arXiv API Terms of Use at <https://info.arxiv.org/help/api/index.html> and each paper's individual license):

1. Pickhardt, R., Gottron, T., Körner, M., Wagner, P. G., Speicher, T., & Staab, S. (2014). *A Generalized Language Model as the Combination of Skipped n-grams and Modified Kneser-Ney Smoothing*. <https://arxiv.org/abs/1404.3377v1> (PDF: <https://arxiv.org/pdf/1404.3377v1>)
2. Chu, C., Valenti, R., & Knight, K. (2020). *Solving Historical Dictionary Codes with a Neural Language Model*. <https://arxiv.org/abs/2010.04746v1> (PDF: <https://arxiv.org/pdf/2010.04746v1>)
3. Fischer, L., & Ramdas, A. (2024). *Sequential Monte-Carlo testing by betting*. <https://arxiv.org/abs/2401.07365v5> (PDF: <https://arxiv.org/pdf/2401.07365v5>)
4. Levecque, E., Butora, J., & Bas, P. (2024). *Finding Incompatible Blocks for Reliable JPEG Steganalysis*. <https://arxiv.org/abs/2402.13660v2> (PDF: <https://arxiv.org/pdf/2402.13660v2>)
5. Oranchak, D., Blake, S., & Van Eycke, J. (2024). *The Solution of the Zodiac Killer's 340-Character Cipher*. <https://arxiv.org/abs/2403.17350v1> (PDF: <https://arxiv.org/pdf/2403.17350v1>)
6. Shen, J., & Smith, L. M. (2025). *ALICE: An Interpretable Neural Architecture for Generalization in Substitution Ciphers*. <https://arxiv.org/abs/2509.07282v2> (PDF: <https://arxiv.org/pdf/2509.07282v2>)
7. Dombowsky, A., Engelhardt, B. E., & Ramdas, A. (2026). *Besag-Clifford e-values for unnormalized testing*. <https://arxiv.org/abs/2603.15845v2> (PDF: <https://arxiv.org/pdf/2603.15845v2>)
8. Xu, Z., Fischer, L., & Ramdas, A. (2026). *Improving online FDR procedures via online analogs of e-closure and compound e-values*. <https://arxiv.org/abs/2603.24792v3> (PDF: <https://arxiv.org/pdf/2603.24792v3>)
9. Bruton, M., Beloucif, M., & Megyesi, B. (2026). *Attention-Augmented LSTMs for Automatic Homophonic Ciphertext Decipherment*. <https://arxiv.org/abs/2606.05078v1> (PDF: <https://arxiv.org/pdf/2606.05078v1>)
10. Raghavendra, N. (2026). *On the Non-Specificity of Statistical Measures Used in Script Decipherment*. <https://arxiv.org/abs/2608.02999v1> (PDF: <https://arxiv.org/pdf/2608.02999v1>)
11. Zhang, X., & Sheng, V. S. (2026). *Can Statistics Tell Whether an Undeciphered Text Is Language? Calibrated Tests on the Voynich Manuscript*. <https://arxiv.org/abs/2610.34499v2> (PDF: <https://arxiv.org/pdf/2610.34499v2>)
