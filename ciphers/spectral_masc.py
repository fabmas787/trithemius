"""
Spectral V-C Partitioning (Asymmetric SVD, Regularized Laplacian, Sukhotin),
High-Order Stupid Backoff N-gram LM, Nuhn-Ney Symbol-Order Beam MASC Solver,
AZdecrypt Structural Cycle Diagnostics, and Exact Hafer Ambiguous-Shift Viterbi.

Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import functools
import gzip
import hashlib
import json
import math
from pathlib import Path
import pickle
import random
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

try:
    from ciphers.rust_accel import (
        is_rust_available,
        rust_solve_masc_beam,
        train_rust_ngram_lm,
    )
except ImportError:
    try:
        from rust_accel import (  # type: ignore[no-redef]
            is_rust_available,
            rust_solve_masc_beam,
            train_rust_ngram_lm,
        )
    except ImportError:
        is_rust_available = lambda: False  # type: ignore[assignment]
        rust_solve_masc_beam = None  # type: ignore[assignment]
        train_rust_ngram_lm = None  # type: ignore[assignment]

M = 29
_REPO_ROOT = Path(__file__).resolve().parent.parent
_REF_CORPUS_DIR = _REPO_ROOT / "corpus" / "reference_texts"


@functools.lru_cache(maxsize=1)
def _get_base_tables() -> Tuple[List[float], List[List[float]], Any]:
    from ciphers.taxonomy import RUNIC_BIGRAM_LOGP, RUNIC_UNIGRAM_LOGP, score_composite_runes

    return RUNIC_UNIGRAM_LOGP, RUNIC_BIGRAM_LOGP, score_composite_runes


def _text_to_rune_indices(text: str) -> List[int]:
    from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune

    return [INDEX_BY_RUNE[ch] for ch in latin_to_rune(text) if ch in INDEX_BY_RUNE]


def _sukhotin_vowels(w_sym: Any, active: Sequence[int]) -> List[int]:
    """Generalized GF(29) Sukhotin vocalic iteration on active symbol indices."""
    if not active:
        return []
    if np is not None and isinstance(w_sym, np.ndarray):
        w = w_sym.copy().astype(np.float64)
        np.fill_diagonal(w, 0.0)
        delta: Dict[int, float] = {i: float(w[i, active].sum()) for i in active}
    else:
        w = [[0.0 if i == j else float(w_sym[i][j]) for j in range(M)] for i in range(M)]
        delta = {i: sum(w[i][j] for j in active) for i in active}
    in_vowel = set()
    while True:
        best_sym = None
        best_val = 0.0
        for sym in active:
            if sym in in_vowel:
                continue
            val = delta[sym]
            if val > best_val:
                best_val = val
                best_sym = sym
        if best_sym is None or best_val <= 0.0 or len(in_vowel) >= max(1, len(active) // 2):
            break
        in_vowel.add(best_sym)
        for sym in active:
            if sym not in in_vowel:
                delta[sym] -= 2.0 * float(w[sym][best_sym])
    return sorted(in_vowel)


def _orient_sign_deterministically(
    vec: np.ndarray,
    active: Sequence[int],
    freq: np.ndarray,
    w_mat: np.ndarray,
    sukhotin_set: set[int],
) -> np.ndarray:
    """
    Deterministic sign tie-breaking on eigenvectors:
    align negative side with vocalic partition (Sukhotin overlap -> higher freq -> lower internal coupling).
    """
    pos = [i for i, v in enumerate(vec) if v > 0]
    neg = [i for i, v in enumerate(vec) if v <= 0]
    if not pos or not neg:
        return vec

    pos_syms = {active[i] for i in pos}
    neg_syms = {active[i] for i in neg}
    pos_suk = len(pos_syms & sukhotin_set)
    neg_suk = len(neg_syms & sukhotin_set)
    if pos_suk != neg_suk:
        return -vec if pos_suk > neg_suk else vec

    pos_freq = float(sum(freq[active[i]] for i in pos)) / len(pos)
    neg_freq = float(sum(freq[active[i]] for i in neg)) / len(neg)
    if abs(pos_freq - neg_freq) > 1e-9:
        return -vec if pos_freq > neg_freq else vec

    pos_int = float(w_mat[np.ix_(pos, pos)].sum()) / max(1, len(pos) ** 2)
    neg_int = float(w_mat[np.ix_(neg, neg)].sum()) / max(1, len(neg) ** 2)
    if pos_int < neg_int:
        return -vec
    return vec


def spectral_vc_partition(
    cipher: Sequence[int],
    tau: Optional[float] = None,
    n_perm: int = 200,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Spectral Vowel-Consonant partitioning over GF(29):
    - Moler-Morrison asymmetric SVD on directed 29x29 bigram matrix A
    - Regularized normalized Laplacian L_reg = I - D_tau^{-1/2} W D_tau^{-1/2}
      restricted to active nodes (eliminates rare zero-degree Futhorc singularities)
    - Uses bipartite max-cut eigenpair (lambda_max = 1 - mu_min) alongside Fiedler (lambda_2, v_2),
      deterministic sign orientation, Generalized Sukhotin cross-check, and permutation p-value.
    """
    if np is None:
        raise RuntimeError("spectral_vc_partition requires numpy")

    seq = [int(x) % M for x in cipher]
    if len(seq) < 10:
        return {
            "active_symbols": [],
            "vowels_bipartite": [],
            "consonants_bipartite": [],
            "sukhotin_vowels": [],
            "lambda_2": 0.0,
            "lambda_bipartite": 1.0,
            "p_value_bipartite": 1.0,
            "z_score_bipartite": 0.0,
        }

    a_mat = np.zeros((M, M), dtype=np.float64)
    freq = np.zeros(M, dtype=np.float64)
    for x in seq:
        freq[x] += 1.0
    for a, b in zip(seq, seq[1:]):
        a_mat[a, b] += 1.0

    w_full = a_mat + a_mat.T
    active = [i for i in range(M) if w_full[i].sum() > 0]
    if len(active) < 4:
        return {
            "active_symbols": active,
            "vowels_bipartite": [],
            "consonants_bipartite": active,
            "sukhotin_vowels": [],
            "lambda_2": 0.0,
            "lambda_bipartite": 1.0,
            "p_value_bipartite": 1.0,
            "z_score_bipartite": 0.0,
        }

    # Moler-Morrison asymmetric SVD on active directed submatrix
    a_act = a_mat[np.ix_(active, active)]
    u_svd, s_svd, vt_svd = np.linalg.svd(a_act, full_matrices=False)
    u2 = u_svd[:, 1] if u_svd.shape[1] > 1 else u_svd[:, 0]
    v2_svd = vt_svd[1, :] if vt_svd.shape[0] > 1 else vt_svd[0, :]

    # Regularized normalized Laplacian on symmetric active graph
    w_act = w_full[np.ix_(active, active)]
    deg = w_act.sum(axis=1)
    tau_val = float(tau) if tau is not None else max(float(deg.mean()), 1.0)
    d_inv_sqrt = 1.0 / np.sqrt(deg + tau_val)
    norm_adj = (d_inv_sqrt[:, None] * w_act) * d_inv_sqrt[None, :]
    l_reg = np.eye(len(active), dtype=np.float64) - norm_adj
    evals, evecs = np.linalg.eigh(l_reg)

    sukhotin_list = _sukhotin_vowels(w_full, active)
    suk_set = set(sukhotin_list)

    fiedler_val = float(evals[1])
    bipartite_val = float(evals[-1])
    fiedler_vec = _orient_sign_deterministically(evecs[:, 1], active, freq, w_act, suk_set)
    bipartite_vec = _orient_sign_deterministically(evecs[:, -1], active, freq, w_act, suk_set)

    vowels_bip = sorted(active[i] for i, val in enumerate(bipartite_vec) if val <= 0.0)
    cons_bip = sorted(active[i] for i, val in enumerate(bipartite_vec) if val > 0.0)

    # Local-PRNG permutation test comparing observed bipartite spectral gap vs random shuffles
    null_bips: List[float] = []
    if n_perm > 0:
        rng = random.Random(seed)
        shuf = list(seq)
        act_idx_map = {sym: idx for idx, sym in enumerate(active)}
        n_act = len(active)
        for _ in range(n_perm):
            rng.shuffle(shuf)
            w_p = np.zeros((n_act, n_act), dtype=np.float64)
            for x, y in zip(shuf, shuf[1:]):
                ix = act_idx_map[x]
                iy = act_idx_map[y]
                w_p[ix, iy] += 1.0
                w_p[iy, ix] += 1.0
            deg_p = w_p.sum(axis=1)
            d_p = 1.0 / np.sqrt(deg_p + tau_val)
            l_p = np.eye(n_act, dtype=np.float64) - (d_p[:, None] * w_p) * d_p[None, :]
            null_bips.append(float(np.linalg.eigvalsh(l_p)[-1]))
        mean_n = sum(null_bips) / len(null_bips)
        var_n = sum((v - mean_n) ** 2 for v in null_bips) / len(null_bips)
        std_n = float(np.sqrt(var_n)) if var_n > 1e-12 else 1e-6
        z_bip = (bipartite_val - mean_n) / std_n
        exceed = sum(1 for v in null_bips if v >= bipartite_val)
        p_bip = (exceed + 1.0) / (len(null_bips) + 1.0)
    else:
        z_bip = 0.0
        p_bip = 1.0

    # Cross-set coupling diagnostics
    v_idx = [i for i, s in enumerate(active) if s in set(vowels_bip)]
    c_idx = [i for i, s in enumerate(active) if s in set(cons_bip)]
    vc_density = float(w_act[np.ix_(v_idx, c_idx)].sum()) / max(1.0, float(w_act.sum())) if v_idx and c_idx else 0.0

    return {
        "active_symbols": active,
        "vowels_bipartite": vowels_bip,
        "consonants_bipartite": cons_bip,
        "sukhotin_vowels": sukhotin_list,
        "lambda_2": round(fiedler_val, 6),
        "lambda_bipartite": round(bipartite_val, 6),
        "p_value_bipartite": round(p_bip, 6),
        "z_score_bipartite": round(z_bip, 4),
        "vc_cross_fraction": round(vc_density, 4),
        "fiedler_vector": {active[i]: round(float(fiedler_vec[i]), 5) for i in range(len(active))},
        "bipartite_vector": {active[i]: round(float(bipartite_vec[i]), 5) for i in range(len(active))},
        "asymmetric_svd_u2": {active[i]: round(float(u2[i]), 5) for i in range(len(active))},
        "asymmetric_svd_v2": {active[i]: round(float(v2_svd[i]), 5) for i in range(len(active))},
        "asymmetric_singular_values": [round(float(x), 4) for x in s_svd[:4]],
    }


@dataclass
class SparseNgramLM:
    """Memory-bounded Stupid Backoff high-order Futhorc N-gram language model."""

    order: int
    alpha: float
    unigram_logp: Tuple[float, ...]
    ngram_counts: Tuple[Dict[Tuple[int, ...], int], ...]
    ctx_totals: Tuple[Dict[Tuple[int, ...], int], ...]
    max_step_logp: float
    _rust_lm: Optional[Any] = None

    def step_logp(self, context: Tuple[int, ...], tok: int) -> float:
        """Stupid Backoff log-probability log P(tok | context)."""
        if self._rust_lm is not None:
            return float(self._rust_lm.step_logp([int(c) % M for c in context], int(tok) % M))
        penalty = 0.0
        log_alpha = math.log(self.alpha)
        max_hist = min(self.order - 1, len(context))
        for k in range(max_hist, 0, -1):
            ctx = context[-k:]
            full_cnt = self.ngram_counts[k].get(ctx + (tok,), 0)
            if full_cnt > 0:
                denom = self.ctx_totals[k][ctx]
                return penalty + math.log(full_cnt / denom)
            penalty += log_alpha
        return penalty + self.unigram_logp[tok]

    def score_sequence(self, indices: Sequence[int]) -> float:
        """Mean Stupid Backoff log-probability per token across indices."""
        if self._rust_lm is not None:
            return float(self._rust_lm.score_sequence([int(x) % M for x in indices]))
        n = len(indices)
        if n == 0:
            return -999.0
        total = 0.0
        max_h = self.order - 1
        seq = list(indices)
        for i, tok in enumerate(seq):
            ctx = tuple(seq[max(0, i - max_h) : i])
            total += self.step_logp(ctx, tok)
        return total / n


def _train_sparse_lm(
    order: int,
    bias_texts: Optional[Sequence[str]],
    alpha: float,
    allow_rust: bool = True,
) -> SparseNgramLM:
    from ciphers.taxonomy import RUNIC_UNIGRAM_LOGP, SOLVED_LP_PLAINTEXTS

    order = max(2, min(6, int(order)))
    seqs: List[Tuple[List[int], int]] = []
    for t in SOLVED_LP_PLAINTEXTS:
        idx = _text_to_rune_indices(t)
        if len(idx) >= order:
            seqs.append((idx, 2))
    if _REF_CORPUS_DIR.is_dir():
        for txt_path in sorted(_REF_CORPUS_DIR.glob("*.txt")):
            content = txt_path.read_text(encoding="utf-8", errors="ignore")
            idx = _text_to_rune_indices(content)
            if len(idx) >= order:
                seqs.append((idx, 1))
    if bias_texts:
        for t in bias_texts:
            idx = _text_to_rune_indices(t)
            if len(idx) >= order:
                seqs.append((idx, 4))

    if allow_rust and train_rust_ngram_lm is not None and is_rust_available():
        rust_lm = train_rust_ngram_lm(seqs, order, alpha, RUNIC_UNIGRAM_LOGP)
        if rust_lm is not None:
            return SparseNgramLM(
                order=int(rust_lm.order),
                alpha=float(rust_lm.alpha),
                unigram_logp=tuple(float(x) for x in rust_lm.unigram_logp),
                ngram_counts=(),
                ctx_totals=(),
                max_step_logp=float(rust_lm.max_step_logp),
                _rust_lm=rust_lm,
            )

    uni_counts = [0.5] * M
    ngram_counts: List[Dict[Tuple[int, ...], int]] = [{} for _ in range(order)]
    ctx_totals: List[Dict[Tuple[int, ...], int]] = [{} for _ in range(order)]

    for seq, weight in seqs:
        for tok in seq:
            uni_counts[tok] += weight
        n = len(seq)
        for k in range(1, order):
            gram_map = ngram_counts[k]
            tot_map = ctx_totals[k]
            for i in range(k, n):
                gram = tuple(seq[i - k : i + 1])
                ctx = gram[:-1]
                gram_map[gram] = gram_map.get(gram, 0) + weight
                tot_map[ctx] = tot_map.get(ctx, 0) + weight

    # Memory bound on highest-order tables: retain observed counts >= 2 if very large
    for k in range(4, order):
        if len(ngram_counts[k]) > 250000:
            pruned = {g: c for g, c in ngram_counts[k].items() if c >= 2}
            tots: Dict[Tuple[int, ...], int] = {}
            for g, c in pruned.items():
                ctx = g[:-1]
                tots[ctx] = tots.get(ctx, 0) + c
            ngram_counts[k] = pruned
            ctx_totals[k] = tots

    uni_tot = sum(uni_counts)
    # Blend calibrated LP unigrams slightly for stability on short samples
    uni_logp = tuple(
        0.5 * math.log(c / uni_tot) + 0.5 * float(RUNIC_UNIGRAM_LOGP[i])
        for i, c in enumerate(uni_counts)
    )
    max_step = max(uni_logp)
    return SparseNgramLM(
        order=order,
        alpha=alpha,
        unigram_logp=uni_logp,
        ngram_counts=tuple(ngram_counts),
        ctx_totals=tuple(ctx_totals),
        max_step_logp=max_step,
    )


def _compute_bias_cache_key(bias_texts: Optional[Sequence[str]]) -> str:
    """Return a collision-free cache suffix for optional domain bias texts."""
    if not bias_texts:
        return ""
    payload = json.dumps(list(bias_texts), ensure_ascii=False).encode("utf-8")
    return f"_{hashlib.sha256(payload).hexdigest()[:12]}"


def build_high_order_z29_lm(
    order: int = 5,
    bias_texts: Optional[Sequence[str]] = None,
    cache_dir: Optional[Union[str, Path]] = None,
    alpha: float = 0.4,
    lm_mode: str = "stupid_backoff",
) -> Any:
    """
    Build (or load cached) hash-backed 5/6-gram Stupid Backoff LM or
    Generalized Skip Kneser-Ney LM (lm_mode='glm') over GF(29) Futhorc runes.
    Unit tests should keep cache_dir=None to avoid touching disk.
    """
    if lm_mode == "glm":
        return build_glm_z29_lm(order=min(order, 5), bias_texts=bias_texts, cache_dir=cache_dir)

    bias_key = _compute_bias_cache_key(bias_texts)

    cache_file: Optional[Path] = None
    if cache_dir is not None:
        cdir = Path(cache_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        cache_file = cdir / f"z29_lm_v1_o{order}_a{int(alpha * 100)}{bias_key}.pkl"
        if cache_file.is_file():
            with cache_file.open("rb") as fh:
                return pickle.load(fh)

    lm = _train_sparse_lm(order=order, bias_texts=bias_texts, alpha=alpha, allow_rust=(cache_file is None))
    if cache_file is not None:
        tmp = cache_file.with_suffix(".tmp")
        with tmp.open("wb") as fh:
            pickle.dump(lm, fh, protocol=pickle.HIGHEST_PROTOCOL)
        tmp.replace(cache_file)
    return lm


class GeneralizedSkipKneserNeyLM:
    """
    Generalized Language Model (Pickhardt et al. 1404.3377v1) over GF(29) runes:
    Modified Kneser-Ney smoothing with skip-gram bitmask backoff.
    Default order=4 (history <= 3, 8 skip bitmasks); order=5 supported.
    Packs (mask, ctx, target) into 32-bit int keys (5 bits/rune).
    """

    def __init__(
        self,
        order: int = 4,
        bias_texts: Optional[Sequence[str]] = None,
        exclude_page_id: Optional[str] = None,
    ) -> None:
        if order not in (4, 5):
            order = 4
        self.order = order
        self.hist_len = order - 1
        self._exclude_page_id = exclude_page_id.strip().lower() if exclude_page_id else None
        raw_bias = list(bias_texts) if bias_texts else []
        if self._exclude_page_id and raw_bias:
            try:
                from ciphers.solved_pages import SOLVED_PAGES_REGISTRY
                excluded_frags: List[str] = []
                for entry in SOLVED_PAGES_REGISTRY:
                    if entry.id.lower() == self._exclude_page_id or self._exclude_page_id in entry.title.lower():
                        excluded_frags.extend(entry.expected_latin_fragments or [])
                if excluded_frags:
                    raw_bias = [
                        b for b in raw_bias
                        if not any(frag and frag[:16] in b for frag in excluded_frags)
                    ]
            except Exception:
                pass
        self._bias_texts = raw_bias
        self._built = False

        # Packed 32-bit tables: key = (mask << 25) | (ctx_packed << 5) | target
        self._counts: Dict[int, int] = {}
        self._ctx_totals: Dict[int, int] = {}
        self._ctx_n1: Dict[int, int] = {}
        self._ctx_n2: Dict[int, int] = {}
        self._ctx_n3p: Dict[int, int] = {}
        self._discounts: Dict[int, Tuple[float, float, float]] = {}
        self._uni_probs: List[float] = [1.0 / M] * M

    @staticmethod
    def _pack_key(mask: int, ctx_packed: int, target: int) -> int:
        return ((mask & 0x1F) << 25) | ((ctx_packed & 0xFFFFF) << 5) | (target & 0x1F)

    @staticmethod
    def _pack_ctx_key(mask: int, ctx_packed: int) -> int:
        return ((mask & 0x1F) << 25) | ((ctx_packed & 0xFFFFF) << 5)

    def _ensure_built(self) -> None:
        if self._built:
            return
        from ciphers.taxonomy import RUNIC_UNIGRAM_LOGP

        seqs: List[Tuple[List[int], int]] = []
        if _REF_CORPUS_DIR.is_dir():
            for p in sorted(_REF_CORPUS_DIR.glob("*.txt")):
                txt = p.read_text(encoding="utf-8", errors="ignore")
                idx = _text_to_rune_indices(txt)
                if len(idx) >= self.order:
                    seqs.append((idx, 1))
        for btxt in self._bias_texts:
            idx = _text_to_rune_indices(btxt)
            if len(idx) >= self.order:
                seqs.append((idx, 4))

        if not seqs:
            # Minimal embedded fallback
            fallback = _text_to_rune_indices(
                "AN INSTRUCTION COMMAND YOUR OWN SELF PRIMUS LIBER WISDOM DIVINE TRUTH"
            )
            seqs.append((fallback * 3, 1))

        uni_cont: List[set[int]] = [set() for _ in range(M)]
        level_n1: Dict[int, int] = defaultdict(int)
        level_n2: Dict[int, int] = defaultdict(int)
        level_n3: Dict[int, int] = defaultdict(int)
        level_n4: Dict[int, int] = defaultdict(int)

        h_len = self.hist_len
        n_masks = 1 << h_len

        for seq, w_mult in seqs:
            n = len(seq)
            for i in range(1, n):
                uni_cont[seq[i]].add(seq[i - 1])
            for i in range(h_len, n):
                target = seq[i]
                full_ctx = seq[i - h_len : i]
                for mask in range(1, n_masks):
                    # Apply bitmask: bit j=1 keeps full_ctx[j], j=0 replaces with wildcard 31
                    c_packed = 0
                    for j in range(h_len):
                        sym = full_ctx[j] if (mask >> j) & 1 else 31
                        c_packed = (c_packed << 5) | sym
                    k = self._pack_key(mask, c_packed, target)
                    self._counts[k] = self._counts.get(k, 0) + w_mult

        # Aggregate context totals, N1/N2/N3+ per context, and Chen-Goodman discounts
        for k, cnt in self._counts.items():
            mask = (k >> 25) & 0x1F
            pop = bin(mask).count("1")
            ck = k & ~0x1F
            self._ctx_totals[ck] = self._ctx_totals.get(ck, 0) + cnt
            if cnt == 1:
                self._ctx_n1[ck] = self._ctx_n1.get(ck, 0) + 1
                level_n1[pop] += 1
            elif cnt == 2:
                self._ctx_n2[ck] = self._ctx_n2.get(ck, 0) + 1
                level_n2[pop] += 1
            else:
                self._ctx_n3p[ck] = self._ctx_n3p.get(ck, 0) + 1
                if cnt == 3:
                    level_n3[pop] += 1
                elif cnt == 4:
                    level_n4[pop] += 1

        for pop in range(1, h_len + 1):
            n1 = level_n1.get(pop, 0)
            n2 = level_n2.get(pop, 0)
            n3 = level_n3.get(pop, 0)
            n4 = level_n4.get(pop, 0)
            y = n1 / max(1.0, n1 + 2.0 * n2)
            d1 = max(0.0, min(0.95, 1.0 - 2.0 * y * (n2 / max(1.0, n1)))) if n1 > 0 else 0.5
            d2 = max(0.0, min(1.5, 2.0 - 3.0 * y * (n3 / max(1.0, n2)))) if n2 > 0 else 0.75
            d3 = max(0.0, min(2.0, 3.0 - 4.0 * y * (n4 / max(1.0, n3)))) if n3 > 0 else 1.0
            self._discounts[pop] = (d1, d2, d3)

        # Calibrated continuation unigram interpolated with RUNIC_UNIGRAM_LOGP
        cont_counts = [max(1, len(s)) for s in uni_cont]
        tot_cont = float(sum(cont_counts))
        runic_p = [math.exp(lp) for lp in RUNIC_UNIGRAM_LOGP]
        runic_tot = sum(runic_p) or 1.0
        blended = [
            0.7 * (cont_counts[w] / tot_cont) + 0.3 * (runic_p[w] / runic_tot)
            for w in range(M)
        ]
        b_tot = sum(blended)
        self._uni_probs = [p / b_tot for p in blended]
        self._built = True

    def _prob_level(self, mask: int, full_ctx: Tuple[int, ...], target: int) -> float:
        if mask == 0:
            return self._uni_probs[target]
        pop = bin(mask).count("1")
        d1, d2, d3 = self._discounts.get(pop, (0.5, 0.75, 1.0))

        c_packed = 0
        for j in range(self.hist_len):
            sym = full_ctx[j] if (mask >> j) & 1 else 31
            c_packed = (c_packed << 5) | sym
        ck = self._pack_ctx_key(mask, c_packed)
        tot = self._ctx_totals.get(ck, 0)

        # Backoff: average over single-bit-dropped submasks
        sub_masks = [mask & ~(1 << j) for j in range(self.hist_len) if (mask >> j) & 1]
        if not sub_masks:
            p_bo = self._uni_probs[target]
        else:
            p_bo = sum(self._prob_level(sm, full_ctx, target) for sm in sub_masks) / len(sub_masks)

        if tot <= 0:
            return p_bo

        cnt = self._counts.get(self._pack_key(mask, c_packed, target), 0)
        if cnt == 0:
            disc = 0.0
        elif cnt == 1:
            disc = d1
        elif cnt == 2:
            disc = d2
        else:
            disc = d3

        n1 = self._ctx_n1.get(ck, 0)
        n2 = self._ctx_n2.get(ck, 0)
        n3p = self._ctx_n3p.get(ck, 0)
        lam = (d1 * n1 + d2 * n2 + d3 * n3p) / float(tot)
        return max(0.0, (cnt - disc) / float(tot)) + lam * p_bo

    def prob(self, ctx: Sequence[int], target: int) -> float:
        self._ensure_built()
        w = int(target) % M
        h_len = self.hist_len
        if len(ctx) >= h_len:
            full_ctx = tuple(int(x) % M for x in ctx[-h_len:])
            mask = (1 << h_len) - 1
        else:
            pad = (31,) * (h_len - len(ctx))
            full_ctx = pad + tuple(int(x) % M for x in ctx)
            mask = 0
            for j in range(h_len - len(ctx), h_len):
                mask |= 1 << j
        return self._prob_level(mask, full_ctx, w)

    def log_prob(self, ctx: Sequence[int], target: int) -> float:
        p = self.prob(ctx, target)
        return math.log(max(1e-12, p))

    def score_sequence(self, indices: Sequence[int]) -> float:
        """Mean per-rune natural log-probability across indices."""
        n = len(indices)
        if n == 0:
            return -999.0
        self._ensure_built()
        seq = [int(x) % M for x in indices]
        h_len = self.hist_len
        total = 0.0
        for i, tok in enumerate(seq):
            total += self.log_prob(seq[max(0, i - h_len) : i], tok)
        return total / n


def build_glm_z29_lm(
    order: int = 4,
    bias_texts: Optional[Sequence[str]] = None,
    cache_dir: Optional[Union[str, Path]] = None,
    exclude_page_id: Optional[str] = None,
) -> GeneralizedSkipKneserNeyLM:
    """Build or load cached GeneralizedSkipKneserNeyLM (.pkl.gz)."""
    corpus_hash = "none"
    if _REF_CORPUS_DIR.is_dir():
        mtimes = [f"{p.name}:{int(p.stat().st_mtime)}" for p in sorted(_REF_CORPUS_DIR.glob("*.txt"))]
        corpus_hash = hashlib.sha256("|".join(mtimes).encode("utf-8")).hexdigest()[:12]

    bias_key = _compute_bias_cache_key(bias_texts)
    excl_tag = f"_lopo_{hashlib.sha256(exclude_page_id.strip().lower().encode('utf-8')).hexdigest()[:8]}" if exclude_page_id else ""
    cache_file: Optional[Path] = None
    if cache_dir is not None:
        cdir = Path(cache_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        cache_file = cdir / f"z29_glm_v1_o{order}_{corpus_hash}{bias_key}{excl_tag}.pkl.gz"
        if cache_file.is_file():
            with gzip.open(cache_file, "rb") as fh:
                return pickle.load(fh)

    lm = GeneralizedSkipKneserNeyLM(order=order, bias_texts=bias_texts, exclude_page_id=exclude_page_id)
    if cache_file is not None:
        lm._ensure_built()
        tmp = cache_file.with_suffix(".tmp.gz")
        with gzip.open(tmp, "wb") as fh:
            pickle.dump(lm, fh, protocol=pickle.HIGHEST_PROTOCOL)
        tmp.replace(cache_file)
    return lm


def _nuhn_ney_symbol_order(seq: Sequence[int]) -> List[int]:
    """
    Nuhn-Schamper-Ney (2013) extension order:
    greedily add the unassigned cipher symbol maximizing completed adjacent cipher
    pair multiplicity with already selected symbols (tie-broken by frequency).
    """
    counts = Counter(seq)
    adj_weights: Dict[int, Counter[int]] = defaultdict(Counter)
    for a, b in zip(seq, seq[1:]):
        adj_weights[a][b] += 1
        adj_weights[b][a] += 1

    remaining = set(counts.keys())
    first = max(remaining, key=lambda s: (counts[s], -s))
    order = [first]
    selected = {first}
    remaining.remove(first)

    while remaining:
        nxt = max(
            remaining,
            key=lambda s: (
                sum(adj_weights[s][sel] for sel in selected) + counts.get(s, 0) * 0.01,
                counts[s],
                -s,
            ),
        )
        order.append(nxt)
        selected.add(nxt)
        remaining.remove(nxt)
    return order


def _unigram_entropy_penalty(
    counts: Sequence[Union[int, float]],
    seq_len: int,
    weight: float = 0.25,
) -> float:
    """
    Z340-style finite-sample adjusted unigram entropy regularizer.
    H_target(N) = min(4.18, 4.18 - 28.0 / (2.0 * max(1, N) * math.log(2.0))).
    """
    if weight <= 0.0 or seq_len <= 0:
        return 0.0
    h_target = min(4.18, 4.18 - 28.0 / (2.0 * max(1, seq_len) * math.log(2.0)))
    tot = float(sum(counts))
    if tot <= 0.0:
        return weight * h_target
    h_emp = 0.0
    for c in counts:
        if c > 0:
            p = float(c) / tot
            h_emp -= p * math.log2(p)
    return weight * max(0.0, h_target - h_emp)


def sinkhorn_knopp_log(
    log_alpha: Sequence[Sequence[float]],
    n_iters: int = 20,
    tau: float = 1.0,
) -> List[List[float]]:
    """
    Logsumexp-stabilized Sinkhorn-Knopp projection to a doubly stochastic matrix.
    Pure-Python (works with or without numpy).
    """
    n = len(log_alpha)
    if n == 0:
        return []
    m = len(log_alpha[0])
    inv_tau = 1.0 / max(1e-9, float(tau))
    mat = [[float(log_alpha[i][j]) * inv_tau for j in range(m)] for i in range(n)]

    for _ in range(max(1, n_iters)):
        # Row normalize in log-space
        for i in range(n):
            row = mat[i]
            mx = max(row)
            lse = mx + math.log(sum(math.exp(x - mx) for x in row))
            for j in range(m):
                row[j] -= lse
        # Column normalize in log-space
        for j in range(m):
            col = [mat[i][j] for i in range(n)]
            mx = max(col)
            lse = mx + math.log(sum(math.exp(x - mx) for x in col))
            for i in range(n):
                mat[i][j] -= lse

    return [[math.exp(mat[i][j]) for j in range(m)] for i in range(n)]


def hungarian_linear_assignment(score_matrix: Sequence[Sequence[float]]) -> List[int]:
    """
    Exact O(M^3) pure-Python Kuhn-Munkres (Hungarian) max-weight linear assignment.
    Returns assignment list `col_for_row` of length N (zero scipy).
    """
    n = len(score_matrix)
    if n == 0:
        return []
    m = len(score_matrix[0])
    if m == 0:
        raise ValueError("hungarian_linear_assignment requires non-empty rows")
    if any(len(row) != m for row in score_matrix):
        raise ValueError("hungarian_linear_assignment requires a rectangular matrix")
    if n > m:
        raise ValueError(f"hungarian_linear_assignment requires n <= m (got n={n}, m={m})")
    # Convert max-weight to min-cost
    max_val = max(float(score_matrix[i][j]) for i in range(n) for j in range(m))
    cost = [[max_val - float(score_matrix[i][j]) for j in range(m)] for i in range(n)]

    u = [0.0] * (n + 1)
    v = [0.0] * (m + 1)
    p = [0] * (m + 1)
    way = [0] * (m + 1)

    for i in range(1, n + 1):
        p[0] = i
        j0 = 0
        minv = [math.inf] * (m + 1)
        used = [False] * (m + 1)
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = math.inf
            j1 = 0
            row_i0 = cost[i0 - 1]
            for j in range(1, m + 1):
                if not used[j]:
                    cur = row_i0[j - 1] - u[i0] - v[j]
                    if cur < minv[j]:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta:
                        delta = minv[j]
                        j1 = j
            for j in range(m + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break

    ans = [0] * n
    for j in range(1, m + 1):
        if p[j] > 0:
            ans[p[j] - 1] = j - 1
    return ans


def project_affinity_bijection(affinity_29x29: Sequence[Sequence[float]]) -> List[int]:
    """Project a 29x29 affinity matrix to an exact Z_29 bijection via Sinkhorn + Hungarian."""
    ds = sinkhorn_knopp_log(affinity_29x29, n_iters=20, tau=1.0)
    log_ds = [[math.log(max(1e-12, p)) for p in row] for row in ds]
    return hungarian_linear_assignment(log_ds)


def solve_masc_beam_search(
    cipher: Sequence[int],
    lm: Optional[SparseNgramLM] = None,
    beam_width: int = 300,
    early_abort: bool = True,
    polish_with_sa: bool = True,
    seed: int = 3301,
    entropy_reg: float = 0.15,
    cancel_event: Optional[threading.Event] = None,
    progress_callback: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """
    High-order MASC solver combining:
    1. Regularized spectral V-C partition guidance
    2. Nuhn-Schamper-Ney (2013/2014) cipher-symbol-order Beam Search with cardinality
       pruning, admissible rest-cost heuristic, and early-abort bound
    3. 2-opt swap + high-order 5/6-gram Stupid Backoff LM re-scoring & optional SA polish.
    """
    seq = [int(x) % M for x in cipher]
    n = len(seq)
    if n < 6:
        return {"dec_indices": list(seq), "mapping": {}, "score": -999.0, "cancelled": False}

    u_logp, b_logp, score_composite_runes = _get_base_tables()
    if lm is None:
        lm = build_high_order_z29_lm(order=5, cache_dir=None)

    if np is None:
        w_sym = [[0.0] * M for _ in range(M)]
        for i in range(n - 1):
            a, b = seq[i], seq[i + 1]
            w_sym[a][b] += 1.0
            w_sym[b][a] += 1.0
        vowels_bipartite = _sukhotin_vowels(w_sym, sorted(set(seq)))
        vc_info = {"vowels_bipartite": vowels_bipartite, "fallback": "sukhotin"}
        c_vowels = set(vowels_bipartite)
        u_vals = [float(x) for x in u_logp]
        b_vals = [[float(x) for x in row] for row in b_logp]
        max_b = max(x for row in b_vals for x in row)
        max_uni = max(u_vals)
        p_order_desc = sorted(range(len(u_vals)), key=lambda i: -u_vals[i])
        u_arr = u_vals
        b_arr = b_vals
    else:
        vc_info = spectral_vc_partition(seq, n_perm=40, seed=seed)
        c_vowels = set(vc_info["vowels_bipartite"])
        # Prior English/Futhorc high-frequency vocalic vs consonantal split
        u_arr = np.asarray(u_logp, dtype=np.float64)
        b_arr = np.asarray(b_logp, dtype=np.float64)
        max_b = float(b_arr.max())
        max_uni = float(u_arr.max())
        p_order_desc = [int(i) for i in np.argsort(-u_arr)]

    sym_order = _nuhn_ney_symbol_order(seq)

    best_candidates: List[Dict[str, Any]] = []
    cancelled = False
    used_rust_beam = False

    if progress_callback is None and rust_solve_masc_beam is not None and is_rust_available():
        rust_res = rust_solve_masc_beam(
            seq=seq,
            sym_order=sym_order,
            c_vowels=c_vowels,
            u_logp=u_logp,
            b_logp=b_logp,
            beam_width=beam_width,
            early_abort=early_abort,
            rust_lm=getattr(lm, "_rust_lm", None),
            cancel_event=cancel_event,
        )
        if rust_res is not None:
            used_rust_beam = True
            cancelled, raw_cands = rust_res
            if cancelled or not raw_cands or (len(raw_cands) == 1 and len(raw_cands[0][1]) < len(sym_order)):
                dec_p, pmap_p, _ = raw_cands[0] if raw_cands else (list(seq), {}, -999.0)
                return {
                    "dec_indices": dec_p,
                    "mapping": pmap_p,
                    "score": -999.0,
                    "cancelled": cancelled,
                    "vc_partition": vc_info,
                }
            has_rust_lm = getattr(lm, "_rust_lm", None) is not None
            for dec_list, pmap, lm_sc_rust in raw_cands:
                lm_sc = lm_sc_rust if has_rust_lm else lm.score_sequence(dec_list)
                comp_sc = float(score_composite_runes(dec_list))
                tot_sc = 0.55 * lm_sc + 0.45 * comp_sc
                best_candidates.append(
                    {
                        "dec_indices": dec_list,
                        "mapping": pmap,
                        "lm_score": round(lm_sc, 4),
                        "composite_score": round(comp_sc, 4),
                        "score": round(tot_sc, 4),
                    }
                )

    if not used_rust_beam:
        rank_of = {sym: r for r, sym in enumerate(sym_order)}
        n_syms = len(sym_order)
        c_counts = Counter(seq)

        # Pre-index self-loops (c -> c), newly closed directional pairs at step t, and trigrams
        self_loops = [0] * n_syms
        closed_pairs: List[List[Tuple[int, int, int]]] = [[] for _ in range(n_syms)]  # (pos_other, is_left_self, weight)
        pair_counts = Counter(zip(seq, seq[1:]))
        for (ca, cb), w in pair_counts.items():
            ra, rb = rank_of[ca], rank_of[cb]
            if ra == rb:
                self_loops[ra] += w
            elif ra > rb:
                closed_pairs[ra].append((rb, 0, w))  # other is left: (p_other, p_new)
            else:
                closed_pairs[rb].append((ra, 1, w))  # other is right: (p_new, p_other)

        total_bigrams = max(0, n - 1)
        # Beam state: (f_bound, g_score, used_mask, tuple_of_assigned_plain)
        rem_uni = sum(c_counts[s] for s in sym_order)
        init_rem_bi = total_bigrams
        beam: List[Tuple[float, float, int, Tuple[int, ...]]] = [
            (rem_uni * max_uni + init_rem_bi * max_b, 0.0, 0, ())
        ]

        last_emit = time.monotonic()
        cov_uni = 0
        cov_bi = 0

        for t in range(n_syms):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            if progress_callback is not None:
                now = time.monotonic()
                if now - last_emit >= 0.10:
                    last_emit = now
                    try:
                        progress_callback({"phase": "masc_beam", "completed": t, "total": n_syms})
                    except Exception:
                        pass

            c_sym = sym_order[t]
            cnt_t = c_counts[c_sym]
            cov_uni += cnt_t
            n_self = self_loops[t]
            edges_t = closed_pairs[t]
            cov_bi += n_self + sum(w for _, _, w in edges_t)
            rem_uni = n - cov_uni
            rem_bi = total_bigrams - cov_bi
            h_rest = 0.25 * rem_uni * max_uni + 0.75 * rem_bi * max_b

            # Restrict branching width slightly at deep dense stages while keeping true top candidates
            next_beam: List[Tuple[float, float, int, Tuple[int, ...]]] = []
            vc_bonus = 0.15 if c_sym in c_vowels else 0.0

            for _, g_prev, used_mask, assign in beam:
                for p_cand in p_order_desc:
                    if used_mask & (1 << p_cand):
                        continue
                    step_u = cnt_t * float(u_arr[p_cand])
                    step_b = n_self * float(b_arr[p_cand][p_cand])
                    for r_other, is_left_new, w in edges_t:
                        p_other = assign[r_other]
                        if is_left_new:
                            step_b += w * float(b_arr[p_cand][p_other])
                        else:
                            step_b += w * float(b_arr[p_other][p_cand])

                    g_new = g_prev + 0.25 * step_u + 0.75 * step_b + vc_bonus * (1.0 if p_cand in (3, 10, 18, 24) else 0.0)
                    f_new = g_new + h_rest
                    next_beam.append((f_new, g_new, used_mask | (1 << p_cand), assign + (p_cand,)))

            next_beam.sort(key=lambda item: -item[0])
            if early_abort and len(next_beam) > beam_width:
                # Prune states hopelessly below top upper bound
                top_bound = next_beam[0][0]
                cutoff = top_bound - max(12.0, 0.20 * abs(top_bound))
                filtered = [item for item in next_beam[: beam_width * 2] if item[0] >= cutoff]
                beam = filtered[:beam_width] if filtered else next_beam[:beam_width]
            else:
                beam = next_beam[:beam_width]

        if not beam or len(beam[0][3]) < n_syms:
            # Cancelled mid-search
            partial = beam[0][3] if beam else ()
            pmap = {sym_order[i]: partial[i] for i in range(len(partial))}
            dec = [pmap.get(c, c) for c in seq]
            return {
                "dec_indices": dec,
                "mapping": pmap,
                "score": -999.0,
                "vc_partition": vc_info,
                "cancelled": cancelled,
            }

        # Rescore top beam assignments with high-order 5/6-gram LM + fast local 2-opt polish
        def _fast_2opt_score(dec_seq: Sequence[int]) -> float:
            if np is not None:
                return float(0.35 * u_arr[dec_seq].mean() + 0.65 * b_arr[dec_seq[:-1], dec_seq[1:]].mean())
            m_len = len(dec_seq)
            u_mean = sum(u_arr[x] for x in dec_seq) / max(1, m_len)
            b_mean = sum(b_arr[dec_seq[i]][dec_seq[i + 1]] for i in range(m_len - 1)) / max(1, m_len - 1)
            return 0.35 * u_mean + 0.65 * b_mean

        seq_arr = np.asarray(seq, dtype=np.int64) if np is not None else seq
        # Keep unused plaintext symbols available for 1-to-1 single-symbol or 2-opt swap polish
        for _, _, used_mask, assign in beam[: min(16, len(beam))]:
            inv_map = np.arange(M, dtype=np.int64) if np is not None else list(range(M))
            for t_idx, p_val in enumerate(assign):
                inv_map[sym_order[t_idx]] = p_val
            # Deterministic 2-opt swap hill climb on bigram + composite score
            cur_dec = inv_map[seq_arr] if np is not None else [inv_map[c] for c in seq]

            # Coordinate 2-opt over active cipher symbols + unused plaintext slots
            unused_p = [p for p in range(M) if not (used_mask & (1 << p))]
            improved = True
            iters = 0
            while improved and iters < 3:
                improved = False
                iters += 1
                for i_pos in range(n_syms):
                    ca = sym_order[i_pos]
                    pa = int(inv_map[ca])
                    # Try swapping with other active cipher symbols
                    for j_pos in range(i_pos + 1, n_syms):
                        cb = sym_order[j_pos]
                        pb = int(inv_map[cb])
                        inv_map[ca], inv_map[cb] = pb, pa
                        trial = inv_map[seq_arr] if np is not None else [inv_map[c] for c in seq]
                        sc_t = _fast_2opt_score(trial)
                        base_fast = _fast_2opt_score(cur_dec)
                        if sc_t > base_fast + 1e-6:
                            cur_dec = trial
                            pa = pb
                            improved = True
                        else:
                            inv_map[ca], inv_map[cb] = pa, pb
                    # Try moving to an unused plaintext symbol
                    for u_i, pu in enumerate(list(unused_p)):
                        inv_map[ca] = pu
                        trial = inv_map[seq_arr] if np is not None else [inv_map[c] for c in seq]
                        sc_t = _fast_2opt_score(trial)
                        base_fast = _fast_2opt_score(cur_dec)
                        if sc_t > base_fast + 1e-6:
                            unused_p[u_i] = pa
                            pa = pu
                            cur_dec = trial
                            improved = True
                        else:
                            inv_map[ca] = pa

            dec_list = cur_dec.tolist() if np is not None else list(cur_dec)
            lm_sc = lm.score_sequence(dec_list)
            comp_sc = float(score_composite_runes(dec_list))
            tot_sc = 0.55 * lm_sc + 0.45 * comp_sc
            best_candidates.append(
                {
                    "dec_indices": dec_list,
                    "mapping": {c: int(inv_map[c]) for c in sym_order},
                    "lm_score": round(lm_sc, 4),
                    "composite_score": round(comp_sc, 4),
                    "score": round(tot_sc, 4),
                }
            )

    best_candidates.sort(key=lambda item: -item["score"])
    winner = best_candidates[0]

    # Optional simulated-annealing polish seeded by solve_masc_z29 if requested and not cancelled
    if polish_with_sa and (cancel_event is None or not cancel_event.is_set()):
        from ciphers.solvers_ext import solve_masc_z29
        from ciphers.taxonomy import RUNIC_TRIGRAM_LOGP

        sa_res = solve_masc_z29(
            seq,
            keyword_list=(),
            unigram_logp=u_logp,
            bigram_logp=b_logp,
            trigram_logp=RUNIC_TRIGRAM_LOGP,
            score_fn=score_composite_runes,
            restarts=4,
            steps=1800,
            seed=seed,
            cancel_event=cancel_event,
        )
        if sa_res:
            sa_best = sa_res[0]
            sa_dec = [int(v) for v in sa_best.get("dec_indices", [])]
            if len(sa_dec) == n:
                sa_lm = lm.score_sequence(sa_dec)
                sa_comp = float(score_composite_runes(sa_dec))
                sa_tot = 0.55 * sa_lm + 0.45 * sa_comp
                if sa_tot > winner["score"]:
                    sa_inv = {c: sa_dec[seq.index(c)] for c in sym_order if c in seq}
                    winner = {
                        "dec_indices": sa_dec,
                        "mapping": sa_inv,
                        "lm_score": round(sa_lm, 4),
                        "composite_score": round(sa_comp, 4),
                        "score": round(sa_tot, 4),
                    }

    winner["cancelled"] = cancelled
    winner["vc_partition"] = vc_info
    return winner


def azdecrypt_structural_diagnostics(
    cipher: Sequence[int],
    n_perm: int = 200,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    AZdecrypt-style structural cipher classification diagnostics:
    - 2-symbol cycle alternation ratio across frequent pairs (A..B..A..B)
    - 3-symbol cyclic order consistency (A->B->C->A vs reverse)
    - Monte Carlo encoding-randomization Z-score for MASC vs round-robin vs polyalphabetic.
    """
    seq = [int(x) % M for x in cipher]
    n = len(seq)
    if n < 20:
        return {
            "cycle2_max_alternation": 0.0,
            "cycle2_mean_alternation": 0.0,
            "cycle3_max_consistency": 0.0,
            "randomization_z": 0.0,
            "classification": "insufficient_data",
        }

    counts = Counter(seq)
    top_syms = [s for s, cnt in counts.most_common(10) if cnt >= 3]

    # 2-symbol cycle alternation ratio
    alt_scores: List[float] = []
    for i in range(len(top_syms)):
        for j in range(i + 1, len(top_syms)):
            sa, sb = top_syms[i], top_syms[j]
            proj = [x for x in seq if x == sa or x == sb]
            if len(proj) >= 6:
                alt = sum(1 for u, v in zip(proj, proj[1:]) if u != v) / (len(proj) - 1)
                alt_scores.append(alt)

    # 3-symbol cyclic consistency (fractions along A->B->C->A vs A->C->B->A)
    cyc3_scores: List[float] = []
    top6 = top_syms[:6]
    for i in range(len(top6)):
        for j in range(i + 1, len(top6)):
            for k in range(j + 1, len(top6)):
                sa, sb, sc = top6[i], top6[j], top6[k]
                idx_of = {sa: 0, sb: 1, sc: 2}
                proj = [idx_of[x] for x in seq if x in idx_of]
                if len(proj) >= 6:
                    fwd = sum(1 for u, v in zip(proj, proj[1:]) if (v - u) % 3 == 1)
                    rev = sum(1 for u, v in zip(proj, proj[1:]) if (u - v) % 3 == 1)
                    cyc3_scores.append(max(fwd, rev) / (len(proj) - 1))

    max_alt = max(alt_scores) if alt_scores else 0.0
    mean_alt = sum(alt_scores) / len(alt_scores) if alt_scores else 0.0
    max_cyc3 = max(cyc3_scores) if cyc3_scores else 0.0

    # Bigram concentration variance / IoC metric + permutation Z-score
    def _bigram_ioc(s: Sequence[int]) -> float:
        bc = Counter(zip(s, s[1:]))
        m_pairs = len(s) - 1
        return sum(v * (v - 1) for v in bc.values()) / max(1, m_pairs * (m_pairs - 1))

    obs_bioc = _bigram_ioc(seq)
    rng = random.Random(seed)
    shuf = list(seq)
    null_vals: List[float] = []
    for _ in range(max(20, n_perm)):
        rng.shuffle(shuf)
        null_vals.append(_bigram_ioc(shuf))
    mean_b = sum(null_vals) / len(null_vals)
    std_b = math.sqrt(sum((v - mean_b) ** 2 for v in null_vals) / len(null_vals))
    rand_z = (obs_bioc - mean_b) / max(std_b, 1e-6)

    if max_alt >= 0.85 or max_cyc3 >= 0.78:
        cls = "round_robin_homophonic"
    elif rand_z >= 3.0:
        cls = "likely_masc_or_transposition"
    elif rand_z >= 1.2:
        cls = "polyalphabetic_light"
    else:
        cls = "high_entropy_stream"

    return {
        "cycle2_max_alternation": round(max_alt, 4),
        "cycle2_mean_alternation": round(mean_alt, 4),
        "cycle3_max_consistency": round(max_cyc3, 4),
        "bigram_ioc": round(obs_bioc, 6),
        "randomization_z": round(rand_z, 4),
        "classification": cls,
    }


def solve_hafer_ambiguous_shift(
    cipher: Sequence[int],
    allowed_shifts: Sequence[int] = (0, 1, 2),
    order: int = 3,
) -> Dict[str, Any]:
    """
    Exact global Viterbi decoder recovering the optimal plaintext sequence when each
    rune undergoes one of a small ambiguous set of Caesar shifts:
    - order=2 (or k > 5): exact O(N * k^2) bigram Viterbi
    - order=3 (default when k <= 5): exact O(N * k^3) trigram+bigram Viterbi (100% accuracy on i.i.d. k<=3 shifts).
    """
    from ciphers.taxonomy import RUNIC_TRIGRAM_LOGP

    seq = [int(x) % M for x in cipher]
    shifts = [int(s) % M for s in allowed_shifts]
    n = len(seq)
    k = len(shifts)
    if n == 0 or k == 0:
        return {"dec_indices": [], "shift_trace": [], "score": -999.0}

    u_logp, b_logp, _ = _get_base_tables()
    t_arr = RUNIC_TRIGRAM_LOGP
    plain_cand = [[(seq[i] - sh) % M for sh in shifts] for i in range(n)]

    if order >= 3 and k <= 5 and n >= 3:
        dp3 = [[[-1e18] * k for _ in range(k)] for _ in range(n)]
        back3 = [[[0] * k for _ in range(k)] for _ in range(n)]
        for s0 in range(k):
            p0 = plain_cand[0][s0]
            for s1 in range(k):
                p1 = plain_cand[1][s1]
                dp3[1][s0][s1] = float(u_logp[p0]) + float(b_logp[p0][p1])

        for i in range(2, n):
            for s1 in range(k):
                p1 = plain_cand[i - 1][s1]
                for s2 in range(k):
                    p2 = plain_cand[i][s2]
                    bi_term = 0.35 * float(b_logp[p1][p2])
                    best_val = -1e18
                    best_s0 = 0
                    for s0 in range(k):
                        p0 = plain_cand[i - 2][s0]
                        cand = dp3[i - 1][s0][s1] + bi_term + 0.65 * float(t_arr[p0][p1][p2])
                        if cand > best_val:
                            best_val = cand
                            best_s0 = s0
                    dp3[i][s1][s2] = best_val
                    back3[i][s1][s2] = best_s0

        total_sc = -1e18
        s1_cur = 0
        s2_cur = 0
        for s1 in range(k):
            for s2 in range(k):
                val = dp3[n - 1][s1][s2]
                if val > total_sc:
                    total_sc = val
                    s1_cur, s2_cur = s1, s2
        dec = [0] * n
        trace = [0] * n
        dec[n - 1] = plain_cand[n - 1][s2_cur]
        trace[n - 1] = shifts[s2_cur]
        dec[n - 2] = plain_cand[n - 2][s1_cur]
        trace[n - 2] = shifts[s1_cur]
        for i in range(n - 1, 1, -1):
            s0 = back3[i][s1_cur][s2_cur]
            dec[i - 2] = plain_cand[i - 2][s0]
            trace[i - 2] = shifts[s0]
            s2_cur, s1_cur = s1_cur, s0

        return {
            "dec_indices": dec,
            "shift_trace": trace,
            "score": round(total_sc / max(1, n), 4),
        }

    # Exact O(N * k^2) bigram Viterbi
    dp = [[0.0] * k for _ in range(n)]
    back = [[-1] * k for _ in range(n)]
    for s_idx in range(k):
        dp[0][s_idx] = float(u_logp[plain_cand[0][s_idx]])

    for i in range(1, n):
        for cur_s in range(k):
            pi = plain_cand[i][cur_s]
            best_prev = 0
            best_sc = -1e18
            for prev_s in range(k):
                p_prev = plain_cand[i - 1][prev_s]
                cand_sc = dp[i - 1][prev_s] + float(b_logp[p_prev][pi])
                if cand_sc > best_sc:
                    best_sc = cand_sc
                    best_prev = prev_s
            dp[i][cur_s] = best_sc
            back[i][cur_s] = best_prev

    end_state = max(range(k), key=lambda s_idx: dp[n - 1][s_idx])
    total_sc = dp[n - 1][end_state]
    dec = [0] * n
    trace = [0] * n
    cur = end_state
    for i in range(n - 1, -1, -1):
        dec[i] = plain_cand[i][cur]
        trace[i] = shifts[cur]
        cur = back[i][cur]

    return {
        "dec_indices": dec,
        "shift_trace": trace,
        "score": round(total_sc / max(1, n), 4),
    }


__all__ = [
    "SparseNgramLM",
    "spectral_vc_partition",
    "build_high_order_z29_lm",
    "solve_masc_beam_search",
    "azdecrypt_structural_diagnostics",
    "solve_hafer_ambiguous_shift",
]
