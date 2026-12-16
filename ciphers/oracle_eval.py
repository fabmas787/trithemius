"""
Multi-Register Runic Statistical Oracle (Modern English, Archaic English, Latin,
Vowel-Dropped Consonantal, Transliterated Greek), Programmatic 2-Rune Futhorc Pre-Filter,
Transcription Uncertainty Viterbi/Log-Sum-Exp Marginalizer, and Canonical Punctuation Normalizer.

Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

import functools
import math
from pathlib import Path
import random
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple, Union

M = 29
_REPO_ROOT = Path(__file__).resolve().parent.parent
_REF_CORPUS_DIR = _REPO_ROOT / "corpus" / "reference_texts"

# Primary vocalic Futhorc indices stripped in abjad / consonantal-skeleton register
_VOCALIC_RUNE_INDICES: FrozenSet[int] = frozenset({1, 3, 10, 18, 24, 26})  # U, O, I, E, A, Y

# 1-rune English Futhorc words: A(24), I(10), O(3), plus optional single-glyph ING(21)
_ONE_RUNE_ENGLISH_BASE: FrozenSet[int] = frozenset({24, 10, 3})

_EXTENDED_DIVIDERS: Dict[str, str] = {
    "•": "•",
    "⁘": "•",
    "⁚": "•",
    "⁖": "•",
    "⁜": "•",
    "᛫": "•",
    "᛬": "•",
    "᛭": "•",
    "·": "•",
}

# Embedded Classical Latin & Hermetic/Philosophical excerpts (zero external file dependency)
_EMBEDDED_LATIN_CORPUS = (
    "IN PRINCIPIO ERAT VERBUM ET VERBUM ERAT APUD DEUM ET DEUS ERAT VERBUM "
    "HOC ERAT IN PRINCIPIO APUD DEUM OMNIA PER IPSUM FACTA SUNT ET SINE IPSO "
    "FACTUM EST NIHIL QUOD FACTUM EST IN IPSO VITA ERAT ET VITA ERAT LUX HOMINUM "
    "VERUM SINE MENDACIO CERTUM ET VERISSIMUM QUOD EST INFERIUS EST SICUT QUOD "
    "EST SUPERIUS ET QUOD EST SUPERIUS EST SICUT QUOD EST INFERIUS AD PERPETRANDA "
    "MIRACULA REI UNIUS ET SICUT OMNES RES FUERUNT AB UNO MEDITATIONE UNIUS SIC "
    "OMNES RES NATAE FUERUNT AB HAC UNA RE ADAPTATIONE PATER EIUS EST SOL MATER "
    "EIUS EST LUNA PORTAVIT ILLUD VENTUS IN VENTRE SUO NUTRIX EIUS TERRA EST "
    "SEPARABIS TERRAM AB IGNE SUBTILE A SPISSO SUAVITER CUM MAGNO INGENIO "
    "QUAERITE ET INVENIETIS PULSATE ET APERIETUR VOBIS SCIENTIA EST POTENTIA "
    "LUX IN TENEBRIS LUCET ET TENEBRAE EAM NON COMPREHENDERUNT"
)

# Embedded transliterated Ancient Greek philosophical excerpts mapped directly via latin_to_rune
_EMBEDDED_GREEK_TRANSLIT_CORPUS = (
    "EN ARCHE EN HO LOGOS KAI HO LOGOS EN PROS TON THEON KAI THEOS EN HO LOGOS "
    "PANTA DI AUTOU EGENETO KAI CHORIS AUTOU EGENETO OUDE HEN HO GEGONEN "
    "GNOSIS SOPHIA KAI PHRONESIS LOGOU ALETHEIA KAI KOSMOS HARMONIA APHANES "
    "PHANERES KREITTON PANTA RHEI KAI OUDEN MENEI POLEMOS PANTWN MEN PATER ESTI "
    "PANTWN DE BASILEUS PSYCHE KAI NOUS METRON ESTIN ANTHRWPWN CHREMATWN "
    "ARCHE DE HYPOTHESIS MATHEMATIKON KAI ARITHMON PYTHAGORAS KAI EUKLEIDES "
    "PHILOSOPHIA SYMPATHEIA PNEUMA AETHER KAI CHRONOS EIDOS KAI OUSIA "
    "EPISTEME TECHNE KAI PRAXIS THEORIA TELEIOS KALLOS KAI AGATHON "
    "TO GAR AUTO NOEIN ESTIN TE KAI EINAI PARMENIDES KAI HERAKLEITOS"
)

_CORE_2RUNE_WORDS: Tuple[str, ...] = (
    "THE", "THY", "TO", "OF", "IN", "IS", "IT", "ON", "AT", "BY", "WE", "HE",
    "MY", "OR", "AN", "AS", "BE", "DO", "GO", "NO", "SO", "UP", "US", "ME",
    "AM", "IF", "LO", "YE", "OX", "AX", "EX", "OH", "AH", "HA", "HO", "HI",
    "SEA", "EAR", "KING", "RING", "WING", "SING", "LONG", "SONG", "FANG",
    "FOAM", "EON", "ION", "VIA", "FOE", "TOE", "WOE", "DOE", "ROE", "HOE",
    "DIE", "LIE", "TIE", "PIE", "HUE", "CUE", "DUE", "RYE", "DYE", "EYE",
    "ICE", "AGE", "ATE", "ARE", "OAK", "OAR", "OAT", "OWE", "OWN", "OUT",
    "OUR", "AIR", "OIL", "EEL", "YEA", "NAY", "AYE", "THEE", "THOU", "THEY",
    "THEM", "THEN", "THIS", "THAT", "THUS", "DING", "HANG", "SUNG", "RUNG",
    "GONG", "PANG", "BUNG", "LUNG", "TANG", "ZING", "PING",
)


def canonical_punctuation_normalize(text: str) -> str:
    """
    Normalize extended LP Unicode dividers (•, ⁘, ⁚, ⁖, ⁜, ᛫, ᛬, ᛭, ·)
    to canonical separator '•' while preserving all runes and line breaks.
    """
    out: List[str] = []
    for ch in text:
        mapped = _EXTENDED_DIVIDERS.get(ch)
        if mapped is not None:
            out.append(mapped)
        else:
            out.append(ch)
    return "".join(out)


def _to_indices(runes_or_indices: Union[str, Sequence[int]]) -> List[int]:
    from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune

    if isinstance(runes_or_indices, str):
        norm = canonical_punctuation_normalize(runes_or_indices)
        has_rune = any(c in INDEX_BY_RUNE for c in norm)
        src = norm if has_rune else latin_to_rune(norm)
        return [INDEX_BY_RUNE[c] for c in src if c in INDEX_BY_RUNE]
    return [int(x) % M for x in runes_or_indices]


@functools.lru_cache(maxsize=1)
def build_futhorc_2rune_english_set() -> FrozenSet[Tuple[int, int]]:
    """
    Programmatically construct the set of all English words of runic length 2
    using agrippa/lexicon mapping, automatically capturing Futhorc digraph pairs
    (THE, THY, SEA, EAR, KING, RING, FOE, EON, ION, VIA, ...).
    """
    from ciphers.lexicon import get_master_dictionary, word_to_rune_indices

    pairs: set[Tuple[int, int]] = set()
    candidates = set(_CORE_2RUNE_WORDS)
    try:
        candidates.update(get_master_dictionary())
    except Exception:
        pass

    for w in candidates:
        if not w or len(w) > 8:
            continue
        idx = word_to_rune_indices(w)
        if len(idx) == 2:
            pairs.add((idx[0], idx[1]))
    return frozenset(pairs)


def conditional_word_length_prefilter(
    rune_words: Sequence[Union[str, Sequence[int]]],
    assume_word_boundaries: bool = False,
    allow_single_ing: bool = True,
) -> Dict[str, Any]:
    """
    Word-length consistency check across 1-rune and 2-rune segmented tokens.
    Always marks conditional=True; never rejects unless assume_word_boundaries=True.
    """
    valid_1 = set(_ONE_RUNE_ENGLISH_BASE)
    if allow_single_ing:
        valid_1.add(21)
    valid_2 = build_futhorc_2rune_english_set()

    len1_tot = 0
    len1_ok = 0
    len2_tot = 0
    len2_ok = 0

    for tok in rune_words:
        idx = _to_indices(tok) if isinstance(tok, str) else [int(x) % M for x in tok]
        if len(idx) == 1:
            len1_tot += 1
            if idx[0] in valid_1:
                len1_ok += 1
        elif len(idx) == 2:
            len2_tot += 1
            if (idx[0], idx[1]) in valid_2:
                len2_ok += 1

    f1 = (len1_ok / len1_tot) if len1_tot > 0 else 1.0
    f2 = (len2_ok / len2_tot) if len2_tot > 0 else 1.0

    # Even in real LP prose ~100% of 1-rune words and >=70% of 2-rune words are valid.
    would_fail = (len1_tot >= 3 and f1 < 0.45) or (len2_tot >= 4 and f2 < 0.35)
    rejected = bool(assume_word_boundaries and would_fail)

    return {
        "conditional": True,
        "assume_word_boundaries": assume_word_boundaries,
        "len1_total": len1_tot,
        "len1_valid": len1_ok,
        "len1_valid_fraction": round(f1, 4),
        "len2_total": len2_tot,
        "len2_valid": len2_ok,
        "len2_valid_fraction": round(f2, 4),
        "rejected": rejected,
    }


def _fit_uni_bi_logp(seqs: Sequence[Sequence[int]], smoothing: float = 0.5) -> Tuple[List[float], List[List[float]]]:
    u_cnt = [smoothing] * M
    b_cnt = [[smoothing * 0.25] * M for _ in range(M)]
    for s in seqs:
        for tok in s:
            u_cnt[tok] += 1.0
        for a, b in zip(s, s[1:]):
            b_cnt[a][b] += 1.0
    u_tot = sum(u_cnt)
    u_logp = [math.log(c / u_tot) for c in u_cnt]
    b_logp = []
    for row in b_cnt:
        rtot = sum(row)
        b_logp.append([math.log(c / rtot) for c in row])
    return u_logp, b_logp


@functools.lru_cache(maxsize=16)
def _get_register_models(exclude_page_id: Optional[str] = None) -> Dict[str, Tuple[List[float], List[List[float]]]]:
    """Lazily build and cache (unigram_logp, bigram_logp) for all 5 linguistic registers."""
    from ciphers.taxonomy import RUNIC_BIGRAM_LOGP, RUNIC_UNIGRAM_LOGP, SOLVED_LP_PLAINTEXTS

    excl_norm = exclude_page_id.strip().lower() if exclude_page_id else None
    solved_texts = list(SOLVED_LP_PLAINTEXTS)
    if excl_norm:
        try:
            from ciphers.solved_pages import SOLVED_PAGES_REGISTRY, solve_page
            excluded_frags: List[str] = []
            for entry in SOLVED_PAGES_REGISTRY:
                if entry.id.lower() == excl_norm or excl_norm in entry.title.lower():
                    excluded_frags.extend(entry.expected_latin_fragments or [])
                    try:
                        sres = solve_page(entry.id)
                        if sres.get("decoded_latin"):
                            excluded_frags.append(str(sres["decoded_latin"]))
                    except Exception:
                        pass
            if excluded_frags:
                solved_texts = [
                    t for t in solved_texts
                    if not any(frag and frag[:16] in t for frag in excluded_frags)
                ]
        except Exception:
            pass

    modern_seqs: List[List[int]] = []
    archaic_seqs: List[List[int]] = [_to_indices(t) for t in solved_texts]

    if _REF_CORPUS_DIR.is_dir():
        for txt_path in sorted(_REF_CORPUS_DIR.glob("*.txt")):
            name = txt_path.name.lower()
            text = txt_path.read_text(encoding="utf-8", errors="ignore")
            idx = _to_indices(text)
            if not idx:
                continue
            if any(tag in name for tag in ("blake", "gospel", "hermes")):
                archaic_seqs.append(idx)
            else:
                modern_seqs.append(idx)

    if not modern_seqs:
        modern_seqs = list(archaic_seqs)

    # Blend empirically learned modern & archaic distributions gently
    u_mod, b_mod = _fit_uni_bi_logp(modern_seqs)
    u_arc, b_arc = _fit_uni_bi_logp(archaic_seqs)
    # Mix canonical LP calibration lightly into en_archaic
    u_arc_blend = [0.5 * a + 0.5 * b for a, b in zip(u_arc, RUNIC_UNIGRAM_LOGP)]
    b_arc_blend = [
        [0.5 * a + 0.5 * b for a, b in zip(r_arc, r_lp)]
        for r_arc, r_lp in zip(b_arc, RUNIC_BIGRAM_LOGP)
    ]

    # Vowel-dropped English skeleton
    vowel_dropped_seqs = [
        [tok for tok in seq if tok not in _VOCALIC_RUNE_INDICES]
        for seq in (archaic_seqs + modern_seqs)
    ]
    vowel_dropped_seqs = [s for s in vowel_dropped_seqs if len(s) >= 2]
    u_vd, b_vd = _fit_uni_bi_logp(vowel_dropped_seqs)

    # Embedded Latin & Ancient Greek transliterated priors (zero external files)
    u_lat, b_lat = _fit_uni_bi_logp([_to_indices(_EMBEDDED_LATIN_CORPUS)])
    u_grk, b_grk = _fit_uni_bi_logp([_to_indices(_EMBEDDED_GREEK_TRANSLIT_CORPUS)])

    return {
        "en_modern": (u_mod, b_mod),
        "en_archaic": (u_arc_blend, b_arc_blend),
        "latin": (u_lat, b_lat),
        "vowel_dropped": (u_vd, b_vd),
        "greek_translit": (u_grk, b_grk),
    }


def _score_register(seq: Sequence[int], u_logp: Sequence[float], b_logp: Sequence[Sequence[float]]) -> float:
    n = len(seq)
    if n == 0:
        return -999.0
    u_mean = sum(u_logp[x] for x in seq) / n
    if n < 2:
        return u_mean
    b_mean = sum(b_logp[a][b] for a, b in zip(seq, seq[1:])) / (n - 1)
    return 0.30 * u_mean + 0.70 * b_mean


def evaluate_multiregister_oracle(
    runes_or_indices: Union[str, Sequence[int]],
    registers: Sequence[str] = ("en_modern", "en_archaic", "latin", "vowel_dropped", "greek_translit"),
    n_surrogates: int = 100,
    seed: int = 3301,
    n_eff_base: int = 1,
    exclude_page_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Score runes_or_indices simultaneously against 5 Futhorc-mapped registers
    (Modern EN, Archaic EN, Latin, Vowel-Dropped, Transliterated Greek) with
    doublet-repaired surrogate calibration and N_eff * |registers| Z_crit gating.
    """
    from ciphers.taxonomy import _repair_doublet_excess, compute_z_crit

    seq = _to_indices(runes_or_indices)
    n = len(seq)
    if n < 4 or not registers:
        return {
            "length": n,
            "best_register": None,
            "best_z_score": 0.0,
            "z_crit": 4.0,
            "n_eff_adjusted": max(1, n_eff_base),
            "passes_any": False,
            "registers": {},
        }

    models = _get_register_models(exclude_page_id=exclude_page_id)
    for reg in registers:
        if reg not in models:
            raise ValueError(f"Unknown oracle register: {reg!r}")

    n_eff_adj = max(1, int(n_eff_base)) * len(registers)
    z_crit = float(compute_z_crit(n_eff_adj))

    # Generate doublet-matched surrogate ensemble once cleanly per call
    rng = random.Random(seed)
    orig_doublets = sum(1 for a, b in zip(seq, seq[1:]) if a == b)
    preserve_doublets = (orig_doublets / max(1, n - 1)) < 0.015
    surrogates: List[List[int]] = []
    buf = list(seq)
    for _ in range(max(10, n_surrogates)):
        rng.shuffle(buf)
        if preserve_doublets:
            _repair_doublet_excess(buf, orig_doublets + 1, rng)
        surrogates.append(list(buf))

    reg_results: Dict[str, Dict[str, Any]] = {}
    best_reg = None
    best_z = -1e18

    for reg in registers:
        u_tbl, b_tbl = models[reg]
        obs = _score_register(seq, u_tbl, b_tbl)
        null_scores = [_score_register(s, u_tbl, b_tbl) for s in surrogates]
        mean_n = sum(null_scores) / len(null_scores)
        var_n = sum((v - mean_n) ** 2 for v in null_scores) / len(null_scores)
        std_n = math.sqrt(var_n) if var_n > 1e-10 else 0.01
        z_sc = (obs - mean_n) / std_n
        passes = z_sc >= z_crit
        reg_results[reg] = {
            "score": round(obs, 4),
            "null_mean": round(mean_n, 4),
            "null_std": round(std_n, 4),
            "z_score": round(z_sc, 4),
            "passes_z_crit": passes,
        }
        if z_sc > best_z:
            best_z = z_sc
            best_reg = reg

    return {
        "length": n,
        "best_register": best_reg,
        "best_z_score": round(best_z, 4),
        "z_crit": round(z_crit, 4),
        "n_eff_adjusted": n_eff_adj,
        "passes_any": any(r["passes_z_crit"] for r in reg_results.values()),
        "registers": reg_results,
    }


def _logsumexp(vals: Sequence[float]) -> float:
    if not vals:
        return -1e18
    m = max(vals)
    return m + math.log(sum(math.exp(v - m) for v in vals))


def transcription_uncertainty_score(
    base_cipher: Sequence[int],
    uncertain_positions: Dict[int, List[Tuple[int, float]]],
    decrypt_fn: Callable[[Sequence[int]], Sequence[int]],
) -> Dict[str, Any]:
    """
    Marginalize over DECRYPT-style glyph probability distributions at ambiguous positions
    using O(N * k^2) Forward log-sum-exp & Viterbi MAP DP over Z_29 bigrams (+ unambiguous
    trigram context), never expanding the exponential Cartesian product across ambiguous positions.
    """
    from ciphers.taxonomy import RUNIC_BIGRAM_LOGP, RUNIC_TRIGRAM_LOGP, RUNIC_UNIGRAM_LOGP

    seq = [int(x) % M for x in base_cipher]
    n = len(seq)
    if n == 0:
        return {
            "map_cipher": [],
            "map_plain": [],
            "map_score": -999.0,
            "marginal_log_likelihood": -999.0,
            "posterior_choices": {},
        }

    base_plain = [int(x) % M for x in decrypt_fn(seq)]
    # Build local candidate states per position i: list of (cipher_sym, plain_sym, log_prior)
    pos_options: List[List[Tuple[int, int, float]]] = []
    for i in range(n):
        dist = uncertain_positions.get(i)
        if not dist:
            pos_options.append([(seq[i], base_plain[i], 0.0)])
            continue

        tot_p = sum(max(0.0, float(pr)) for _, pr in dist)
        norm_dist = (
            [(int(c) % M, max(1e-12, float(pr)) / tot_p) for c, pr in dist]
            if tot_p > 0.0
            else [(int(c) % M, 1.0 / len(dist)) for c, _ in dist]
        )
        opts: List[Tuple[int, int, float]] = []
        for c_cand, p_prior in norm_dist:
            trial = list(seq)
            trial[i] = c_cand
            dec_trial = decrypt_fn(trial)
            p_sym = int(dec_trial[i]) % M
            opts.append((c_cand, p_sym, math.log(p_prior)))
        pos_options.append(opts)

    # Exact 2nd-order (trigram) Forward-Backward + Viterbi over option pairs (prev_idx, cur_idx)
    # so every unigram (i=0), bigram (i=1), and trigram (i>=2) factor is counted exactly once.
    if n == 1:
        fwd0 = [lp + RUNIC_UNIGRAM_LOGP[p] for (_, p, lp) in pos_options[0]]
        marginal_ll = _logsumexp(fwd0)
        best_idx = max(range(len(fwd0)), key=lambda k: fwd0[k])
        posterior: Dict[int, List[Tuple[int, float]]] = {}
        if 0 in uncertain_positions:
            posterior[0] = [
                (pos_options[0][k][0], round(math.exp(fwd0[k] - marginal_ll), 6))
                for k in range(len(pos_options[0]))
            ]
        return {
            "map_cipher": [pos_options[0][best_idx][0]],
            "map_plain": [pos_options[0][best_idx][1]],
            "map_score": round(fwd0[best_idx], 4),
            "marginal_log_likelihood": round(marginal_ll, 4),
            "posterior_choices": posterior,
        }

    # Layer t (for t in 1..n-1) has states (j_prev, j_cur) indexed flat as j_prev * len(opts[t]) + j_cur.
    def _pair_states(t: int) -> List[Tuple[int, int]]:
        return [(a, b) for a in range(len(pos_options[t - 1])) for b in range(len(pos_options[t]))]

    fwd_layers: List[List[float]] = []
    vit_layers: List[List[float]] = []
    back_layers: List[List[int]] = []

    # Layer 1 (positions 0 -> 1): unigram(0) + bigram(0, 1)
    states_1 = _pair_states(1)
    fwd1: List[float] = []
    for a, b in states_1:
        _, p0, lp0 = pos_options[0][a]
        _, p1, lp1 = pos_options[1][b]
        fwd1.append(lp0 + RUNIC_UNIGRAM_LOGP[p0] + lp1 + RUNIC_BIGRAM_LOGP[p0][p1])
    fwd_layers.append(fwd1)
    vit_layers.append(list(fwd1))
    back_layers.append([-1] * len(states_1))

    # Layers 2..n-1: exact trigram transition (p_{t-2}, p_{t-1}) -> (p_{t-1}, p_t)
    for t in range(2, n):
        n_prev2 = len(pos_options[t - 2])
        n_prev1 = len(pos_options[t - 1])
        n_cur = len(pos_options[t])
        prev_fwd = fwd_layers[-1]
        prev_vit = vit_layers[-1]
        cur_fwd: List[float] = []
        cur_vit: List[float] = []
        cur_back: List[int] = []
        for a in range(n_prev1):
            _, p_prev1, _ = pos_options[t - 1][a]
            for b in range(n_cur):
                _, p_cur, lp_cur = pos_options[t][b]
                bi_sc = RUNIC_BIGRAM_LOGP[p_prev1][p_cur]
                trans_f: List[float] = []
                best_v = -1e18
                best_prev_state = 0
                for g in range(n_prev2):
                    prev_state = g * n_prev1 + a
                    _, p_prev2, _ = pos_options[t - 2][g]
                    tr = 0.40 * bi_sc + 0.60 * RUNIC_TRIGRAM_LOGP[p_prev2][p_prev1][p_cur] + lp_cur
                    trans_f.append(prev_fwd[prev_state] + tr)
                    cand_v = prev_vit[prev_state] + tr
                    if cand_v > best_v:
                        best_v = cand_v
                        best_prev_state = prev_state
                cur_fwd.append(_logsumexp(trans_f))
                cur_vit.append(best_v)
                cur_back.append(best_prev_state)
        fwd_layers.append(cur_fwd)
        vit_layers.append(cur_vit)
        back_layers.append(cur_back)

    marginal_ll = _logsumexp(fwd_layers[-1])
    end_state = max(range(len(vit_layers[-1])), key=lambda k: vit_layers[-1][k])
    map_score = vit_layers[-1][end_state]

    # Backward pass over pair layers for exact marginal posteriors
    bwd_layers: List[List[float]] = [[0.0] * len(layer) for layer in fwd_layers]
    for t in range(n - 1, 1, -1):
        # Transitions from layer (t-2) [positions t-2, t-1] to layer (t-1) [positions t-1, t]
        n_prev2 = len(pos_options[t - 2])
        n_prev1 = len(pos_options[t - 1])
        n_cur = len(pos_options[t])
        nxt_bwd = bwd_layers[t - 1]
        cur_bwd = bwd_layers[t - 2]
        for g in range(n_prev2):
            _, p_prev2, _ = pos_options[t - 2][g]
            for a in range(n_prev1):
                _, p_prev1, _ = pos_options[t - 1][a]
                terms: List[float] = []
                for b in range(n_cur):
                    _, p_cur, lp_cur = pos_options[t][b]
                    tr = 0.40 * RUNIC_BIGRAM_LOGP[p_prev1][p_cur] + 0.60 * RUNIC_TRIGRAM_LOGP[p_prev2][p_prev1][p_cur] + lp_cur
                    terms.append(tr + nxt_bwd[a * n_cur + b])
                cur_bwd[g * n_prev1 + a] = _logsumexp(terms)

    posterior = {}
    for pos in sorted(uncertain_positions):
        if not (0 <= pos < n):
            continue
        k_pos = len(pos_options[pos])
        logs: List[float] = []
        if pos == 0:
            n_1 = len(pos_options[1])
            for a in range(k_pos):
                logs.append(_logsumexp([fwd_layers[0][a * n_1 + b] + bwd_layers[0][a * n_1 + b] for b in range(n_1)]))
        else:
            layer_idx = pos - 1
            n_prev = len(pos_options[pos - 1])
            for b in range(k_pos):
                logs.append(
                    _logsumexp([fwd_layers[layer_idx][a * k_pos + b] + bwd_layers[layer_idx][a * k_pos + b] for a in range(n_prev)])
                )
        z = _logsumexp(logs)
        posterior[pos] = [
            (pos_options[pos][k][0], round(math.exp(logs[k] - z), 6))
            for k in range(k_pos)
        ]

    # Reconstruct Viterbi MAP sequence
    map_c = [0] * n
    map_p = [0] * n
    cur_state = end_state
    for t in range(n - 1, 0, -1):
        n_cur = len(pos_options[t])
        a = cur_state // n_cur
        b = cur_state % n_cur
        map_c[t], map_p[t], _ = pos_options[t][b]
        if t == 1:
            map_c[0], map_p[0], _ = pos_options[0][a]
        else:
            cur_state = back_layers[t - 1][cur_state]

    return {
        "map_cipher": map_c,
        "map_plain": map_p,
        "map_score": round(map_score / max(1, n), 4),
        "marginal_log_likelihood": round(marginal_ll, 4),
        "posterior_choices": posterior,
    }


__all__ = [
    "canonical_punctuation_normalize",
    "build_futhorc_2rune_english_set",
    "conditional_word_length_prefilter",
    "evaluate_multiregister_oracle",
    "transcription_uncertainty_score",
    "calibrated_control_gap",
    "split_half_table_generalization_gap",
]


def calibrated_control_gap(
    target_runes_or_indices: Union[str, Sequence[int]],
    solver_fn: Callable[[List[int], int], float],
    budget: int = 100,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Run deterministic solver_fn(seq, budget) under identical budget on:
    - target
    - page-shuffled control
    - boundary-preserving word-shuffled control
    - planted encrypted control from en_archaic/en_modern
    - markov_copy_t control
    """
    from ciphers.fingerprint import boundary_preserving_word_shuffle, simulate

    rng = random.Random(seed)
    target_idx = _to_indices(target_runes_or_indices)
    n_tok = len(target_idx)

    # Page-shuffled control
    page_shuffled = list(target_idx)
    rng.shuffle(page_shuffled)

    # Boundary-preserving word-shuffled control
    if isinstance(target_runes_or_indices, str):
        norm = canonical_punctuation_normalize(target_runes_or_indices)
        raw_words = [w for w in norm.replace("•", " ").split() if w]
        words = [_to_indices(w) for w in raw_words]
        words = [w for w in words if w]
    else:
        words = [target_idx[i : i + 4] for i in range(0, n_tok, 4) if target_idx[i : i + 4]]

    shuf_words, boundary_diag = boundary_preserving_word_shuffle(words, rng=rng)
    boundary_shuffled = [r for w in shuf_words for r in w]

    # Planted encrypted control from en_modern / en_archaic (Liber Primus solved English)
    try:
        from ciphers.taxonomy import SOLVED_LP_PLAINTEXTS
        en_raw = " ".join(SOLVED_LP_PLAINTEXTS)
    except Exception:
        en_raw = (
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE "
            "TEST THE KNOWLEDGE FIND YOUR TRUTH EXPERIENCE YOUR DEATH"
        )
    en_source = _to_indices(en_raw)
    if not en_source:
        en_source = [i % M for i in range(max(1, n_tok))]
    planted_pt = [en_source[i % len(en_source)] for i in range(n_tok)]
    planted_encrypted = simulate("vigenere", planted_pt, rng=rng, period=5)

    # Non-linguistic markov_copy_t control
    markov_copy_t = simulate("markov_copy_t", target_idx, rng=rng)

    target_score = float(solver_fn(target_idx, budget))
    shuffle_score = float(solver_fn(page_shuffled, budget))
    boundary_score = float(solver_fn(boundary_shuffled, budget))
    planted_score = float(solver_fn(planted_encrypted, budget))
    markov_score = float(solver_fn(markov_copy_t, budget))

    gap = target_score - shuffle_score
    boundary_retention_ratio = (
        (boundary_score - shuffle_score) / gap if abs(gap) > 1e-12 else 0.0
    )
    nonlanguage_ceiling = max(shuffle_score, boundary_score, markov_score)

    return {
        "target_score": target_score,
        "shuffle_score": shuffle_score,
        "boundary_score": boundary_score,
        "planted_score": planted_score,
        "markov_score": markov_score,
        "target_vs_shuffle_gap": gap,
        "boundary_retention_ratio": boundary_retention_ratio,
        "exceeds_nonlanguage_ceiling": target_score > nonlanguage_ceiling,
        "singleton_warning": bool(boundary_diag["low_mobility_warning"]),
    }


def _cross_entropy_gain_bits(
    train_seq: Sequence[int],
    eval_seq: Sequence[int],
    alpha: float = 0.5,
) -> float:
    """
    Learn Laplace-smoothed bigram transition table on train_seq and measure
    cross-entropy gain (bits/token) over unigram baseline on eval_seq.
    """
    if len(eval_seq) < 2 or len(train_seq) < 2:
        return 0.0

    uni_counts = [alpha] * M
    bi_counts = [[alpha] * M for _ in range(M)]
    for x in train_seq:
        uni_counts[x % M] += 1.0
    for a, b in zip(train_seq, train_seq[1:]):
        bi_counts[a % M][b % M] += 1.0

    uni_total = sum(uni_counts)
    uni_log2 = [math.log2(c / uni_total) for c in uni_counts]
    bi_log2 = []
    for row in bi_counts:
        row_sum = sum(row)
        bi_log2.append([math.log2(c / row_sum) for c in row])

    h_uni = -sum(uni_log2[x % M] for x in eval_seq[1:]) / (len(eval_seq) - 1)
    h_bi = -sum(bi_log2[a % M][b % M] for a, b in zip(eval_seq, eval_seq[1:])) / (
        len(eval_seq) - 1
    )
    return h_uni - h_bi


def split_half_table_generalization_gap(
    indices: Sequence[int],
    word_bounds: Optional[Sequence[Tuple[int, int]]] = None,
    alpha: float = 0.5,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Split at word boundary nearest N/2, learn smoothed transition mapping on Half 1,
    and measure cross-entropy gain on Half 2 vs twin frequency-matched scrambled controls.
    """
    n_tok = len(indices)
    if n_tok < 4:
        return {
            "target_gain": 0.0,
            "max_control_gain": 0.0,
            "generalization_gap": 0.0,
            "split_index": n_tok // 2,
            "half1_len": n_tok // 2,
            "half2_len": n_tok - (n_tok // 2),
        }

    mid = n_tok // 2
    if word_bounds:
        candidates = [b[1] for b in word_bounds if 1 <= b[1] < n_tok]
        split_idx = min(candidates, key=lambda idx: abs(idx - mid)) if candidates else mid
    else:
        split_idx = mid

    half1 = list(indices[:split_idx])
    half2 = list(indices[split_idx:])
    target_gain = _cross_entropy_gain_bits(half1, half2, alpha=alpha)

    rng = random.Random(seed)
    control_gains: List[float] = []
    for _ in range(2):
        scrambled = list(indices)
        rng.shuffle(scrambled)
        control_gains.append(
            _cross_entropy_gain_bits(scrambled[:split_idx], scrambled[split_idx:], alpha=alpha)
        )

    max_control_gain = max(control_gains)
    return {
        "target_gain": target_gain,
        "max_control_gain": max_control_gain,
        "generalization_gap": target_gain - max_control_gain,
        "split_index": split_idx,
        "half1_len": len(half1),
        "half2_len": len(half2),
    }
