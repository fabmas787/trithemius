"""
Exact Integer / Constraint-Programming Certifier (A4) using Google OR-Tools CP-SAT.

Optional extra (`pip install -e '.[exact]'`). Isolated behind lazy imports so the
entire core workstation operates without `ortools` installed.

Provides:
- Certified upper bounds & optimality gaps on bigram-objective MASC / homophonic maps.
- Assumption-based UNSAT cores (`SufficientAssumptionsForInfeasibility`) when cribs
  or 1-rune / 2-rune Futhorc word-pattern constraints are mutually contradictory.

Pure ciphers/ module (zero imports from agents/ or workstation/, numpy optional).
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

M = 29


class OptionalDependencyError(RuntimeError):
    """Raised when an optional extra (e.g. ortools) is not installed."""


def is_cpsat_available() -> bool:
    """Return True if ortools CP-SAT is importable in the current Python environment."""
    try:
        from ortools.sat.python import cp_model  # noqa: F401
        return True
    except ImportError:
        return False


def solve_exact_cpsat(
    raw_text_or_indices: Union[str, Sequence[int]],
    *,
    mode: str = "masc_bigram",
    k_plain: int = 29,
    cribs: Optional[Dict[int, int]] = None,
    enforce_word_patterns: bool = True,
    time_limit_s: float = 15.0,
    workers: int = 4,
    scale: int = 100,
    seed: int = 3301,
    exclude_page_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Solve or certify infeasibility of a bigram-objective GF(29) substitution map
    using OR-Tools CP-SAT with scaled integer log-probabilities and UNSAT assumptions.
    """
    try:
        from ortools.sat.python import cp_model
    except ImportError as exc:
        raise OptionalDependencyError(
            "CP-SAT exact solver requires optional dependency 'ortools'. "
            "Install with: pip install -e '.[exact]'"
        ) from exc

    from ciphers.agrippa import INDEX_BY_RUNE, decode_runes, latin_to_rune
    from ciphers.oracle_eval import (
        _get_register_models,
        build_futhorc_2rune_english_set,
        canonical_punctuation_normalize,
    )
    from ciphers.taxonomy import indices_to_runes, score_composite_runes
    from ciphers.unicity import classify_unicity

    if mode not in ("masc_bigram", "homophonic_bigram"):
        raise ValueError(f"Unsupported CP-SAT mode: {mode!r}")
    k_eff = int(k_plain)
    if k_eff < 2 or k_eff > M:
        raise ValueError(f"k_plain must be in 2..29, got {k_plain!r}")

    words_idx: List[List[int]] = []
    if isinstance(raw_text_or_indices, str):
        norm = canonical_punctuation_normalize(raw_text_or_indices)
        has_r = any(ch in INDEX_BY_RUNE for ch in norm)
        src = norm if has_r else latin_to_rune(norm)
        seq = [INDEX_BY_RUNE[ch] for ch in src if ch in INDEX_BY_RUNE]
        cur_w: List[int] = []
        for ch in src:
            if ch in INDEX_BY_RUNE:
                cur_w.append(INDEX_BY_RUNE[ch])
            elif ch in ("•", " ", "\t", "\n", "\r"):
                if cur_w:
                    words_idx.append(cur_w)
                    cur_w = []
        if cur_w:
            words_idx.append(cur_w)
    else:
        seq = [int(x) % M for x in raw_text_or_indices]

    n = len(seq)
    if n < 2:
        return {"status": "INVALID_INPUT", "length": n, "unicity": {}}

    _, b_lp = _get_register_models(exclude_page_id=exclude_page_id)["en_archaic"]
    scaled_b = [[int(round(b_lp[i][j] * scale)) for j in range(k_eff)] for i in range(k_eff)]

    model = cp_model.CpModel()
    active_syms = sorted(set(seq))
    map_vars: Dict[int, Any] = {
        c: model.NewIntVar(0, k_eff - 1, f"map_{c}") for c in active_syms
    }

    if mode == "masc_bigram":
        model.AddAllDifferent([map_vars[c] for c in active_syms])

    assumption_labels: Dict[int, str] = {}

    if cribs:
        for c_sym, p_sym in cribs.items():
            c_idx = int(c_sym) % M
            p_idx = int(p_sym) % k_eff
            if c_idx in map_vars:
                lit = model.NewBoolVar(f"assump_crib_{c_idx}_{p_idx}")
                model.Add(map_vars[c_idx] == p_idx).OnlyEnforceIf(lit)
                model.AddAssumption(lit)
                assumption_labels[lit.Index()] = f"crib({c_idx}->{p_idx})"

    if enforce_word_patterns and words_idx:
        allowed_1 = [24, 10, 3, 21]
        allowed_2 = sorted(build_futhorc_2rune_english_set())
        seen_w1: set[int] = set()
        seen_w2: set[Tuple[int, int]] = set()
        for w in words_idx:
            if len(w) == 1 and w[0] not in seen_w1:
                seen_w1.add(w[0])
                lit = model.NewBoolVar(f"assump_w1_{w[0]}")
                model.AddAllowedAssignments([map_vars[w[0]]], [[x] for x in allowed_1 if x < k_eff]).OnlyEnforceIf(lit)
                model.AddAssumption(lit)
                assumption_labels[lit.Index()] = f"word1({w[0]})"
            elif len(w) == 2 and (w[0], w[1]) not in seen_w2:
                seen_w2.add((w[0], w[1]))
                lit = model.NewBoolVar(f"assump_w2_{w[0]}_{w[1]}")
                if w[0] == w[1]:
                    valid_same = [[a, b] for (a, b) in allowed_2 if a == b and a < k_eff]
                    model.AddAllowedAssignments([map_vars[w[0]], map_vars[w[1]]], valid_same).OnlyEnforceIf(lit)
                else:
                    valid_pairs = [[a, b] for (a, b) in allowed_2 if a < k_eff and b < k_eff]
                    model.AddAllowedAssignments([map_vars[w[0]], map_vars[w[1]]], valid_pairs).OnlyEnforceIf(lit)
                model.AddAssumption(lit)
                assumption_labels[lit.Index()] = f"word2({w[0]},{w[1]})"

    # Bigram objective over distinct ciphertext bigram types
    bigram_counts = Counter(zip(seq, seq[1:]))
    obj_terms = []
    # Flatten scaled_b table for Element constraint: idx = p1 * k_eff + p2
    flat_b = [scaled_b[i][j] for i in range(k_eff) for j in range(k_eff)]
    min_sb = min(flat_b)
    max_sb = max(flat_b)

    for (c1, c2), cnt in bigram_counts.items():
        idx_var = model.NewIntVar(0, k_eff * k_eff - 1, f"bidx_{c1}_{c2}")
        model.Add(idx_var == map_vars[c1] * k_eff + map_vars[c2])
        val_var = model.NewIntVar(min_sb, max_sb, f"bval_{c1}_{c2}")
        model.AddElement(idx_var, flat_b, val_var)
        obj_terms.append(val_var * int(cnt))

    model.Maximize(sum(obj_terms))

    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(time_limit_s)
    solver.parameters.num_search_workers = max(1, int(workers))
    solver.parameters.random_seed = int(seed)

    status_code = solver.Solve(model)
    status_name = solver.StatusName(status_code)

    total_bigrams = max(1, n - 1)
    max_scale_error = round(0.5 * total_bigrams / max(1, scale), 6)

    out: Dict[str, Any] = {
        "method": "EXACT_CPSAT",
        "mode": mode,
        "status": status_name,
        "length": n,
        "k_plain": k_eff,
        "scale": scale,
        "max_scale_error": max_scale_error,
        "unicity": classify_unicity("masc" if mode == "masc_bigram" else "homophonic_reduced", n, k_plain=k_eff),
    }

    if status_code == cp_model.INFEASIBLE:
        core_idxs = solver.SufficientAssumptionsForInfeasibility()
        out["unsat_core_assumptions"] = [
            assumption_labels.get(idx, f"lit_{idx}") for idx in core_idxs
        ]
        return out

    if status_code in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        mapping = {c: int(solver.Value(map_vars[c])) for c in active_syms}
        dec = [mapping[c] for c in seq]
        obj_val = float(solver.ObjectiveValue()) / (scale * total_bigrams)
        best_bnd = float(solver.BestObjectiveBound()) / (scale * total_bigrams)
        runes_str = indices_to_runes(dec)
        out.update({
            "objective_value": round(obj_val, 5),
            "best_bound": round(best_bnd, 5),
            "optimality_gap": round(max(0.0, best_bnd - obj_val), 5),
            "independent_score": round(float(score_composite_runes(dec)), 4),
            "mapping": mapping,
            "dec_indices": dec,
            "plaintext_runes": runes_str,
            "plaintext_latin": decode_runes(runes_str),
        })

    return out


__all__ = [
    "OptionalDependencyError",
    "is_cpsat_available",
    "solve_exact_cpsat",
]
