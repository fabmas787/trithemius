"""
Bounded Algebraic Attack Engine over GF(29) (Macaulay Matrix / XL Linearization).

Pure ciphers/ module (zero imports from agents/ or workstation/).
Opt-in diagnostic solver invoked only via `/crack --algebraic`.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ciphers.hill29 import f29_rref

M = 29
HARD_MAX_DEGREE = 4
HARD_MAX_MONOMIALS = 1024
HARD_MAX_TIMEOUT = 60.0
HARD_MAX_INPUT_BYTES = 4 * 1024 * 1024


def _grevlex_desc_key(exp: Tuple[int, ...]) -> Tuple[int, Tuple[int, ...]]:
    """Descending grevlex sort key: highest degree first, constant (0,...,0) rightmost."""
    return (-sum(exp), tuple(reversed(exp)))


def _add_exp(a: Tuple[int, ...], b: Tuple[int, ...]) -> Tuple[int, ...]:
    return tuple(x + y for x, y in zip(a, b))


def _normalize_equation(terms: Any, num_vars: int) -> Dict[Tuple[int, ...], int]:
    if not isinstance(terms, list):
        raise ValueError("Each equation's 'terms' must be a list of [coef, [e0, ...]] pairs")
    poly: Dict[Tuple[int, ...], int] = {}
    for item in terms:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError(f"Malformed polynomial term: {item!r}")
        coef_raw, exps_raw = item
        if isinstance(coef_raw, bool) or not isinstance(coef_raw, int):
            raise ValueError(f"Term coefficient must be int, got {coef_raw!r}")
        if not isinstance(exps_raw, (list, tuple)) or len(exps_raw) != num_vars:
            raise ValueError(f"Term exponents must have length {num_vars}, got {exps_raw!r}")
        exps: List[int] = []
        for e in exps_raw:
            if isinstance(e, bool) or not isinstance(e, int) or e < 0:
                raise ValueError(f"Term exponent must be non-negative int, got {e!r}")
            exps.append(e)
        c = coef_raw % M
        if c == 0:
            continue
        key = tuple(exps)
        nxt = (poly.get(key, 0) + c) % M
        if nxt == 0:
            poly.pop(key, None)
        else:
            poly[key] = nxt
    return poly


def _coerce_equations(equations: Sequence[Dict[str, Any]], num_vars: int) -> List[Dict[Tuple[int, ...], int]]:
    if isinstance(num_vars, bool) or not isinstance(num_vars, int) or num_vars < 1:
        raise ValueError(f"num_vars must be a positive int, got {num_vars!r}")
    if not isinstance(equations, (list, tuple)) or not equations:
        raise ValueError("equations must be a non-empty list")
    out: List[Dict[Tuple[int, ...], int]] = []
    for eq in equations:
        if not isinstance(eq, dict) or "terms" not in eq:
            raise ValueError("Each equation must be a dict with 'terms'")
        poly = _normalize_equation(eq["terms"], num_vars)
        if poly:
            out.append(poly)
    if not out:
        raise ValueError("All supplied equations reduced to zero mod 29")
    return out


def parse_algebraic_input(raw_input: str) -> Tuple[int, List[Dict[str, Any]]]:
    """
    Parse algebraic system JSON (inline JSON or file path <= 4 MB).
    Rejects non-JSON / rune-page inputs cleanly with ValueError.
    """
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("Empty algebraic input; expected JSON file path or JSON string")
    stripped = raw_input.strip()
    payload_text = stripped
    if not stripped.startswith("{"):
        if not os.path.isfile(stripped):
            raise ValueError(
                "Algebraic mode expects a JSON file path or inline JSON system; "
                f"rune-page or missing target rejected: {stripped!r}"
            )
        fsize = os.path.getsize(stripped)
        if fsize > HARD_MAX_INPUT_BYTES:
            raise ValueError(f"Algebraic input file exceeds {HARD_MAX_INPUT_BYTES} byte limit ({fsize} bytes)")
        with open(stripped, "r", encoding="utf-8") as fp:
            payload_text = fp.read()

    try:
        data = json.loads(payload_text)
    except Exception as exc:
        raise ValueError(f"Invalid algebraic JSON input (rune pages are not supported with --algebraic): {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Algebraic JSON payload must be an object with 'num_vars' and 'equations'")
    num_vars = data.get("num_vars")
    equations = data.get("equations")
    normalized = _coerce_equations(equations, num_vars)  # type: ignore[arg-type]
    norm_dicts = [
        {"terms": [[coef, list(exp)] for exp, coef in sorted(poly.items(), key=lambda kv: _grevlex_desc_key(kv[0]))]}
        for poly in normalized
    ]
    return int(num_vars), norm_dicts


def _gen_exponents_of_degree(num_vars: int, degree: int) -> List[Tuple[int, ...]]:
    """Generate all exponent tuples of exact total degree `degree` in descending grevlex."""
    if degree == 0:
        return [(0,) * num_vars]
    out: List[Tuple[int, ...]] = []

    def _rec(idx: int, rem: int, cur: List[int]) -> None:
        if idx == num_vars - 1:
            cur.append(rem)
            out.append(tuple(cur))
            cur.pop()
            return
        for val in range(rem, -1, -1):
            cur.append(val)
            _rec(idx + 1, rem - val, cur)
            cur.pop()

    _rec(0, degree, [])
    out.sort(key=_grevlex_desc_key)
    return out


def _build_macaulay_internal(
    equations: Sequence[Dict[str, Any]],
    num_vars: int,
    target_degree: int,
    max_monomials: int = 256,
    cancel_event: Optional[Any] = None,
    deadline: Optional[float] = None,
) -> Tuple[List[List[int]], List[Tuple[int, ...]], bool]:
    eff_deg = min(max(1, int(target_degree)), HARD_MAX_DEGREE)
    eff_cap = min(max(1, int(max_monomials)), HARD_MAX_MONOMIALS)
    polys = _coerce_equations(equations, num_vars)

    monomial_set: set[Tuple[int, ...]] = set()
    shift_polys: List[Dict[Tuple[int, ...], int]] = []
    capped = False
    iters = 0

    for poly in polys:
        for exp in poly:
            monomial_set.add(exp)

    if len(monomial_set) > eff_cap:
        capped = True
        basis = sorted(monomial_set, key=_grevlex_desc_key)[:eff_cap]
        col_by_exp = {exp: idx for idx, exp in enumerate(basis)}
        rows: List[List[int]] = []
        for poly in polys:
            row = [0] * len(basis)
            for exp, coef in poly.items():
                col = col_by_exp.get(exp)
                if col is not None:
                    row[col] = coef % M
            if any(row):
                rows.append(row)
        return rows, basis, capped

    # Generate Macaulay shifts x^alpha * f_i by increasing multiplier degree
    max_mult_deg = max(0, eff_deg)
    for mdeg in range(0, max_mult_deg + 1):
        mults = _gen_exponents_of_degree(num_vars, mdeg)
        for mult in mults:
            for poly in polys:
                iters += 1
                if (iters & 255) == 0:
                    if cancel_event is not None and cancel_event.is_set():
                        raise InterruptedError("Algebraic Macaulay construction cancelled")
                    if deadline is not None and time.monotonic() >= deadline:
                        raise TimeoutError("Algebraic Macaulay construction timed out")
                poly_deg = max(sum(e) for e in poly)
                if mdeg + poly_deg > eff_deg:
                    continue
                shifted = {_add_exp(mult, exp): coef for exp, coef in poly.items()}
                new_mons = [exp for exp in shifted if exp not in monomial_set]
                if len(monomial_set) + len(new_mons) > eff_cap:
                    capped = True
                    break
                monomial_set.update(new_mons)
                shift_polys.append(shifted)
            if capped:
                break
        if capped:
            break

    basis = sorted(monomial_set, key=_grevlex_desc_key)
    col_by_exp = {exp: idx for idx, exp in enumerate(basis)}
    n_cols = len(basis)
    rows = []
    for sp in shift_polys:
        row = [0] * n_cols
        for exp, coef in sp.items():
            row[col_by_exp[exp]] = coef % M
        if any(row):
            rows.append(row)
    return rows, basis, capped


def build_macaulay_matrix_f29(
    equations: Sequence[Dict[str, Any]],
    num_vars: int,
    target_degree: int,
    max_monomials: int = 256,
) -> Tuple[List[List[int]], List[Tuple[int, ...]]]:
    """
    Build Macaulay matrix M_D over GF(29) in descending grevlex column order.
    Returns (matrix_mod29, monomial_basis).
    """
    matrix, basis, _ = _build_macaulay_internal(equations, num_vars, target_degree, max_monomials)
    return matrix, basis


def export_ideal_sage(equations: Sequence[Dict[str, Any]], num_vars: int) -> str:
    """Export polynomial ideal over GF(29) as a SageMath degrevlex script snippet."""
    polys = _coerce_equations(equations, num_vars)
    vnames = ", ".join(f"x{i}" for i in range(num_vars))
    poly_strs: List[str] = []
    for poly in polys:
        parts: List[str] = []
        for exp, coef in sorted(poly.items(), key=lambda kv: _grevlex_desc_key(kv[0])):
            factors: List[str] = []
            for idx, power in enumerate(exp):
                if power == 1:
                    factors.append(f"x{idx}")
                elif power > 1:
                    factors.append(f"x{idx}^{power}")
            mon_str = "*".join(factors)
            if not mon_str:
                parts.append(str(coef))
            elif coef == 1:
                parts.append(mon_str)
            else:
                parts.append(f"{coef}*{mon_str}")
        poly_strs.append(" + ".join(parts) if parts else "0")
    return (
        f"R.<{vnames}> = PolynomialRing(GF(29), order='degrevlex')\n"
        f"I = R.ideal([{', '.join(poly_strs)}])"
    )


def solve_xl_f29(
    equations: Sequence[Dict[str, Any]],
    num_vars: int,
    max_degree: int = 2,
    max_monomials: int = 256,
    timeout: float = 10.0,
    cancel_event: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Bounded Macaulay/XL linearization solver over GF(29).
    Enforces hard ceilings (degree <= 4, monomials <= 1024, timeout <= 60s).
    """
    eff_deg = min(max(1, int(max_degree)), HARD_MAX_DEGREE)
    eff_mon = min(max(1, int(max_monomials)), HARD_MAX_MONOMIALS)
    eff_timeout = min(max(0.001, float(timeout)), HARD_MAX_TIMEOUT)
    deadline = time.monotonic() + eff_timeout
    sage_str = export_ideal_sage(equations, num_vars)

    try:
        matrix_mod29, basis, capped = _build_macaulay_internal(
            equations,
            num_vars,
            eff_deg,
            max_monomials=eff_mon,
            cancel_event=cancel_event,
            deadline=deadline,
        )
        rref_rows, rank = f29_rref(matrix_mod29, cancel_event=cancel_event, deadline=deadline)
    except InterruptedError:
        return {
            "status": "cancelled",
            "rank": 0,
            "monomials": 0,
            "univariate_polys": {},
            "sage_export": sage_str,
        }
    except TimeoutError:
        return {
            "status": "timed_out",
            "rank": 0,
            "monomials": 0,
            "univariate_polys": {},
            "sage_export": sage_str,
        }

    univariate_polys: Dict[int, List[int]] = {}
    for row in rref_rows:
        nz = [(col, coef) for col, coef in enumerate(row) if coef % M != 0]
        if not nz:
            continue
        active_vars: set[int] = set()
        const_only = True
        for col, _ in nz:
            exp = basis[col]
            for v_idx, pwr in enumerate(exp):
                if pwr > 0:
                    active_vars.add(v_idx)
                    const_only = False
        if const_only or len(active_vars) != 1:
            continue
        var_idx = next(iter(active_vars))
        max_pwr = max(basis[col][var_idx] for col, _ in nz)
        coeffs = [0] * (max_pwr + 1)
        for col, coef in nz:
            coeffs[basis[col][var_idx]] = coef % M
        prev = univariate_polys.get(var_idx)
        if prev is None or len(coeffs) < len(prev):
            univariate_polys[var_idx] = coeffs

    return {
        "status": "capped" if capped else "completed",
        "rank": int(rank),
        "monomials": len(basis),
        "univariate_polys": univariate_polys,
        "sage_export": sage_str,
    }
