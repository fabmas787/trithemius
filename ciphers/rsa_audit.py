"""
Bounded Classical RSA / OpenPGP Key Audit Engine.

Pure ciphers/ module (zero imports from agents/ or workstation/).
Supports OpenPGP ASCII-armored public keys (lazy ciphers.zimmermann.parse_keys),
JSON key lists, and inline N=...,e=... inputs.
Multi-precision RSA integers are serialized as 0x-prefixed hex strings.
Opt-in diagnostic solver invoked only via `/crack --rsa-audit`.
"""

from __future__ import annotations

import json
import math
import os
import random
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

HARD_MAX_STEPS = 500_000
HARD_MAX_KEYS = 2048
HARD_MAX_MODULUS_BITS = 16384
HARD_MAX_TIMEOUT = 60.0
HARD_MAX_INPUT_BYTES = 4 * 1024 * 1024

_INLINE_NE_RE = re.compile(
    r"^\s*N\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*[,\s]\s*e\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*$",
    re.IGNORECASE,
)


def _to_hex(val: int) -> str:
    return hex(int(val))


def _parse_int(val: Any, name: str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be an integer or hex string, got bool")
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            raise ValueError(f"Empty {name} value")
        return int(s, 0)
    raise ValueError(f"Invalid {name} value: {val!r}")


def _validate_key_entry(n: int, e: int, label: str = "") -> Dict[str, Any]:
    if n < 6:
        raise ValueError(f"RSA modulus N must be >= 6, got {n}")
    if n.bit_length() > HARD_MAX_MODULUS_BITS:
        raise ValueError(
            f"RSA modulus exceeds {HARD_MAX_MODULUS_BITS}-bit limit ({n.bit_length()} bits)"
        )
    if e < 2:
        raise ValueError(f"RSA exponent e must be >= 2, got {e}")
    return {"n": n, "e": e, "label": label or _to_hex(n)[:18]}


def parse_rsa_audit_input(raw_input: str) -> List[Dict[str, Any]]:
    """
    Parse RSA audit target:
    1) OpenPGP ASCII-armored block (or file containing one)
    2) Inline N=<int/hex>,e=<int/hex>
    3) JSON file or string {"keys": [{"n": ..., "e": ...}]}
    """
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("Empty RSA audit input")
    stripped = raw_input.strip()

    m_inline = _INLINE_NE_RE.match(stripped)
    if m_inline:
        n_val = _parse_int(m_inline.group(1), "N")
        e_val = _parse_int(m_inline.group(2), "e")
        return [_validate_key_entry(n_val, e_val, label="inline")]

    text_payload = stripped
    if "-----BEGIN PGP" not in stripped and not stripped.startswith("{"):
        if not os.path.isfile(stripped):
            raise ValueError(
                "RSA audit input must be inline 'N=...,e=...', OpenPGP block, or JSON/PGP file <= 4 MB; "
                f"target not found: {stripped!r}"
            )
        fsize = os.path.getsize(stripped)
        if fsize > HARD_MAX_INPUT_BYTES:
            raise ValueError(f"RSA input file exceeds {HARD_MAX_INPUT_BYTES} byte limit ({fsize} bytes)")
        with open(stripped, "r", encoding="utf-8", errors="ignore") as fp:
            text_payload = fp.read().strip()

    if "-----BEGIN PGP" in text_payload:
        from ciphers.zimmermann import parse_keys

        parsed, err = parse_keys(text_payload)
        if err:
            raise ValueError(f"OpenPGP parse error: {err}")
        out_pgp: List[Dict[str, Any]] = []
        for fp_key, info in parsed.items():
            n_v = info.get("n")
            e_v = info.get("e")
            if isinstance(n_v, int) and isinstance(e_v, int):
                out_pgp.append(_validate_key_entry(n_v, e_v, label=fp_key))
        if not out_pgp:
            raise ValueError("No RSA keys found in OpenPGP block")
        if len(out_pgp) > HARD_MAX_KEYS:
            raise ValueError(f"Key count {len(out_pgp)} exceeds HARD_MAX_KEYS={HARD_MAX_KEYS}")
        return out_pgp

    try:
        obj = json.loads(text_payload)
    except Exception as exc:
        raise ValueError(f"Invalid RSA audit JSON input: {exc}") from exc
    if not isinstance(obj, dict) or not isinstance(obj.get("keys"), list) or not obj["keys"]:
        raise ValueError("RSA JSON must be an object with non-empty 'keys' list")
    raw_keys = obj["keys"]
    if len(raw_keys) > HARD_MAX_KEYS:
        raise ValueError(f"Key count {len(raw_keys)} exceeds HARD_MAX_KEYS={HARD_MAX_KEYS}")

    out: List[Dict[str, Any]] = []
    for idx, entry in enumerate(raw_keys):
        if not isinstance(entry, dict) or "n" not in entry or "e" not in entry:
            raise ValueError(f"Key entry {idx} must have 'n' and 'e'")
        out.append(
            _validate_key_entry(
                _parse_int(entry["n"], f"keys[{idx}].n"),
                _parse_int(entry["e"], f"keys[{idx}].e"),
                label=str(entry.get("label") or f"key_{idx}"),
            )
        )
    return out


def wiener_attack(e: int, n: int) -> Optional[Tuple[int, int, int]]:
    """
    Continued-fraction Wiener attack for small private exponent d < N^(1/4)/3.
    Returns (d, p, q) with p <= q, or None.
    """
    if e <= 1 or n <= 6:
        return None
    a_num, a_den = e, n
    h0, h1 = 0, 1
    k0, k1 = 1, 0
    while a_den != 0:
        q_cf, r_cf = divmod(a_num, a_den)
        h2 = q_cf * h1 + h0
        k2 = q_cf * k1 + k0
        h0, h1 = h1, h2
        k0, k1 = k1, k2
        a_num, a_den = a_den, r_cf

        k, d = h1, k1
        if k <= 0 or d <= 1:
            continue
        ed_minus_1 = e * d - 1
        if ed_minus_1 % k != 0:
            continue
        phi = ed_minus_1 // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        root = math.isqrt(disc)
        if root * root != disc or (s + root) % 2 != 0:
            continue
        p = (s - root) // 2
        q = (s + root) // 2
        if p > 1 and q > 1 and p * q == n:
            return (d, min(p, q), max(p, q))
    return None


def fermat_factor(
    n: int,
    max_steps: int = 50_000,
    cancel_event: Optional[Any] = None,
    deadline: Optional[float] = None,
) -> Optional[Tuple[int, int]]:
    """Bounded Fermat factorization for close prime factors p, q."""
    if n < 4:
        return None
    if n % 2 == 0:
        return (2, n // 2)
    a = math.isqrt(n)
    if a * a == n:
        return (a, a)
    a += 1
    eff_steps = min(max(1, int(max_steps)), HARD_MAX_STEPS)
    for step in range(eff_steps):
        if (step & 255) == 0:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("RSA audit cancelled")
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("RSA audit timed out")
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if 1 < p < n:
                return (min(p, q), max(p, q))
        a += 1
    return None


def pollard_rho_brent(
    n: int,
    max_steps: int = 50_000,
    seed: int = 3301,
    cancel_event: Optional[Any] = None,
    deadline: Optional[float] = None,
) -> Optional[Tuple[int, int]]:
    """Bounded Brent variant of Pollard's rho factorization using isolated PRNG."""
    if n < 4:
        return None
    for sp in (2, 3, 5, 7, 11, 13, 17, 19):
        if n % sp == 0:
            return (sp, n // sp) if n > sp else None

    eff_steps = min(max(1, int(max_steps)), HARD_MAX_STEPS)
    rng = random.Random(seed)
    steps_taken = 0

    for _attempt in range(8):
        if steps_taken >= eff_steps:
            break
        y = rng.randrange(1, n)
        c = rng.randrange(1, n)
        m_blk = 64
        g, r, q = 1, 1, 1
        x = y
        ys = y
        while g == 1 and steps_taken < eff_steps:
            x = y
            for _ in range(r):
                if steps_taken >= eff_steps:
                    break
                if (steps_taken & 255) == 0:
                    if cancel_event is not None and cancel_event.is_set():
                        raise InterruptedError("RSA audit cancelled")
                    if deadline is not None and time.monotonic() >= deadline:
                        raise TimeoutError("RSA audit timed out")
                y = (y * y + c) % n
                steps_taken += 1
            k = 0
            while k < r and g == 1 and steps_taken < eff_steps:
                ys = y
                lim = min(m_blk, r - k)
                for _ in range(lim):
                    if steps_taken >= eff_steps:
                        break
                    if (steps_taken & 255) == 0:
                        if cancel_event is not None and cancel_event.is_set():
                            raise InterruptedError("RSA audit cancelled")
                        if deadline is not None and time.monotonic() >= deadline:
                            raise TimeoutError("RSA audit timed out")
                    y = (y * y + c) % n
                    q = (q * abs(x - y)) % n
                    steps_taken += 1
                g = math.gcd(q, n)
                k += lim
            r <<= 1
        if g == n:
            while steps_taken < eff_steps:
                if (steps_taken & 255) == 0:
                    if cancel_event is not None and cancel_event.is_set():
                        raise InterruptedError("RSA audit cancelled")
                    if deadline is not None and time.monotonic() >= deadline:
                        raise TimeoutError("RSA audit timed out")
                ys = (ys * ys + c) % n
                steps_taken += 1
                g = math.gcd(abs(x - ys), n)
                if g > 1:
                    break
        if 1 < g < n:
            other = n // g
            return (min(g, other), max(g, other))
    return None


def pollard_p_minus_1(
    n: int,
    B1: int = 50_000,
    max_steps: int = 50_000,
    cancel_event: Optional[Any] = None,
    deadline: Optional[float] = None,
) -> Optional[Tuple[int, int]]:
    """Bounded Pollard p-1 smooth-group factorization."""
    if n < 4:
        return None
    if n % 2 == 0:
        return (2, n // 2)
    eff_B1 = min(max(2, int(B1)), max(2, int(max_steps)), 50_000)

    is_prime = bytearray(b"\x01") * (eff_B1 + 1)
    is_prime[0:2] = b"\x00\x00"
    limit = math.isqrt(eff_B1)
    for p in range(2, limit + 1):
        if is_prime[p]:
            start = p * p
            is_prime[start : eff_B1 + 1 : p] = b"\x00" * ((eff_B1 - start) // p + 1)

    a = 2
    step_cnt = 0
    for p in range(2, eff_B1 + 1):
        if not is_prime[p]:
            continue
        if (step_cnt & 255) == 0:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("RSA audit cancelled")
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("RSA audit timed out")
        pk = p
        while pk * p <= eff_B1:
            pk *= p
        a = pow(a, pk, n)
        step_cnt += 1
        if (step_cnt & 63) == 0:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return (min(g, n // g), max(g, n // g))
            if g == n:
                return None
    g = math.gcd(a - 1, n)
    if 1 < g < n:
        return (min(g, n // g), max(g, n // g))
    return None


def batch_gcd(
    moduli: Sequence[int],
    cancel_event: Optional[Any] = None,
    deadline: Optional[float] = None,
) -> Dict[int, int]:
    """
    Bernstein product-tree / remainder-tree Batch GCD over moduli.
    Rejects len(moduli) > HARD_MAX_KEYS. Returns {n: g} for nontrivial 1 < g < n.
    """
    if len(moduli) > HARD_MAX_KEYS:
        raise ValueError(f"batch_gcd modulus count {len(moduli)} exceeds HARD_MAX_KEYS={HARD_MAX_KEYS}")
    mods = [int(m) for m in moduli]
    if len(mods) < 2:
        return {}

    tree: List[List[int]] = [mods]
    cur = mods
    while len(cur) > 1:
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Batch GCD cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Batch GCD timed out")
        nxt = [
            cur[i] * cur[i + 1] if i + 1 < len(cur) else cur[i]
            for i in range(0, len(cur), 2)
        ]
        tree.append(nxt)
        cur = nxt

    rem = tree[-1]
    for level_idx in range(len(tree) - 2, -1, -1):
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Batch GCD cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Batch GCD timed out")
        nodes = tree[level_idx]
        nxt_rem: List[int] = []
        for idx, node_val in enumerate(nodes):
            parent_rem = rem[idx // 2]
            nxt_rem.append(parent_rem % (node_val * node_val))
        rem = nxt_rem

    out: Dict[int, int] = {}
    for m, r_val in zip(mods, rem):
        if m <= 1:
            continue
        g = math.gcd(m, r_val // m)
        if 1 < g < m:
            out[m] = g
    return out


def audit_rsa_keys(
    keys: Sequence[Dict[str, Any]],
    max_steps: int = 50_000,
    timeout: float = 10.0,
    seed: int = 3301,
    cancel_event: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Run bounded classical RSA/PGP vulnerability checks.
    All multi-precision ints (n, p, q, d) are returned as 0x-prefixed hex strings.
    """
    if len(keys) > HARD_MAX_KEYS:
        raise ValueError(f"Key count {len(keys)} exceeds HARD_MAX_KEYS={HARD_MAX_KEYS}")
    eff_steps = min(max(1, int(max_steps)), HARD_MAX_STEPS)
    eff_timeout = min(max(0.001, float(timeout)), HARD_MAX_TIMEOUT)
    deadline = time.monotonic() + eff_timeout

    norm_keys = [
        _validate_key_entry(_parse_int(k["n"], "n"), _parse_int(k["e"], "e"), label=str(k.get("label") or ""))
        for k in keys
    ]
    findings: List[Dict[str, Any]] = []
    batch_factors_hex: Dict[str, str] = {}
    steps_used = 0
    any_capped = False

    try:
        bgcd = batch_gcd([k["n"] for k in norm_keys], cancel_event=cancel_event, deadline=deadline)
        for mod_val, g_val in bgcd.items():
            batch_factors_hex[_to_hex(mod_val)] = _to_hex(g_val)

        for idx, k in enumerate(norm_keys):
            n = k["n"]
            e = k["e"]
            lbl = k["label"]
            if n in bgcd:
                g = bgcd[n]
                q = n // g
                findings.append({
                    "label": lbl,
                    "attack": "batch_gcd",
                    "n": _to_hex(n),
                    "e": _to_hex(e),
                    "p": _to_hex(min(g, q)),
                    "q": _to_hex(max(g, q)),
                })
                continue

            w_hit = wiener_attack(e, n)
            steps_used += 1
            if w_hit is not None:
                d_w, p_w, q_w = w_hit
                findings.append({
                    "label": lbl,
                    "attack": "wiener",
                    "n": _to_hex(n),
                    "e": _to_hex(e),
                    "d": _to_hex(d_w),
                    "p": _to_hex(p_w),
                    "q": _to_hex(q_w),
                })
                continue

            f_hit = fermat_factor(n, max_steps=eff_steps, cancel_event=cancel_event, deadline=deadline)
            steps_used += eff_steps if f_hit is None else 1
            if f_hit is not None:
                findings.append({
                    "label": lbl,
                    "attack": "fermat",
                    "n": _to_hex(n),
                    "e": _to_hex(e),
                    "p": _to_hex(f_hit[0]),
                    "q": _to_hex(f_hit[1]),
                })
                continue

            rho_hit = pollard_rho_brent(
                n, max_steps=eff_steps, seed=seed + idx, cancel_event=cancel_event, deadline=deadline
            )
            steps_used += eff_steps if rho_hit is None else 1
            if rho_hit is not None:
                findings.append({
                    "label": lbl,
                    "attack": "pollard_rho_brent",
                    "n": _to_hex(n),
                    "e": _to_hex(e),
                    "p": _to_hex(rho_hit[0]),
                    "q": _to_hex(rho_hit[1]),
                })
                continue

            pm1_hit = pollard_p_minus_1(
                n, B1=eff_steps, max_steps=eff_steps, cancel_event=cancel_event, deadline=deadline
            )
            steps_used += min(eff_steps, 50_000) if pm1_hit is None else 1
            if pm1_hit is not None:
                findings.append({
                    "label": lbl,
                    "attack": "pollard_p_minus_1",
                    "n": _to_hex(n),
                    "e": _to_hex(e),
                    "p": _to_hex(pm1_hit[0]),
                    "q": _to_hex(pm1_hit[1]),
                })
            else:
                any_capped = True

        status = "capped" if any_capped else "completed"
    except InterruptedError:
        status = "cancelled"
    except TimeoutError:
        status = "timed_out"

    return {
        "status": status,
        "keys_audited": len(norm_keys),
        "findings": findings,
        "batch_gcd_factors": batch_factors_hex,
        "steps_used": steps_used,
    }
