#!/usr/bin/env python3
"""
Plant-and-Recover Empirical Detector Power Calibration Harness (P2).

Generates synthetic Z_29 ciphertexts using isolated random.Random(seed) instances,
evaluates recovery power across both Rust-accelerated and pure-Python (TRITHEMIUS_NO_RUST=1)
execution paths, and records calibrated detector_power entries via agents.evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agents.evidence import record_plant_and_recover_report
from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.hill29 import f29_matrix_det_inv, sweep_hill_ciphertext_only
from ciphers.solved_pages import SOLVED_PAGES_REGISTRY, solve_page
from ciphers.solvers_ext import sweep_autokey_z29
from ciphers.spectral_sbox import sweep_nonlinear_z29
from ciphers.taxonomy import clean_runes_to_indices, solve_periodic_bigram_exact, sweep_affine_mod29
from ciphers.unicity import classify_unicity

M = 29

_CALIBRATION_CORPUS_RUNES: Optional[List[int]] = None


def _get_plaintext_pool() -> List[int]:
    global _CALIBRATION_CORPUS_RUNES
    if _CALIBRATION_CORPUS_RUNES is None:
        pool: List[int] = []
        for entry in SOLVED_PAGES_REGISTRY:
            try:
                solved = solve_page(entry.id)
                pt_runes = solved.get("decoded_runes") or ""
                if pt_runes:
                    pool.extend(clean_runes_to_indices(pt_runes))
            except Exception:
                pass
        if len(pool) < 512:
            fallback = (
                "AN INSTRUCTION COMMAND YOUR OWN SELF WE SEEK TO ENLIGHTEN THE WORLD "
                "WITH WISDOM TRUTH AND LIGHT OF REASON OBSERVE EVERYTHING FROM NINE POINTS"
            )
            while len(pool) < 1024:
                pool.extend(clean_runes_to_indices(latin_to_rune(fallback)))
        _CALIBRATION_CORPUS_RUNES = pool
    return _CALIBRATION_CORPUS_RUNES


def _sample_plaintext(length: int, rng: random.Random) -> List[int]:
    pool = _get_plaintext_pool()
    if len(pool) <= length:
        reps = (length // len(pool)) + 1
        return (pool * reps)[:length]
    start = rng.randrange(0, len(pool) - length)
    return pool[start : start + length]


def _plant_and_test_trial(family: str, length: int, rng: random.Random) -> bool:
    pt = _sample_plaintext(length, rng)
    fam = family.strip().lower()

    if fam == "vigenere_periodic":
        period = 5
        key = [rng.randrange(1, M) for _ in range(period)]
        ct = [(pt[i] + key[i % period]) % M for i in range(length)]
        rec_key, _ = solve_periodic_bigram_exact(ct, period)
        dec = [(ct[i] - rec_key[i % period]) % M for i in range(length)]
        match_ratio = sum(1 for a, b in zip(pt, dec) if a == b) / max(1, length)
        return match_ratio >= 0.90

    if fam == "affine_z29":
        a = rng.randrange(1, M)
        b = rng.randrange(0, M)
        ct = [(a * x + b) % M for x in pt]
        hits = sweep_affine_mod29(ct)
        if not hits:
            return False
        dec = clean_runes_to_indices(hits[0]["plaintext_runes"])
        return dec == pt

    if fam == "autokey":
        primer_len = 4
        primer = [rng.randrange(1, M) for _ in range(primer_len)]
        key_str = "".join(
            [ch for i in primer for ch in [next(k for k, v in INDEX_BY_RUNE.items() if v == i)]]
        )
        ks = primer + pt[:-primer_len]
        ct = [(pt[i] + ks[i]) % M for i in range(length)]
        res = sweep_autokey_z29(ct, [key_str], lambda seq: 0.0, modes=("sub",))
        if not res:
            return False
        dec = res[0].get("dec_indices", [])
        return sum(1 for a, b in zip(pt, dec) if a == b) / max(1, length) >= 0.90

    if fam == "hill":
        dim = 2
        usable = length - (length % dim)
        pt_h = pt[:usable]
        while True:
            mat = [[rng.randrange(0, M), rng.randrange(0, M)], [rng.randrange(0, M), rng.randrange(0, M)]]
            det, _ = f29_matrix_det_inv(mat)
            if det != 0:
                break
        ct_h: List[int] = []
        for idx in range(0, usable, dim):
            x0, x1 = pt_h[idx], pt_h[idx + 1]
            ct_h.append((mat[0][0] * x0 + mat[0][1] * x1) % M)
            ct_h.append((mat[1][0] * x0 + mat[1][1] * x1) % M)
        res = sweep_hill_ciphertext_only(ct_h, dim=dim, top_rows=24, top_k=3)
        for cand in res.get("candidates", []):
            dec = cand.get("dec_indices", [])
            if sum(1 for a, b in zip(pt_h, dec) if a == b) / max(1, usable) >= 0.85:
                return True
        return False

    if fam == "sbox_affine_inv":
        a = rng.randrange(1, M)
        b = rng.randrange(0, M)
        ct = [(a * (0 if x == 0 else pow(x, M - 2, M)) + b) % M for x in pt]
        res = sweep_nonlinear_z29(ct, top_k=3)
        for cand in res.get("candidates", []):
            if cand.get("dec_indices") == pt:
                return True
        return False

    raise ValueError(f"Unsupported calibration family: {family!r}")


def _family_params(family: str) -> Dict[str, Any]:
    fam = family.strip().lower()
    if fam == "vigenere_periodic":
        return {"period": 5}
    if fam == "autokey":
        return {"primer_len": 4}
    if fam == "hill":
        return {"dim": 2, "affine": False}
    return {}


def calibrate_power(
    families: Sequence[str] = ("vigenere_periodic", "affine_z29"),
    lengths: Sequence[int] = (200, 400),
    trials: int = 50,
    seed: int = 3301,
    db_path: Optional[str] = None,
    backends: Sequence[str] = ("rust", "no_rust"),
) -> List[Dict[str, Any]]:
    """Run deterministic Plant-and-Recover calibration and persist reports to evidence ledger."""
    reports: List[Dict[str, Any]] = []
    prev_no_rust = os.environ.get("TRITHEMIUS_NO_RUST")

    try:
        for backend in backends:
            if backend == "no_rust":
                os.environ["TRITHEMIUS_NO_RUST"] = "1"
            else:
                os.environ.pop("TRITHEMIUS_NO_RUST", None)

            for f_idx, fam in enumerate(families):
                params = _family_params(fam)
                for l_idx, length in enumerate(lengths):
                    trial_seed = int(seed) + f_idx * 1009 + l_idx * 101
                    rng = random.Random(trial_seed)
                    successes = 0
                    for _ in range(int(trials)):
                        if _plant_and_test_trial(fam, int(length), rng):
                            successes += 1
                    power = round(successes / max(1, int(trials)), 4)
                    uni = classify_unicity(fam, int(length), **params)
                    report = {
                        "detector_id": f"{fam}_{backend}",
                        "family": fam,
                        "n_symbols": int(length),
                        "power": power,
                        "trials": int(trials),
                        "interrupter_mode": "NONE",
                        "params": params,
                        "unicity_status": str(uni["status"]),
                        "notes": f"seed={trial_seed};backend={backend}",
                    }
                    record_plant_and_recover_report(report, db_path=db_path)
                    reports.append(report)
    finally:
        if prev_no_rust is None:
            os.environ.pop("TRITHEMIUS_NO_RUST", None)
        else:
            os.environ["TRITHEMIUS_NO_RUST"] = prev_no_rust

    return reports


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Calibrate empirical cipher detector power (Plant-and-Recover).")
    parser.add_argument(
        "--families",
        type=str,
        default="vigenere_periodic,affine_z29",
        help="Comma-separated cipher families (default: vigenere_periodic,affine_z29)",
    )
    parser.add_argument(
        "--lengths",
        type=str,
        default="200,400",
        help="Comma-separated sample lengths in runes (default: 200,400)",
    )
    parser.add_argument("--trials", type=int, default=50, help="Synthetic trials per cell (default: 50)")
    parser.add_argument("--seed", type=int, default=3301, help="Deterministic PRNG seed (default: 3301)")
    parser.add_argument("--db-path", type=str, default=None, help="Optional override SQLite ledger path")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    args = parser.parse_args(argv)

    families = [f.strip() for f in args.families.split(",") if f.strip()]
    lengths = [int(x.strip()) for x in args.lengths.split(",") if x.strip()]
    reports = calibrate_power(
        families=families,
        lengths=lengths,
        trials=args.trials,
        seed=args.seed,
        db_path=args.db_path,
    )
    if args.json:
        print(json.dumps({"reports": reports}, indent=2, sort_keys=True))
    else:
        for r in reports:
            print(
                f"{r['detector_id']:<28} N={r['n_symbols']:<4} trials={r['trials']:<3} "
                f"power={r['power']:.4f} unicity={r['unicity_status']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
