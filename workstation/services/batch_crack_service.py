"""Offline checkpointed /crack adaptive escalation and unattended batch runner.

Provides:
- Deterministic 4-tier signal-driven escalation (`plan_escalation_tiers`)
- Unsolved `corpus/page_XX_runes.md` discovery (`discover_unsolved_pages`)
- Solver & policy digesting (`compute_solver_digest`, `POLICY_VERSION`)
- Lock-free signal-safe cancellation (`_CompositeCancelEvent`)
- Isolated `spawn` worker execution with tier-streaming Queue IPC (`_worker_run_page`)
- Single-page adaptive crack (`run_adaptive_crack`)
- Unattended sequential batch runner (`BatchCrackRunner`) with two-stage deadlines,
  parent-only SQLite checkpointing, Benjamini-Hochberg FDR reconciliation, and
  atomic JSON/Markdown reporting.
"""

from __future__ import annotations

import glob
import hashlib
import inspect
import json
import multiprocessing
import os
import re
import signal
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from agents.experiment_journal import _atomic_write_text, resolve_input_metadata
from ciphers.agrippa import INDEX_BY_RUNE, to_wiki_reading
from ciphers.solved_pages import resolve_solved_chunk, resolve_solved_page

POLICY_VERSION = "v2"
DEFAULT_BATCH_TIMEOUT = 180.0
GRACE_SECONDS = 5.0
MIN_TIER2_BUDGET = 30.0
MIN_TIER3_BUDGET = 45.0

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_DEFAULT_CORPUS_DIR = _REPO_ROOT / "corpus"
_DEFAULT_REPORTS_DIR = _REPO_ROOT / "reports"
_PAGE_FILE_RE = re.compile(r"^page_(\d{2})_runes\.md$")


@dataclass
class TierSpec:
    """Deterministic escalation tier specification."""

    tier: int
    name: str
    kwargs: Dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    skipped: bool = False
    skip_reason: Optional[str] = None


@dataclass
class TierResult:
    """Tier execution payload streamed from worker to parent over Queue."""

    tier: int
    name: str
    promoted: bool = False
    best_candidate: Optional[Dict[str, Any]] = None
    top_candidates: List[Dict[str, Any]] = field(default_factory=list)
    triage: Optional[Dict[str, Any]] = None
    periods: Optional[List[Any]] = None
    escalation_entry: Dict[str, Any] = field(default_factory=dict)
    e_stream_state: Optional[Dict[str, Any]] = None
    pending_ledger_writes: Optional[Dict[str, Any]] = None
    elapsed_sec: float = 0.0
    cancelled: bool = False
    error: Optional[str] = None
    unicity_status: str = "IDENTIFIABLE"
    interrupter_mode: str = "NONE"


class _CompositeCancelEvent:
    """Lock-free composite cancel event combining multiprocessing.Event and a local flag."""

    def __init__(self, mp_event: Optional[Any] = None) -> None:
        self._mp_event = mp_event
        self._local_cancel = False

    def set_local(self) -> None:
        """Set local cancellation flag without acquiring locks (signal-handler safe)."""
        self._local_cancel = True

    def set(self) -> None:
        """Set both local and cross-process cancellation flags."""
        self._local_cancel = True
        if self._mp_event is not None:
            try:
                self._mp_event.set()
            except Exception:
                pass

    def is_set(self) -> bool:
        """Return True if either local signal flag or multiprocessing Event is set."""
        if self._local_cancel:
            return True
        if self._mp_event is not None:
            try:
                return bool(self._mp_event.is_set())
            except Exception:
                return False
        return False


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_runes_from_file(path: Path) -> str:
    """Extract rune text from a corpus page_XX_runes.md file."""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    rune_lines: List[str] = []
    in_section = False
    for line in lines:
        stripped = line.strip()
        if stripped.lower().startswith("## rune transcription"):
            in_section = True
            continue
        if in_section:
            if stripped.startswith("##") or (stripped.startswith("```") and rune_lines):
                break
            rune_lines.append(line)

    if rune_lines:
        extracted = "".join(rune_lines).strip()
        if any(c in INDEX_BY_RUNE for c in extracted):
            return extracted

    rune_only = [l for l in lines if any(c in INDEX_BY_RUNE for c in l)]
    if rune_only:
        return "".join(rune_only).strip()
    return "".join(lines).strip()


def _canonical_rune_sha256(payload: str) -> str:
    """Compute SHA-256 over the canonical Z_29 rune sequence in payload."""
    clean_runes = "".join(c for c in payload if c in INDEX_BY_RUNE) or payload.strip()
    return hashlib.sha256(clean_runes.encode("utf-8")).hexdigest()


def _annotate_wiki_readings(res: Dict[str, Any]) -> None:
    """Annotate candidate dictionaries with wiki orthography readings in place."""
    for cand in res.get("top_candidates") or []:
        if isinstance(cand, dict) and cand.get("plaintext_latin") and not cand.get("plaintext_latin_wiki"):
            cand["plaintext_latin_wiki"] = to_wiki_reading(cand["plaintext_latin"])
    for key in ("winner", "best_candidate"):
        best = res.get(key)
        if isinstance(best, dict) and best.get("plaintext_latin") and not best.get("plaintext_latin_wiki"):
            best["plaintext_latin_wiki"] = to_wiki_reading(best["plaintext_latin"])


def _pick_best_candidate(res: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract the highest-ranked candidate from a solver result dict."""
    best = res.get("best_candidate") or res.get("winner")
    if isinstance(best, dict):
        return best
    top = res.get("top_candidates") or []
    if top and isinstance(top[0], dict):
        return top[0]
    return None


def _candidate_passes_promotion_gate(cand: Optional[Dict[str, Any]]) -> bool:
    """Check per-page anytime-valid promotion gate criteria."""
    if not isinstance(cand, dict):
        return False
    sig = cand.get("significance") or {}
    is_sig = bool(sig.get("is_statistically_significant", cand.get("is_significant", False)))
    if not is_sig:
        return False
    z_score = float(cand.get("z_score", sig.get("z_score", 0.0)) or 0.0)
    z_crit = float(cand.get("z_crit", sig.get("z_crit", 4.0)) or 4.0)
    if z_score < max(4.5, z_crit):
        return False
    aligned_word_ratio = float(cand.get("aligned_word_ratio", 0.0) or 0.0)
    glm_coherent = bool(cand.get("glm_coherent") or sig.get("glm_coherent"))
    return aligned_word_ratio >= 0.45 or glm_coherent


def compute_solver_digest(repo_root: Optional[Union[str, Path]] = None) -> str:
    """Hash solver source files, ledger.py, and compiled .dylib artifacts."""
    root = Path(repo_root).resolve() if repo_root is not None else _REPO_ROOT.resolve()
    patterns = (
        "ciphers/*.py",
        "ciphers/*.c",
        "ciphers/*.m",
        "ciphers/*.dylib",
        "ciphers/*.so",
        "*.dylib",
        "trithemius_rs/src/*.rs",
        "agents/ledger.py",
        "agents/evidence.py",
    )
    files: Set[Path] = set()
    for pat in patterns:
        for match in glob.glob(str(root / pat)):
            p = Path(match)
            if p.is_file():
                files.add(p.resolve())

    hasher = hashlib.sha256()
    for path in sorted(files, key=lambda p: p.relative_to(root).as_posix()):
        rel = path.relative_to(root).as_posix()
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
        hasher.update(b"\0")
    return hasher.hexdigest()


def _parse_pages_spec(pages_spec: Optional[Union[str, Sequence[int]]]) -> Optional[Set[int]]:
    """Parse a page filter specification like '17,18-20,56' into a set of ints."""
    if pages_spec is None:
        return None
    if isinstance(pages_spec, (list, tuple, set)):
        return {int(p) for p in pages_spec}
    raw = str(pages_spec).strip()
    if not raw:
        return None
    selected: Set[int] = set()
    for part in raw.split(","):
        tok = part.strip().lower()
        if not tok:
            continue
        tok = re.sub(r"^page[_\s-]*", "", tok)
        if "-" in tok:
            bounds = tok.split("-", 1)
            start = int(bounds[0].strip())
            end = int(bounds[1].strip())
            lo, hi = min(start, end), max(start, end)
            selected.update(range(lo, hi + 1))
        else:
            selected.add(int(tok))
    return selected


def discover_unsolved_pages(
    pages_spec: Optional[Union[str, Sequence[int]]] = None,
    corpus_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    """Enumerate unsolved corpus/page_XX_runes.md files filtered by pages_spec."""
    c_dir = Path(corpus_dir).resolve() if corpus_dir is not None else _DEFAULT_CORPUS_DIR.resolve()
    if not c_dir.is_dir():
        return []
    allowed = _parse_pages_spec(pages_spec)
    discovered: List[Dict[str, Any]] = []

    for entry in sorted(c_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        name = entry.name
        if name.startswith("harvest_") or "_duplicates" in entry.parts:
            continue
        m = _PAGE_FILE_RE.match(name)
        if not m:
            continue
        page_num = int(m.group(1))
        if allowed is not None and page_num not in allowed:
            continue
        if resolve_solved_chunk(page_num) is not None:
            continue
        discovered.append(
            {
                "page_num": page_num,
                "canonical_page": str(page_num),
                "filename": name,
                "path": str(entry.resolve()),
            }
        )
    discovered.sort(key=lambda item: item["page_num"])
    return discovered


def plan_escalation_tiers(
    triage: Optional[Dict[str, Any]],
    periods: Optional[Sequence[Any]],
    remaining_sec: Optional[float],
    config: Optional[Dict[str, Any]] = None,
) -> List[TierSpec]:
    """Build deterministic Tier 0-3 escalation plan from triage and period signals."""
    cfg = config or {}
    seed = cfg.get("seed", 3301)
    if seed is None:
        seed = 3301
    use_metal = bool(cfg.get("use_metal", True))
    use_ane = bool(cfg.get("use_ane", True))
    top_k = int(cfg.get("top_k", 5))
    mc_mode = str(cfg.get("mc_mode", "besag_clifford"))
    min_t2 = float(cfg.get("min_tier2_budget", MIN_TIER2_BUDGET))
    min_t3 = float(cfg.get("min_tier3_budget", MIN_TIER3_BUDGET))

    base_runtime = {
        "top_k": top_k,
        "use_metal": use_metal,
        "use_ane": use_ane,
        "mc_mode": mc_mode,
        "use_glm": True,
        "use_donation_fdr": True,
        "seed": int(seed),
    }

    triage_d = triage or {}
    n = int(triage_d.get("rune_count", 0) or 0)
    doubles_ratio = float(triage_d.get("doubles_elevation_ratio", 1.0) or 1.0)
    has_fehu = bool(triage_d.get("fehu_count", 0) or triage_d.get("fehu_positions"))
    classification = str(triage_d.get("classification", "") or "")
    kappa = float(triage_d.get("normalized_kappa", 0.0) or 0.0)
    bigram_ic = float(triage_d.get("bigram_ic", 0.0) or 0.0)

    strong_period = False
    if periods:
        top_p = periods[0]
        if isinstance(top_p, (list, tuple)) and len(top_p) >= 2:
            p_len = int(top_p[0])
            p_score = float(top_p[1])
            p_meta = top_p[2] if len(top_p) >= 3 and isinstance(top_p[2], dict) else {}
            col_ioc = float(p_meta.get("col_ioc", 0.0) or 0.0)
            if p_len >= 2 and (p_score >= 0.50 or col_ioc >= 0.042):
                strong_period = True

    tiers: List[TierSpec] = [
        TierSpec(
            tier=0,
            name="baseline_triage",
            kwargs={**base_runtime, "skip_baseline": False},
            reason="default baseline cascade with triage, Donation e-LOND, and GLM",
        )
    ]

    # Tier 1: Signal-Gated Specialization (Delta Only)
    t1_kwargs: Dict[str, Any] = {**base_runtime, "skip_baseline": True}
    t1_signals: List[str] = []

    if doubles_ratio < 0.45 and has_fehu and n >= 40:
        t1_kwargs["f_skip"] = True
        t1_signals.append("doublet_suppressed->f_skip")
    if classification == "PERIODIC_POLYALPHABETIC" or strong_period:
        t1_kwargs["include_rotations"] = True
        t1_kwargs["anti_repeat"] = True
        t1_signals.append("periodic->rotations+anti_repeat")
    if classification == "TRANSPOSITION_LAYER" or (kappa >= 1.55 and bigram_ic > 0.0 and bigram_ic < 0.0035):
        t1_kwargs["route_2d"] = True
        t1_signals.append("transposition->route_2d")
    if classification == "APERIODIC_OR_STREAM" or (0.0 < kappa < 1.14):
        t1_kwargs["sbox"] = True
        t1_kwargs["hill_dim"] = 2
        t1_signals.append("aperiodic->sbox+hill2")

    if t1_signals:
        tiers.append(
            TierSpec(
                tier=1,
                name="signal_specialization",
                kwargs=t1_kwargs,
                reason="; ".join(t1_signals),
            )
        )
    else:
        tiers.append(
            TierSpec(
                tier=1,
                name="signal_specialization",
                kwargs=t1_kwargs,
                reason="no triage predicate fired",
                skipped=True,
                skip_reason="skipped_no_signal",
            )
        )

    # Tier 2: Combinatorial Expansion (Delta Only)
    t2_kwargs: Dict[str, Any] = {
        **base_runtime,
        "skip_baseline": True,
        "compound": True,
        "f_skip": True,
        "include_rotations": True,
        "extended_dict": n >= 60,
    }
    if remaining_sec is not None and remaining_sec < min_t2:
        tiers.append(
            TierSpec(
                tier=2,
                name="combinatorial_expansion",
                kwargs=t2_kwargs,
                reason=f"remaining_sec={remaining_sec:.1f}s < min_tier2_budget={min_t2:.1f}s",
                skipped=True,
                skip_reason="insufficient_budget",
            )
        )
    else:
        tiers.append(
            TierSpec(
                tier=2,
                name="combinatorial_expansion",
                kwargs=t2_kwargs,
                reason="compound + f_skip + rotations" + (" + extended_dict" if n >= 60 else ""),
            )
        )

    # Tier 3: Deep Exhaustive & Randomized (Delta Only)
    t3_kwargs: Dict[str, Any] = {
        **base_runtime,
        "skip_baseline": True,
        "deep": True,
        "hill_dim": 3,
        "randomize": True,
    }
    if remaining_sec is not None and remaining_sec < min_t3:
        tiers.append(
            TierSpec(
                tier=3,
                name="deep_exhaustive",
                kwargs=t3_kwargs,
                reason=f"remaining_sec={remaining_sec:.1f}s < min_tier3_budget={min_t3:.1f}s",
                skipped=True,
                skip_reason="insufficient_budget",
            )
        )
    else:
        tiers.append(
            TierSpec(
                tier=3,
                name="deep_exhaustive",
                kwargs=t3_kwargs,
                reason=f"deep + hill3 + randomize(seed={int(seed)})",
            )
        )

    return tiers


def _call_crack_liber_primus(
    tax_module: Any,
    payload: str,
    page_id: str,
    kwargs: Dict[str, Any],
    cancel_event: Any,
    progress_callback: Optional[Callable[[Any], None]],
    defer_ledger_writes: bool,
    donation_scope: Optional[str],
    e_stream_state: Optional[Dict[str, Any]],
    cached_triage: Optional[Dict[str, Any]],
    cached_periods: Optional[List[Any]],
) -> Dict[str, Any]:
    """Invoke crack_liber_primus passing extended batch kwargs when supported."""
    call_kwargs: Dict[str, Any] = dict(kwargs)
    call_kwargs["page_id"] = page_id
    call_kwargs["cancel_event"] = cancel_event
    if progress_callback is not None:
        call_kwargs["progress_callback"] = progress_callback

    optional_extras: Dict[str, Any] = {
        "defer_ledger_writes": defer_ledger_writes,
        "donation_scope": donation_scope,
        "initial_e_stream_state": e_stream_state,
        "cached_triage": cached_triage,
        "cached_periods": cached_periods,
    }
    try:
        sig_params = inspect.signature(tax_module.crack_liber_primus).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
        for k, v in optional_extras.items():
            if has_varkw or k in sig_params:
                call_kwargs[k] = v
        if not has_varkw and "skip_baseline" not in sig_params:
            call_kwargs.pop("skip_baseline", None)
    except (TypeError, ValueError):
        call_kwargs.update(optional_extras)

    return tax_module.crack_liber_primus(payload, **call_kwargs)


def _merge_top_candidates(candidates: List[Dict[str, Any]], top_k: int) -> List[Dict[str, Any]]:
    """Deduplicate by (method, plaintext_latin) and rank top_k candidates."""
    ranked = sorted(candidates, key=lambda c: -float(c.get("blended_score", c.get("score", 0.0))))
    seen: Set[Tuple[str, str]] = set()
    unique: List[Dict[str, Any]] = []
    for cand in ranked:
        key = (str(cand.get("method", "")), str(cand.get("plaintext_latin", "")))
        if key in seen:
            continue
        seen.add(key)
        unique.append(cand)
        if len(unique) >= top_k:
            break
    return unique


def _record_skipped_tier(
    tier: int,
    name: str,
    status: str,
    reason: str,
    escalation_log: List[Dict[str, Any]],
    tier_sink: Optional[Callable[[TierResult], None]],
    e_stream_state: Optional[Dict[str, Any]],
) -> None:
    """Append a skipped/budget-guarded tier entry and emit its TierResult if requested."""
    entry = {
        "tier": tier,
        "name": name,
        "status": status,
        "reason": reason,
        "elapsed_sec": 0.0,
    }
    escalation_log.append(entry)
    if tier_sink is not None:
        tier_sink(
            TierResult(
                tier=tier,
                name=name,
                escalation_entry=entry,
                e_stream_state=e_stream_state,
            )
        )


def _execute_adaptive_tiers(
    req: Dict[str, Any],
    cancel_event: Any,
    tier_sink: Optional[Callable[[TierResult], None]] = None,
    progress_callback: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """Execute Tiers 0-3 sequentially, halting on promotion or cancellation."""
    import ciphers.taxonomy as tax

    payload = req["payload"]
    page_id = req["page_id"]
    timeout = req.get("timeout")
    defer_ledger_writes = bool(req.get("defer_ledger_writes", False))
    donation_scope = req.get("donation_scope")
    e_stream_state = req.get("initial_e_stream_state")
    config = {
        "seed": req.get("seed"),
        "use_metal": req.get("use_metal", True),
        "use_ane": req.get("use_ane", True),
        "top_k": req.get("top_k", 5),
        "mc_mode": req.get("mc_mode", "besag_clifford"),
    }

    start_ts = time.monotonic()
    escalation_log: List[Dict[str, Any]] = []
    cached_triage: Optional[Dict[str, Any]] = None
    cached_periods: Optional[List[Any]] = None
    best_overall: Optional[Dict[str, Any]] = None
    merged_top: List[Dict[str, Any]] = []
    highest_tier_completed = -1
    promoted = False
    cancelled = False
    last_res: Dict[str, Any] = {}

    def _remaining() -> Optional[float]:
        if timeout is None:
            return None
        return max(0.0, float(timeout) - (time.monotonic() - start_ts))

    # Tier 0 runs first so triage and periods are captured for Tiers 1-3 planning.
    tier0 = plan_escalation_tiers(None, None, _remaining(), config)[0]
    planned_tiers: List[TierSpec] = [tier0]
    tier_idx = 0

    while tier_idx < len(planned_tiers):
        spec = planned_tiers[tier_idx]
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break

        if spec.skipped:
            _record_skipped_tier(
                spec.tier,
                spec.name,
                spec.skip_reason or "skipped",
                spec.reason,
                escalation_log,
                tier_sink,
                e_stream_state,
            )
            tier_idx += 1
            continue

        # Re-check budget for Tiers 2 and 3 right before execution.
        rem = _remaining()
        budget_limit = MIN_TIER2_BUDGET if spec.tier == 2 else (MIN_TIER3_BUDGET if spec.tier == 3 else None)
        if budget_limit is not None and rem is not None and rem < budget_limit:
            _record_skipped_tier(
                spec.tier,
                spec.name,
                "insufficient_budget",
                f"remaining_sec={rem:.1f}s < {budget_limit:.1f}s",
                escalation_log,
                tier_sink,
                e_stream_state,
            )
            tier_idx += 1
            continue

        t0 = time.monotonic()
        res = _call_crack_liber_primus(
            tax_module=tax,
            payload=payload,
            page_id=page_id,
            kwargs=spec.kwargs,
            cancel_event=cancel_event,
            progress_callback=progress_callback,
            defer_ledger_writes=defer_ledger_writes,
            donation_scope=donation_scope,
            e_stream_state=e_stream_state,
            cached_triage=cached_triage,
            cached_periods=cached_periods,
        )
        tier_elapsed = round(time.monotonic() - t0, 4)
        _annotate_wiki_readings(res)
        last_res = res

        if res.get("e_stream_state") is not None:
            e_stream_state = res["e_stream_state"]

        if spec.tier == 0:
            cached_triage = res.get("triage")
            cached_periods = res.get("estimated_periods")
            planned_tiers = plan_escalation_tiers(cached_triage, cached_periods, _remaining(), config)

        if res.get("cancelled"):
            cancelled = True
            entry = {
                "tier": spec.tier,
                "name": spec.name,
                "status": "cancelled",
                "reason": spec.reason,
                "elapsed_sec": tier_elapsed,
            }
            escalation_log.append(entry)
            if tier_sink is not None:
                tier_sink(
                    TierResult(
                        tier=spec.tier,
                        name=spec.name,
                        triage=cached_triage,
                        periods=cached_periods,
                        escalation_entry=entry,
                        e_stream_state=e_stream_state,
                        pending_ledger_writes=res.get("pending_ledger_writes"),
                        elapsed_sec=tier_elapsed,
                        cancelled=True,
                        unicity_status=str(res.get("unicity_status", "IDENTIFIABLE")),
                        interrupter_mode=str(res.get("interrupter_mode", "NONE")),
                    )
                )
            break

        highest_tier_completed = spec.tier
        tier_best = _pick_best_candidate(res)
        if tier_best is not None:
            if best_overall is None or float(tier_best.get("score", float("-inf"))) > float(
                best_overall.get("score", float("-inf"))
            ):
                best_overall = tier_best
        for cand in res.get("top_candidates") or []:
            if isinstance(cand, dict):
                merged_top.append(cand)

        tier_promoted = _candidate_passes_promotion_gate(tier_best)
        if tier_promoted:
            best_overall = tier_best
            promoted = True

        entry = {
            "tier": spec.tier,
            "name": spec.name,
            "status": "promoted" if tier_promoted else "completed",
            "reason": spec.reason,
            "elapsed_sec": tier_elapsed,
            "best_score": tier_best.get("score") if tier_best else None,
            "best_z_score": tier_best.get("z_score") if tier_best else None,
        }
        escalation_log.append(entry)

        if tier_sink is not None:
            tier_sink(
                TierResult(
                    tier=spec.tier,
                    name=spec.name,
                    promoted=tier_promoted,
                    best_candidate=tier_best,
                    top_candidates=list(res.get("top_candidates") or []),
                    triage=cached_triage,
                    periods=cached_periods,
                    escalation_entry=entry,
                    e_stream_state=e_stream_state,
                    pending_ledger_writes=res.get("pending_ledger_writes"),
                    elapsed_sec=tier_elapsed,
                    unicity_status=str(res.get("unicity_status", "IDENTIFIABLE")),
                    interrupter_mode=str(res.get("interrupter_mode", "NONE")),
                )
            )

        if promoted:
            break
        tier_idx += 1

    unique_top = _merge_top_candidates(merged_top, int(config["top_k"]))

    if best_overall is None and unique_top:
        best_overall = unique_top[0]

    total_elapsed = round(time.monotonic() - start_ts, 4)
    status = "interrupted" if cancelled else "completed"
    termination_reason = "promoted" if promoted else ("cancelled" if cancelled else "tiers_exhausted")

    out_unicity = str(
        (best_overall.get("unicity_status") if isinstance(best_overall, dict) else None)
        or last_res.get("unicity_status")
        or "IDENTIFIABLE"
    )
    out_im = str(
        (best_overall.get("interrupter_mode") if isinstance(best_overall, dict) else None)
        or last_res.get("interrupter_mode")
        or "NONE"
    )

    out: Dict[str, Any] = {
        "page_id": page_id,
        "rune_count": last_res.get("rune_count", len([c for c in payload if c in INDEX_BY_RUNE])),
        "triage": cached_triage or last_res.get("triage"),
        "estimated_periods": cached_periods or last_res.get("estimated_periods", []),
        "top_period": last_res.get("top_period", 1),
        "top_candidates": unique_top,
        "winner": best_overall,
        "best_candidate": best_overall,
        "promoted": promoted,
        "highest_tier_completed": highest_tier_completed,
        "escalation_log": escalation_log,
        "e_stream_state": e_stream_state,
        "status": status,
        "termination_reason": termination_reason,
        "elapsed_sec": total_elapsed,
        "cancelled": cancelled,
        "auto": True,
        "policy_version": POLICY_VERSION,
        "unicity_status": out_unicity,
        "interrupter_mode": out_im,
        "effective_seed": config["seed"] if config["seed"] is not None else 3301,
    }
    _annotate_wiki_readings(out)
    return out


def _worker_run_page(
    req: Dict[str, Any],
    result_queue: Any,
    mp_cancel_event: Any,
) -> None:
    """Spawned worker entry point executing Tiers 0-3 and streaming TierResult via Queue."""
    composite_cancel = _CompositeCancelEvent(mp_cancel_event)

    def _sigterm_handler(_signum: int, _frame: Any) -> None:
        composite_cancel.set_local()

    try:
        signal.signal(signal.SIGTERM, _sigterm_handler)
    except ValueError:
        pass

    def _push_tier(tr: TierResult) -> None:
        result_queue.put(asdict(tr))

    try:
        worker_req = dict(req)
        worker_req["defer_ledger_writes"] = True
        _execute_adaptive_tiers(worker_req, cancel_event=composite_cancel, tier_sink=_push_tier)
    except Exception as exc:
        try:
            result_queue.put(
                asdict(
                    TierResult(
                        tier=-1,
                        name="worker_error",
                        escalation_entry={"tier": -1, "status": "failed", "reason": str(exc)},
                        error=str(exc),
                    )
                )
            )
        except Exception:
            pass


def _drain_queue_nowait(result_queue: Any, collected: List[Dict[str, Any]]) -> None:
    """Non-blockingly drain all available TierResult dicts from result_queue."""
    while True:
        try:
            item = result_queue.get_nowait()
            if isinstance(item, dict):
                collected.append(item)
        except Exception:
            break


def _run_page_in_spawn_worker(
    req: Dict[str, Any],
    timeout: float,
    grace: float = GRACE_SECONDS,
    sigint_flag: Optional[Dict[str, bool]] = None,
) -> Dict[str, Any]:
    """Run _worker_run_page in an isolated spawn subprocess with two-stage deadline."""
    ctx = multiprocessing.get_context("spawn")
    result_queue = ctx.Queue()
    mp_cancel_event = ctx.Event()

    proc = ctx.Process(
        target=_worker_run_page,
        args=(req, result_queue, mp_cancel_event),
        daemon=False,
    )
    start_ts = time.monotonic()
    proc.start()

    collected: List[Dict[str, Any]] = []
    grace_sent = False
    timed_out = False
    interrupted = False
    termination_reason = "tiers_exhausted"

    try:
        while proc.is_alive():
            _drain_queue_nowait(result_queue, collected)
            if sigint_flag and sigint_flag.get("interrupted"):
                interrupted = True
                termination_reason = "sigint"
                mp_cancel_event.set()
                proc.terminate()
                proc.join(timeout=1.0)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=1.0)
                break

            elapsed = time.monotonic() - start_ts
            if not grace_sent and timeout > grace and elapsed >= (timeout - grace):
                mp_cancel_event.set()
                grace_sent = True

            if elapsed >= timeout:
                timed_out = True
                mp_cancel_event.set()
                proc.terminate()
                proc.join(timeout=1.0)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=1.0)
                    termination_reason = "sigkill_timeout"
                else:
                    termination_reason = "sigterm_timeout"
                break

            time.sleep(0.05)

        if not timed_out and not interrupted:
            proc.join(timeout=1.0)
        _drain_queue_nowait(result_queue, collected)
    finally:
        try:
            result_queue.close()
            result_queue.cancel_join_thread()
        except Exception:
            pass

    elapsed_sec = round(time.monotonic() - start_ts, 4)

    # Reconstruct aggregated result from streamed TierResult payloads
    escalation_log: List[Dict[str, Any]] = []
    merged_pending_writes: Dict[str, Any] = {}
    best_overall: Optional[Dict[str, Any]] = None
    merged_top: List[Dict[str, Any]] = []
    triage: Optional[Dict[str, Any]] = None
    periods: Optional[List[Any]] = None
    e_stream_state: Optional[Dict[str, Any]] = req.get("initial_e_stream_state")
    highest_tier_completed = -1
    promoted = False
    worker_error: Optional[str] = None
    unicity_status = "IDENTIFIABLE"
    interrupter_mode = "NONE"

    for tr in collected:
        tier_num = int(tr.get("tier", -1))
        if tr.get("error"):
            worker_error = str(tr["error"])
        if tr.get("unicity_status"):
            unicity_status = str(tr["unicity_status"])
        if tr.get("interrupter_mode"):
            interrupter_mode = str(tr["interrupter_mode"])
        if tr.get("escalation_entry"):
            escalation_log.append(tr["escalation_entry"])
        if tr.get("triage") is not None:
            triage = tr["triage"]
        if tr.get("periods") is not None:
            periods = tr["periods"]
        if tr.get("e_stream_state") is not None:
            e_stream_state = tr["e_stream_state"]
        if tr.get("pending_ledger_writes") is not None:
            pw = tr["pending_ledger_writes"]
            if isinstance(pw, dict):
                for k, v in pw.items():
                    if isinstance(v, list):
                        existing_list = merged_pending_writes.setdefault(k, [])
                        if isinstance(existing_list, list):
                            existing_list.extend(v)
                    else:
                        merged_pending_writes[k] = v

        entry_status = (tr.get("escalation_entry") or {}).get("status", "")
        if tier_num >= 0 and entry_status in ("completed", "promoted"):
            highest_tier_completed = max(highest_tier_completed, tier_num)

        cand = tr.get("best_candidate")
        if isinstance(cand, dict):
            if best_overall is None or float(cand.get("score", float("-inf"))) > float(
                best_overall.get("score", float("-inf"))
            ):
                best_overall = cand
        for c in tr.get("top_candidates") or []:
            if isinstance(c, dict):
                merged_top.append(c)

        if tr.get("promoted"):
            promoted = True
            if isinstance(cand, dict):
                best_overall = cand
            termination_reason = "promoted"

    if interrupted:
        status = "interrupted"
    elif timed_out:
        status = "timed_out"
    elif worker_error and highest_tier_completed < 0:
        status = "failed"
        termination_reason = f"error: {worker_error}"
    else:
        status = "completed"
        if not promoted and proc.exitcode not in (0, None) and highest_tier_completed < 0:
            status = "failed"
            termination_reason = f"worker_exit_{proc.exitcode}"

    unique_top = _merge_top_candidates(merged_top, int(req.get("top_k", 5)))

    out = {
        "page_id": req["page_id"],
        "rune_count": req.get("rune_count", 0),
        "triage": triage,
        "estimated_periods": periods or [],
        "top_period": periods[0][0] if periods else 1,
        "top_candidates": unique_top,
        "winner": best_overall,
        "best_candidate": best_overall,
        "promoted": promoted,
        "highest_tier_completed": highest_tier_completed,
        "escalation_log": escalation_log,
        "e_stream_state": e_stream_state,
        "pending_ledger_writes": merged_pending_writes or None,
        "status": status,
        "termination_reason": termination_reason,
        "elapsed_sec": elapsed_sec,
        "cancelled": interrupted or timed_out,
        "auto": True,
        "policy_version": POLICY_VERSION,
        "unicity_status": str((best_overall.get("unicity_status") if isinstance(best_overall, dict) else None) or unicity_status),
        "interrupter_mode": str((best_overall.get("interrupter_mode") if isinstance(best_overall, dict) else None) or interrupter_mode),
        "effective_seed": req.get("seed") if req.get("seed") is not None else 3301,
    }
    _annotate_wiki_readings(out)
    return out


def run_adaptive_crack(
    target: str,
    payload: Optional[str] = None,
    page_id: Optional[str] = None,
    timeout: Optional[float] = None,
    seed: Optional[int] = None,
    use_metal: bool = True,
    use_ane: bool = True,
    top_k: int = 5,
    zlead: bool = False,
    mc_mode: str = "besag_clifford",
    progress_callback: Optional[Callable[[Any], None]] = None,
    cancel_event: Optional[Any] = None,
    donation_scope: Optional[str] = None,
    initial_e_stream_state: Optional[Dict[str, Any]] = None,
    defer_ledger_writes: bool = False,
) -> Dict[str, Any]:
    """Run single-page adaptive escalation (--auto), in-process or via spawn when timeout is set."""
    if payload is None:
        from workstation.services.cipher_service import CipherService

        svc = CipherService()
        payload, file_meta = svc._resolve_cipher_input(target)
        if page_id is None:
            if file_meta:
                page_id = file_meta.get("page_id") or file_meta.get("source_file", target)
            else:
                page_id = f"raw_{_canonical_rune_sha256(payload)[:12]}"
    elif page_id is None:
        page_id = f"raw_{_canonical_rune_sha256(payload)[:12]}"

    req = {
        "target": target,
        "payload": payload,
        "page_id": page_id,
        "rune_count": sum(1 for c in payload if c in INDEX_BY_RUNE),
        "timeout": timeout,
        "seed": seed,
        "use_metal": use_metal,
        "use_ane": use_ane,
        "top_k": top_k,
        "mc_mode": mc_mode,
        "donation_scope": donation_scope,
        "initial_e_stream_state": initial_e_stream_state,
        "defer_ledger_writes": defer_ledger_writes,
    }

    if timeout is not None:
        res = _run_page_in_spawn_worker(req, timeout=float(timeout))
    else:
        res = _execute_adaptive_tiers(req, cancel_event=cancel_event, progress_callback=progress_callback)

    res["target_input"] = target
    res["zlead"] = bool(zlead)
    if zlead and isinstance(res.get("top_candidates"), list):
        def _cand_z(c: Dict[str, Any]) -> Tuple[bool, float, float]:
            z = c.get("z_score")
            if z is None and isinstance(c.get("significance"), dict):
                z = c["significance"].get("z_score")
            return (z is not None, float(z) if z is not None else float("-inf"), float(c.get("score", 0.0)))

        res["top_candidates"] = sorted(res["top_candidates"], key=_cand_z, reverse=True)
    return res


def _extract_page_p_value(cand: Optional[Dict[str, Any]], e_stream_state: Optional[Dict[str, Any]]) -> Optional[float]:
    """Compute per-page anytime-valid p_i = min(1.0, 1.0 / e_max_i) or raw fallback p_value."""
    if not isinstance(cand, dict):
        return None
    sig = cand.get("significance") or {}

    e_max = 0.0
    if isinstance(e_stream_state, dict):
        if "e_max" in e_stream_state and e_stream_state["e_max"] is not None:
            e_max = max(e_max, float(e_stream_state["e_max"]))
        for step in (
            e_stream_state.get("history")
            or e_stream_state.get("steps")
            or e_stream_state.get("rows")
            or []
        ):
            if isinstance(step, dict) and step.get("e_value") is not None:
                e_max = max(e_max, float(step["e_value"]))

    for k in ("e_value_fdr", "e_value"):
        val = sig.get(k, cand.get(k))
        if val is not None:
            e_max = max(e_max, float(val))

    if e_max > 0.0:
        return min(1.0, max(1e-300, 1.0 / e_max))

    raw_p = sig.get("p_value", cand.get("p_value"))
    if raw_p is not None:
        return min(1.0, max(1e-300, float(raw_p)))
    return None


def compute_benjamini_hochberg(page_records: List[Dict[str, Any]]) -> None:
    """Annotate page_records in-place with post_batch_bh batch_p_adj and promotion_status."""
    scored: List[Tuple[int, float]] = []
    for idx, rec in enumerate(page_records):
        rec["fdr_regime"] = "post_batch_bh"
        best = rec.get("best_candidate")
        e_state = rec.get("e_stream_state")
        p_i = _extract_page_p_value(best, e_state)
        if p_i is None:
            rec["batch_p_value"] = None
            rec["batch_p_adj"] = None
            rec["promotion_status"] = rec.get("status", "unknown")
        else:
            rec["batch_p_value"] = p_i
            scored.append((idx, p_i))

    m = len(scored)
    if m == 0:
        return

    scored.sort(key=lambda item: item[1])
    raw_adj = [min(1.0, (p_val * m) / (rank + 1)) for rank, (_, p_val) in enumerate(scored)]
    adj = [0.0] * m
    running_min = 1.0
    for k in range(m - 1, -1, -1):
        running_min = min(running_min, raw_adj[k])
        adj[k] = running_min

    for rank, (rec_idx, _) in enumerate(scored):
        rec = page_records[rec_idx]
        p_adj = adj[rank]
        rec["batch_p_adj"] = p_adj
        best = rec.get("best_candidate")
        gate_passed = bool(rec.get("promoted")) or _candidate_passes_promotion_gate(best)
        if gate_passed:
            if p_adj < 0.05:
                rec["promotion_status"] = "confirmed"
            else:
                rec["promotion_status"] = "needs_manual_review (batch_fdr_unconfirmed)"
        else:
            rec["promotion_status"] = "not_promoted"


class BatchCrackRunner:
    """Sequential unattended batch runner with SQLite checkpoints and atomic reports."""

    def __init__(
        self,
        corpus_dir: Optional[Union[str, Path]] = None,
        reports_dir: Optional[Union[str, Path]] = None,
    ) -> None:
        self.corpus_dir = Path(corpus_dir).resolve() if corpus_dir is not None else _DEFAULT_CORPUS_DIR.resolve()
        self.reports_dir = Path(reports_dir).resolve() if reports_dir is not None else _DEFAULT_REPORTS_DIR.resolve()

    def _render_markdown_report(self, report_data: Dict[str, Any]) -> str:
        batch_id = report_data["batch_id"]
        lines = [
            f"# Liber Primus Batch Crack Report — `{batch_id}`",
            "",
            f"- **Status:** {report_data['status']}",
            f"- **Policy Version:** `{report_data['policy_version']}`",
            f"- **Solver Digest:** `{report_data['solver_digest'][:16]}...`",
            f"- **Updated At:** {report_data['updated_at']}",
            f"- **Pages Total:** {len(report_data['pages'])}",
            "",
            "| Page | Status | Tier | Elapsed (s) | Z-Score | batch_p_adj | Unicity | Mode | Promotion |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- | :--- |",
        ]
        promoted_sections: List[str] = []
        for p in report_data["pages"]:
            best = p.get("best_candidate") or {}
            z_val = best.get("z_score")
            z_str = f"{float(z_val):.2f}" if z_val is not None else "—"
            padj = p.get("batch_p_adj")
            padj_str = f"{float(padj):.4g}" if padj is not None else "null"
            lines.append(
                f"| {p['canonical_page']} | {p['status']} | {p.get('highest_tier_completed', -1)} "
                f"| {p.get('elapsed_sec', 0.0):.2f} | {z_str} | {padj_str} "
                f"| {p.get('unicity_status', 'IDENTIFIABLE')} | {p.get('interrupter_mode', 'NONE')} "
                f"| {p.get('promotion_status', '—')} |"
            )
            if p.get("promotion_status") in ("confirmed", "needs_manual_review (batch_fdr_unconfirmed)") and best:
                promoted_sections.extend(
                    [
                        "",
                        f"### Page {p['canonical_page']} — {p['promotion_status']}",
                        f"- **Method:** {best.get('method', 'unknown')}",
                        f"- **Key:** `{best.get('key_latin', '')}`",
                        f"- **Z-Score:** {z_str} | **batch_p_adj:** {padj_str}",
                        f"- **Plaintext (Latin):** {best.get('plaintext_latin', '')}",
                        f"- **Plaintext (Wiki):** {best.get('plaintext_latin_wiki', '')}",
                    ]
                )

        if promoted_sections:
            lines.append("")
            lines.append("## Promoted Candidates")
            lines.extend(promoted_sections)

        return "\n".join(lines) + "\n"

    def _write_reports(self, report_data: Dict[str, Any]) -> Tuple[str, str]:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        batch_id = report_data["batch_id"]
        json_path = self.reports_dir / f"crack_batch_{batch_id}.json"
        md_path = self.reports_dir / f"crack_batch_{batch_id}.md"
        _atomic_write_text(json_path, json.dumps(report_data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        _atomic_write_text(md_path, self._render_markdown_report(report_data))
        return str(json_path), str(md_path)

    def run(
        self,
        timeout: float = DEFAULT_BATCH_TIMEOUT,
        pages: Optional[Union[str, Sequence[int]]] = None,
        dry_run: bool = False,
        max_pages: Optional[int] = None,
        resume: bool = False,
        batch_id: Optional[str] = None,
        retry_timed_out: bool = False,
        export_report: bool = False,
        seed: Optional[int] = None,
        use_metal: bool = True,
        use_ane: bool = True,
        top_k: int = 5,
    ) -> Dict[str, Any]:
        """Execute or resume an unattended batch sweep across unsolved corpus pages."""
        import agents.ledger as ledger

        if retry_timed_out:
            resume = True

        discovered = discover_unsolved_pages(pages_spec=pages, corpus_dir=self.corpus_dir)
        solver_digest = compute_solver_digest()

        config = {
            "timeout": float(timeout),
            "pages": pages,
            "max_pages": max_pages,
            "seed": seed,
            "use_metal": bool(use_metal),
            "use_ane": bool(use_ane),
            "top_k": int(top_k),
            "policy_version": POLICY_VERSION,
            "solver_digest": solver_digest,
        }

        if dry_run:
            return {
                "dry_run": True,
                "batch_id": batch_id or "dry_run",
                "policy_version": POLICY_VERSION,
                "solver_digest": solver_digest,
                "planned_pages": discovered[:max_pages] if max_pages is not None else discovered,
                "total_discovered": len(discovered),
                "config": config,
            }

        batch_info = ledger.create_or_resume_batch(
            batch_id=batch_id,
            config=config,
            resume=resume or export_report,
        )
        active_batch_id = str(batch_info["batch_id"])
        effective_config = dict(batch_info.get("config") or config)
        raw_cps = batch_info.get("checkpoints") or {}
        if isinstance(raw_cps, list):
            existing_checkpoints: Dict[str, Dict[str, Any]] = {
                str(cp.get("canonical_page", "")): dict(cp)
                for cp in raw_cps
                if isinstance(cp, dict) and cp.get("canonical_page") is not None
            }
        else:
            existing_checkpoints = dict(raw_cps)

        def _build_report_payload(batch_status: str) -> Dict[str, Any]:
            page_records: List[Dict[str, Any]] = []
            for cp_key in sorted(
                existing_checkpoints.keys(),
                key=lambda k: (0, int(k)) if str(k).isdigit() else (1, str(k)),
            ):
                cp = dict(existing_checkpoints[cp_key])
                best_cand = cp.get("best_candidate")
                if best_cand is None and cp.get("best_candidate_json"):
                    try:
                        best_cand = json.loads(cp["best_candidate_json"])
                    except Exception:
                        best_cand = None
                esc_log = cp.get("escalation_log")
                if esc_log is None and cp.get("escalation_log_json"):
                    try:
                        esc_log = json.loads(cp["escalation_log_json"])
                    except Exception:
                        esc_log = []
                e_state = cp.get("e_stream_state")
                if e_state is None and cp.get("e_stream_state_json"):
                    try:
                        e_state = json.loads(cp["e_stream_state_json"])
                    except Exception:
                        e_state = None
                page_records.append(
                    {
                        "canonical_page": cp_key,
                        "status": cp.get("status", "pending"),
                        "highest_tier_completed": cp.get("highest_tier_completed", -1),
                        "elapsed_sec": cp.get("elapsed_sec", 0.0),
                        "termination_reason": cp.get("termination_reason", ""),
                        "escalation_log": esc_log or [],
                        "best_candidate": best_cand,
                        "e_stream_state": e_state,
                        "promoted": bool(cp.get("promoted", False))
                        or _candidate_passes_promotion_gate(best_cand),
                        "unicity_status": str(cp.get("unicity_status", "IDENTIFIABLE")),
                        "interrupter_mode": str(cp.get("interrupter_mode", "NONE")),
                    }
                )
            compute_benjamini_hochberg(page_records)
            return {
                "batch_id": active_batch_id,
                "status": batch_status,
                "policy_version": str(effective_config.get("policy_version") or POLICY_VERSION),
                "fdr_regime": "post_batch_bh",
                "solver_digest": str(effective_config.get("solver_digest") or solver_digest),
                "updated_at": _utc_now_iso(),
                "config": effective_config,
                "pages": page_records,
            }

        if export_report:
            report_data = _build_report_payload(str(batch_info.get("status", "completed")))
            json_path, md_path = self._write_reports(report_data)
            report_data["report_json_path"] = json_path
            report_data["report_md_path"] = md_path
            return report_data

        sigint_flag = {"interrupted": False}
        prev_sigint = signal.getsignal(signal.SIGINT)

        def _on_sigint(_signum: int, _frame: Any) -> None:
            sigint_flag["interrupted"] = True

        try:
            signal.signal(signal.SIGINT, _on_sigint)
        except ValueError:
            pass

        executed_count = 0
        skipped_count = 0
        json_path = ""
        md_path = ""
        last_commit_meta: Optional[Dict[str, Any]] = None

        try:
            for item in discovered:
                if sigint_flag["interrupted"]:
                    break
                if max_pages is not None and executed_count >= int(max_pages):
                    break

                p_num = item["page_num"]
                c_page = item["canonical_page"]
                p_path = Path(item["path"])
                payload = _extract_runes_from_file(p_path)
                rune_sha = _canonical_rune_sha256(payload)

                prev_cp = existing_checkpoints.get(c_page)
                if prev_cp is not None:
                    prev_status = prev_cp.get("status")
                    valid_digest = (
                        prev_cp.get("canonical_rune_sha256") == rune_sha
                        and prev_cp.get("solver_digest") == solver_digest
                        and prev_cp.get("policy_version") == POLICY_VERSION
                    )
                    if prev_status == "completed" and valid_digest:
                        skipped_count += 1
                        continue
                    if prev_status in ("timed_out", "interrupted") and not retry_timed_out:
                        skipped_count += 1
                        continue

                scope = f"batch:{active_batch_id}:page_{p_num:02d}"
                e_snapshot = ledger.get_e_stream_snapshot(scope)
                req = {
                    "target": str(p_path),
                    "payload": payload,
                    "page_id": c_page,
                    "rune_count": sum(1 for c in payload if c in INDEX_BY_RUNE),
                    "timeout": float(timeout),
                    "seed": seed,
                    "use_metal": use_metal,
                    "use_ane": use_ane,
                    "top_k": top_k,
                    "mc_mode": "besag_clifford",
                    "donation_scope": scope,
                    "initial_e_stream_state": e_snapshot,
                    "defer_ledger_writes": True,
                }

                page_res = _run_page_in_spawn_worker(req, timeout=float(timeout), sigint_flag=sigint_flag)
                executed_count += 1

                last_commit_meta = {
                    "batch_id": active_batch_id,
                    "page": c_page,
                    "canonical_rune_sha256": rune_sha,
                    "solver_digest": solver_digest,
                    "policy_version": POLICY_VERSION,
                    "status": page_res["status"],
                    "highest_tier_completed": page_res["highest_tier_completed"],
                    "elapsed_sec": page_res["elapsed_sec"],
                    "termination_reason": page_res["termination_reason"],
                    "escalation_log": page_res["escalation_log"],
                    "best_candidate": page_res["best_candidate"],
                    "e_stream_state": page_res.get("e_stream_state"),
                    "promoted": bool(page_res.get("promoted", False)),
                    "unicity_status": str(page_res.get("unicity_status", "IDENTIFIABLE")),
                    "interrupter_mode": str(page_res.get("interrupter_mode", "NONE")),
                }
                ledger.commit_page_batch_result(
                    **last_commit_meta,
                    pending_ledger_writes=page_res.get("pending_ledger_writes"),
                    batch_status="interrupted" if sigint_flag["interrupted"] else "running",
                )

                existing_checkpoints[c_page] = {
                    "canonical_page": c_page,
                    "canonical_rune_sha256": rune_sha,
                    "solver_digest": solver_digest,
                    "policy_version": POLICY_VERSION,
                    "status": page_res["status"],
                    "highest_tier_completed": page_res["highest_tier_completed"],
                    "elapsed_sec": page_res["elapsed_sec"],
                    "termination_reason": page_res["termination_reason"],
                    "escalation_log": page_res["escalation_log"],
                    "best_candidate": page_res["best_candidate"],
                    "e_stream_state": page_res.get("e_stream_state"),
                    "promoted": page_res["promoted"],
                    "unicity_status": str(page_res.get("unicity_status", "IDENTIFIABLE")),
                    "interrupter_mode": str(page_res.get("interrupter_mode", "NONE")),
                }

                report_data = _build_report_payload(
                    "interrupted" if sigint_flag["interrupted"] else "running"
                )
                json_path, md_path = self._write_reports(report_data)

            final_status = "interrupted" if sigint_flag["interrupted"] else "completed"
            if last_commit_meta is not None and final_status == "completed":
                ledger.commit_page_batch_result(
                    **last_commit_meta,
                    pending_ledger_writes=None,
                    batch_status="completed",
                )
            elif last_commit_meta is None and final_status == "completed" and hasattr(ledger, "_connect"):
                conn = ledger._connect()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(
                        "UPDATE batch_runs SET status = ?, updated_at = ? WHERE batch_id = ?",
                        ("completed", _utc_now_iso(), active_batch_id),
                    )
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()
            report_data = _build_report_payload(final_status)
            json_path, md_path = self._write_reports(report_data)
            report_data["executed_pages"] = executed_count
            report_data["skipped_pages"] = skipped_count
            report_data["report_json_path"] = json_path
            report_data["report_md_path"] = md_path
            return report_data
        finally:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
            except (ValueError, TypeError):
                pass
