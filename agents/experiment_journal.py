"""Experiment journal — reproducible run tracking and Obsidian vault export.

Records cryptanalysis runs in ``experiment_runs`` (SQLite ledger) with
signal-safe interruption handling, re-entrancy protection, path/command
sanitization, and idempotent Markdown export into ``Trithemius-Knowledge/``.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import itertools
import json
import os
import re
import shlex
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple, Union

from agents.ledger import _connect, _resolve_db_path, canonical_page

_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_VAULT_DIR = _REPO_ROOT / "Trithemius-Knowledge"

_START_MARKER = "<!-- trithemius:generated:start -->"
_END_MARKER = "<!-- trithemius:generated:end -->"
_HUMAN_HEADING = "## Human Annotations"

_ACTIVE_RUN_ID: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "trithemius_active_run_id", default=None
)
_RUN_NONCE = itertools.count(1)
_CODE_REV_CACHE: Dict[str, Tuple[float, str]] = {}
_CODE_REV_TTL_S = 10.0


class _SigTermInterrupt(BaseException):
    """Private BaseException raised from main-thread SIGTERM handler."""


def get_vault_dir() -> Path:
    """Resolve active Obsidian vault directory, honoring TRITHEMIUS_VAULT_DIR."""
    env_dir = os.environ.get("TRITHEMIUS_VAULT_DIR")
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return _DEFAULT_VAULT_DIR


def _debug_enabled() -> bool:
    return os.environ.get("TRITHEMIUS_JOURNAL_DEBUG") == "1"


def _debug_log(msg: str) -> None:
    if _debug_enabled():
        sys.stderr.write(f"[experiment_journal] {msg}\n")


def sanitize_path_for_log(
    path: Optional[Union[str, Path]],
    repo_root: Optional[Union[str, Path]] = None,
) -> str:
    """Convert repo-internal paths to repo-relative POSIX and redact home dir to '~'."""
    if path is None:
        return "unknown"
    raw = str(path).strip()
    if not raw or raw == "unknown":
        return "unknown"

    root = Path(repo_root).resolve() if repo_root is not None else _REPO_ROOT.resolve()
    home = Path.home().resolve()

    if raw == "~":
        return "~"
    if raw.startswith("~/"):
        return Path(raw).as_posix()

    candidate = Path(raw)
    if not candidate.is_absolute():
        abs_cand = (root / candidate).resolve()
    else:
        abs_cand = candidate.resolve()

    try:
        rel = abs_cand.relative_to(root)
        posix_rel = rel.as_posix()
        return "." if posix_rel == "." else posix_rel
    except ValueError:
        pass

    try:
        rel_home = abs_cand.relative_to(home)
        posix_home = rel_home.as_posix()
        return "~" if posix_home == "." else f"~/{posix_home}"
    except ValueError:
        pass

    if candidate.is_absolute():
        return abs_cand.as_posix()
    return candidate.as_posix()


def _looks_like_path_token(token: str, root: Path, home: Path) -> bool:
    if token.startswith("~") or token.startswith("/") or os.sep in token:
        return True
    root_s = str(root)
    home_s = str(home)
    return root_s in token or home_s in token


def sanitize_command(
    argv: Sequence[str],
    repo_root: Optional[Union[str, Path]] = None,
) -> str:
    """Build a shell-quoted command string with repo-relative and home-redacted paths."""
    if not argv:
        return "unknown"
    root = Path(repo_root).resolve() if repo_root is not None else _REPO_ROOT.resolve()
    home = Path.home().resolve()
    cleaned: List[str] = []
    for tok in argv:
        s = str(tok)
        if s.startswith("-") and "=" in s:
            flag, val = s.split("=", 1)
            if _looks_like_path_token(val, root, home):
                val = sanitize_path_for_log(val, repo_root=root)
            cleaned.append(f"{flag}={val}")
        elif _looks_like_path_token(s, root, home):
            cleaned.append(sanitize_path_for_log(s, repo_root=root))
        else:
            cleaned.append(s)
    return shlex.join(cleaned)


def resolve_code_revision(repo_root: Optional[Union[str, Path]] = None) -> str:
    """Return short 12-char git HEAD revision (with '-dirty' if modified) or 'unknown'."""
    root = Path(repo_root).resolve() if repo_root is not None else _REPO_ROOT.resolve()
    cache_key = str(root)
    now = time.monotonic()
    cached = _CODE_REV_CACHE.get(cache_key)
    if cached is not None and (now - cached[0]) < _CODE_REV_TTL_S:
        return cached[1]

    if not (root / ".git").exists():
        _CODE_REV_CACHE[cache_key] = (now, "unknown")
        return "unknown"

    rev = "unknown"
    try:
        head_proc = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if head_proc.returncode == 0:
            short_sha = head_proc.stdout.strip()
            if short_sha:
                status_proc = subprocess.run(
                    ["git", "status", "--porcelain", "--untracked-files=no"],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    timeout=2.0,
                    check=False,
                )
                if status_proc.returncode == 0 and status_proc.stdout.strip():
                    rev = f"{short_sha}-dirty"
                else:
                    rev = short_sha
    except (OSError, subprocess.SubprocessError):
        rev = "unknown"

    _CODE_REV_CACHE[cache_key] = (now, rev)
    return rev


def compute_bytes_sha256(data: Optional[bytes]) -> str:
    """Return hex SHA-256 of bytes, or 'unknown' if unavailable."""
    if data is None:
        return "unknown"
    return hashlib.sha256(data).hexdigest()


def compute_file_sha256(path: Optional[Union[str, Path]]) -> str:
    """Return hex SHA-256 of a file, or 'unknown' if missing/unreadable."""
    if path is None:
        return "unknown"
    try:
        p = Path(path)
        if not p.is_file():
            return "unknown"
        h = hashlib.sha256()
        with p.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unknown"


def _extract_page_id_from_name(name: str) -> str:
    if not name or name == "-":
        return "unknown"
    s = name.strip()
    m = re.match(r"^(?:page[_\s-]*)?(\d{1,3})(?:[_\s-].*)?$", os.path.splitext(os.path.basename(s))[0], re.IGNORECASE)
    if m:
        return str(int(m.group(1)))
    return "unknown"


def resolve_input_metadata(
    target: Optional[str] = None,
    corpus_dir: Optional[Union[str, Path]] = None,
    resolved_path: Optional[Union[str, Path]] = None,
    raw_payload: Optional[Union[str, bytes]] = None,
    method: Optional[str] = None,
) -> Dict[str, str]:
    """Resolve canonical page_id, sanitized input_file, and input_sha256."""
    c_root = Path(corpus_dir).resolve() if corpus_dir is not None else (_REPO_ROOT / "corpus").resolve()
    chosen_file: Optional[Path] = None
    page_id = "unknown"

    if resolved_path is not None:
        rp = Path(resolved_path)
        if rp.is_file():
            chosen_file = rp.resolve()

    if chosen_file is None and method == "solve" and target is not None:
        try:
            from ciphers.solved_pages import resolve_solved_page

            sp = resolve_solved_page(target)
            if sp is not None and sp.chunks:
                chunk_idx = int(sp.chunks[0])
                cand = c_root / f"page_{chunk_idx:02d}_runes.md"
                if cand.is_file():
                    chosen_file = cand.resolve()
                page_id = str(chunk_idx)
        except Exception:
            pass

    if chosen_file is None and target is not None and target != "-":
        t_str = str(target).strip()
        if t_str:
            direct = Path(t_str)
            if direct.is_file():
                chosen_file = direct.resolve()
            elif (c_root / t_str).is_file():
                chosen_file = (c_root / t_str).resolve()
            else:
                solved_m = re.match(r"^(?:page[_\s-]*)?(\d+)[_\s-]solved(?:\.md|\.txt)?$", os.path.basename(t_str), re.IGNORECASE)
                if solved_m:
                    num = int(solved_m.group(1))
                    for ext in (".md", ".txt"):
                        cand = c_root / f"page_{num:02d}_solved{ext}"
                        if cand.is_file():
                            chosen_file = cand.resolve()
                            break
                else:
                    extracted = _extract_page_id_from_name(t_str)
                    if extracted != "unknown":
                        num = int(extracted)
                        for suffix in ("_runes.md", "_runes.txt", ".md", ".txt"):
                            cand = c_root / f"page_{num:02d}{suffix}"
                            if cand.is_file():
                                chosen_file = cand.resolve()
                                break

    if chosen_file is not None:
        extracted = _extract_page_id_from_name(chosen_file.name)
        if extracted != "unknown":
            page_id = extracted
        elif target is not None:
            page_id = _extract_page_id_from_name(str(target))
        return {
            "page_id": page_id,
            "input_file": sanitize_path_for_log(chosen_file),
            "input_sha256": compute_file_sha256(chosen_file),
        }

    if raw_payload is not None or target == "-":
        payload_bytes = raw_payload.encode("utf-8") if isinstance(raw_payload, str) else raw_payload
        if target is not None and target != "-":
            page_id = _extract_page_id_from_name(str(target))
        return {
            "page_id": page_id,
            "input_file": "unknown",
            "input_sha256": compute_bytes_sha256(payload_bytes),
        }

    if target is not None:
        page_id = _extract_page_id_from_name(str(target))

    return {
        "page_id": page_id,
        "input_file": "unknown",
        "input_sha256": "unknown",
    }


def _extract_scores(result: Any) -> Dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    if isinstance(result.get("scores"), dict) and result["scores"]:
        return {
            str(k): v
            for k, v in result["scores"].items()
            if isinstance(v, (int, float, bool, str)) or v is None
        }

    scalar_types = (int, float, bool, str)
    score_keys = (
        "score",
        "best_score",
        "top_score",
        "ioc",
        "chi2",
        "english_score",
        "verified",
        "all_passed",
        "passed_count",
        "total_pages",
        "candidates_count",
        "trials",
        "elapsed_ms",
        "offset",
        "f_skip",
        "rune_count",
        "early_exit",
        "total_page_tested_words",
        "tested_count",
        "skipped_dedup",
        "passed",
        "best_z_score",
        "best_register",
        "prime_sum",
        "totient",
        "is_prime",
    )
    scores: Dict[str, Any] = {}
    for k in score_keys:
        if k in result and isinstance(result[k], scalar_types):
            scores[k] = result[k]

    winner = result.get("winner")
    if isinstance(winner, dict):
        if "score" in winner and isinstance(winner["score"], scalar_types):
            scores["score"] = winner["score"]
        for wk in ("blended_score", "method", "key_latin"):
            if wk in winner and isinstance(winner[wk], scalar_types):
                scores[wk] = winner[wk]
        sig = winner.get("significance")
        if isinstance(sig, dict):
            for sk in ("z_score", "p_adj", "is_statistically_significant"):
                if sk in sig and isinstance(sig[sk], scalar_types):
                    scores[sk] = sig[sk]

    metrics = result.get("metrics")
    if isinstance(metrics, dict):
        for mk in ("ioc", "chi_squared", "word_ratio", "verdict"):
            if mk in metrics and isinstance(metrics[mk], scalar_types):
                scores[mk] = metrics[mk]

    candidates = result.get("candidates")
    if isinstance(candidates, list):
        if "candidates_count" not in scores:
            scores["candidates_count"] = len(candidates)
        if candidates and isinstance(candidates[0], dict) and "score" not in scores:
            top_score = candidates[0].get("score")
            if isinstance(top_score, scalar_types):
                scores["top_candidate_score"] = top_score

    for nist_key, out_key in (
        ("matrix_rank", "matrix_rank_p_value"),
        ("spectral_blue_noise", "spectral_blue_noise_p_value"),
    ):
        sub = result.get(nist_key)
        if isinstance(sub, dict) and isinstance(sub.get("p_value"), scalar_types):
            scores[out_key] = sub["p_value"]

    if "pages" in result and isinstance(result["pages"], list) and "total_pages" not in scores:
        scores["total_pages"] = len(result["pages"])
    return scores


def _extract_output_refs(
    result: Any,
    run_id: str,
    resolved_db: str,
    explicit_output_path: Optional[Union[str, Path]] = None,
) -> List[str]:
    refs: List[str] = [
        f"ledger_db:{sanitize_path_for_log(resolved_db)}",
        f"experiment_runs:{run_id}",
    ]
    if explicit_output_path is not None:
        s_out = sanitize_path_for_log(explicit_output_path)
        if s_out != "unknown":
            refs.append(s_out)
    if isinstance(result, dict):
        for key, prefix in (
            ("output_path", ""),
            ("sweep_id", "sweep_summaries:"),
            ("attempt_id", "canonical_attempts:"),
            ("canonical_key", "canonical_attempts:"),
        ):
            val = result.get(key)
            if val is not None and val != "":
                if prefix:
                    refs.append(f"{prefix}{val}")
                else:
                    s_val = sanitize_path_for_log(str(val))
                    if s_val != "unknown":
                        refs.append(s_val)
    seen: Set[str] = set()
    deduped: List[str] = []
    for r in refs:
        if r not in seen:
            seen.add(r)
            deduped.append(r)
    return deduped


class ExperimentRunRecorder:
    """Handle for finalizing an active experiment run."""

    def __init__(
        self,
        run_id: str,
        method: str,
        db_path: Optional[str],
        started_mono: float,
        enabled: bool = True,
        is_nested: bool = False,
    ) -> None:
        self.run_id = run_id
        self.method = method
        self.db_path = db_path
        self._started_mono = started_mono
        self.enabled = enabled
        self.is_nested = is_nested
        self._finalized = False

    def _write_final_state(
        self,
        outcome: str,
        exit_code: int,
        error_message: Optional[str] = None,
        scores: Optional[Dict[str, Any]] = None,
        output_refs: Optional[List[str]] = None,
    ) -> None:
        if not self.enabled or self.is_nested or self._finalized:
            return
        self._finalized = True
        finished_at = datetime.now(timezone.utc).isoformat()
        duration_ms = round((time.monotonic() - self._started_mono) * 1000.0, 3)
        resolved_db = _resolve_db_path(self.db_path)
        refs = output_refs if output_refs is not None else [
            f"ledger_db:{sanitize_path_for_log(resolved_db)}",
            f"experiment_runs:{self.run_id}",
        ]
        try:
            conn = _connect(self.db_path)
            try:
                with conn:
                    conn.execute(
                        """
                        UPDATE experiment_runs
                        SET finished_at = ?,
                            duration_ms = ?,
                            outcome = ?,
                            exit_code = ?,
                            error_message = ?,
                            scores_json = ?,
                            output_refs_json = ?
                        WHERE run_id = ?
                        """,
                        (
                            finished_at,
                            duration_ms,
                            outcome,
                            int(exit_code),
                            error_message,
                            json.dumps(scores or {}, sort_keys=True, separators=(",", ":")),
                            json.dumps(refs, separators=(",", ":")),
                            self.run_id,
                        ),
                    )
            finally:
                conn.close()
        except (sqlite3.Error, OSError) as exc:
            _debug_log(f"failed to finalize run {self.run_id}: {exc}")

    def finalize_from_result(
        self,
        result: Any,
        explicit_output_path: Optional[Union[str, Path]] = None,
    ) -> None:
        """Finalize run outcome, scores, and output refs from a command result dict."""
        if not self.enabled or self.is_nested or self._finalized:
            return
        resolved_db = _resolve_db_path(self.db_path)
        scores = _extract_scores(result)
        refs = _extract_output_refs(result, self.run_id, resolved_db, explicit_output_path)

        outcome = "completed"
        exit_code = 0
        error_message: Optional[str] = None

        if isinstance(result, dict):
            if result.get("cancelled") is True:
                outcome = "interrupted"
                exit_code = 130
                error_message = str(result.get("error") or "Cancelled")
            elif result.get("error"):
                outcome = "failed"
                exit_code = 1
                error_message = str(result.get("error"))
            elif self.method == "solve" and (
                result.get("verified") is False or result.get("all_passed") is False
            ):
                outcome = "failed"
                exit_code = 1
                error_message = "Verification failed"

        self._write_final_state(
            outcome=outcome,
            exit_code=exit_code,
            error_message=error_message,
            scores=scores,
            output_refs=refs,
        )


@contextlib.contextmanager
def record_experiment_run(
    entry_point: str,
    method: str,
    command: str = "unknown",
    parameters: Optional[Dict[str, Any]] = None,
    target: Optional[str] = None,
    page_id: Optional[str] = None,
    input_file: Optional[str] = None,
    input_sha256: Optional[str] = None,
    db_path: Optional[str] = None,
    enabled: bool = True,
) -> Iterator[ExperimentRunRecorder]:
    """Context manager recording an experiment run lifecycle into experiment_runs."""
    if not enabled:
        yield ExperimentRunRecorder(run_id="disabled", method=method, db_path=db_path, started_mono=time.monotonic(), enabled=False)
        return

    outer_id = _ACTIVE_RUN_ID.get()
    if outer_id is not None:
        yield ExperimentRunRecorder(
            run_id=outer_id,
            method=method,
            db_path=db_path,
            started_mono=time.monotonic(),
            enabled=False,
            is_nested=True,
        )
        return

    now_dt = datetime.now(timezone.utc)
    started_at = now_dt.isoformat()
    started_mono = time.monotonic()

    resolved_meta = resolve_input_metadata(target=target, method=method)
    eff_page_id = canonical_page(page_id) if page_id is not None else resolved_meta["page_id"]
    eff_input_file = sanitize_path_for_log(input_file) if input_file is not None else resolved_meta["input_file"]
    eff_input_sha = input_sha256 if input_sha256 is not None else resolved_meta["input_sha256"]
    eff_command = command or "unknown"
    params_json = json.dumps(parameters or {}, sort_keys=True, separators=(",", ":"))
    code_rev = resolve_code_revision()

    nonce = next(_RUN_NONCE)
    id_material = f"{now_dt.isoformat()}:{os.getpid()}:{nonce}:{entry_point}:{method}:{eff_page_id}:{eff_input_file}:{params_json}"
    digest12 = hashlib.sha256(id_material.encode("utf-8")).hexdigest()[:12]
    run_id = f"run-{now_dt.strftime('%Y%m%dT%H%M%SZ')}-{digest12}"

    recorder = ExperimentRunRecorder(
        run_id=run_id,
        method=method,
        db_path=db_path,
        started_mono=started_mono,
        enabled=True,
    )

    try:
        conn = _connect(db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO experiment_runs (
                        run_id, schema_version, started_at, outcome,
                        entry_point, command, method, parameters_json,
                        page_id, input_file, input_sha256, code_revision,
                        scores_json, output_refs_json
                    ) VALUES (?, 1, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?, '{}', '[]')
                    """,
                    (
                        run_id,
                        started_at,
                        entry_point,
                        eff_command,
                        method,
                        params_json,
                        eff_page_id,
                        eff_input_file,
                        eff_input_sha,
                        code_rev,
                    ),
                )
        finally:
            conn.close()
    except (sqlite3.Error, OSError) as exc:
        _debug_log(f"failed to insert running row for {run_id}: {exc}")

    token = _ACTIVE_RUN_ID.set(run_id)
    prev_sigterm = None
    installed_sigterm = False
    if threading.current_thread() is threading.main_thread():
        try:
            prev_sigterm = signal.getsignal(signal.SIGTERM)

            def _sigterm_handler(_signum: int, _frame: Any) -> None:
                raise _SigTermInterrupt()

            signal.signal(signal.SIGTERM, _sigterm_handler)
            installed_sigterm = True
        except (ValueError, OSError):
            installed_sigterm = False

    try:
        yield recorder
        if not recorder._finalized:
            recorder._write_final_state(outcome="completed", exit_code=0)
    except _SigTermInterrupt:
        recorder._write_final_state(
            outcome="interrupted",
            exit_code=143,
            error_message="Terminated by SIGTERM",
        )
        raise SystemExit(143)
    except KeyboardInterrupt:
        recorder._write_final_state(
            outcome="interrupted",
            exit_code=130,
            error_message="Interrupted by user",
        )
        raise
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        if not recorder._finalized:
            if code == 0:
                recorder._write_final_state(outcome="completed", exit_code=0)
            elif code in (130, 143):
                recorder._write_final_state(
                    outcome="interrupted",
                    exit_code=code,
                    error_message=f"Exited with signal code {code}",
                )
            else:
                recorder._write_final_state(
                    outcome="failed",
                    exit_code=code,
                    error_message=str(exc) or f"SystemExit({code})",
                )
        raise
    except Exception as exc:
        recorder._write_final_state(
            outcome="failed",
            exit_code=1,
            error_message=f"{type(exc).__name__}: {exc}",
        )
        raise
    finally:
        if installed_sigterm:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (ValueError, OSError):
                pass
        _ACTIVE_RUN_ID.reset(token)
        if os.environ.get("TRITHEMIUS_AUTO_EXPORT_VAULT") == "1" and recorder._finalized:
            try:
                export_experiments_to_vault(db_path=db_path, run_ids=[run_id])
            except Exception as exc:
                _debug_log(f"auto-export failed for {run_id}: {exc}")


# ---------------------------------------------------------------------------
# Obsidian Vault Markdown Export
# ---------------------------------------------------------------------------

def _split_frontmatter(text: str) -> Tuple[Optional[str], str]:
    """Split leading YAML frontmatter from body, returning (fm_text_or_None, body)."""
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return None, text
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return None, text
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            fm = "".join(lines[1:idx])
            body = "".join(lines[idx + 1 :])
            return fm, body
    return None, text


def _parse_frontmatter_blocks(fm_text: str) -> List[Tuple[str, str]]:
    """Parse top-level YAML frontmatter keys preserving multiline blocks verbatim."""
    blocks: List[Tuple[str, List[str]]] = []
    current_key: Optional[str] = None
    current_lines: List[str] = []
    for line in fm_text.splitlines(keepends=True):
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:(.*)$", line)
        if m and not line[0].isspace():
            if current_key is not None:
                blocks.append((current_key, current_lines))
            current_key = m.group(1)
            current_lines = [line]
        elif current_key is not None:
            current_lines.append(line)
    if current_key is not None:
        blocks.append((current_key, current_lines))
    return [(k, "".join(v)) for k, v in blocks]


def _extract_scalar_from_block(block: str) -> str:
    first_line = block.splitlines()[0]
    _, val = first_line.split(":", 1)
    val = val.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        if val[0] == '"':
            try:
                return str(json.loads(val))
            except Exception:
                return val[1:-1]
        return val[1:-1]
    return val


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return '"unknown"'
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


def _scan_vault_notes(folder: Path) -> Dict[str, Dict[str, Any]]:
    """Scan *.md files in a vault subfolder, returning stem -> metadata."""
    notes: Dict[str, Dict[str, Any]] = {}
    if not folder.is_dir():
        return notes
    for p in sorted(folder.glob("*.md")):
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            continue
        fm_text, _ = _split_frontmatter(text)
        meta: Dict[str, Any] = {"path": p, "stem": p.stem}
        if fm_text:
            for k, blk in _parse_frontmatter_blocks(fm_text):
                meta[k] = _extract_scalar_from_block(blk)
        notes[p.stem] = meta
    return notes


def _scan_existing_experiments(exp_dir: Path) -> Dict[str, Path]:
    """Map frontmatter run_id -> existing file path so renamed notes update in place."""
    mapping: Dict[str, Path] = {}
    if not exp_dir.is_dir():
        return mapping
    for p in sorted(exp_dir.glob("*.md")):
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            continue
        fm_text, _ = _split_frontmatter(text)
        if not fm_text:
            continue
        for k, blk in _parse_frontmatter_blocks(fm_text):
            if k == "run_id":
                rid = _extract_scalar_from_block(blk).strip()
                if rid:
                    mapping[rid] = p
                break
    return mapping


def _resolve_page_links(
    page_id: str,
    input_file: str,
    input_sha256: str,
    pages_notes: Dict[str, Dict[str, Any]],
    sources_notes: Dict[str, Dict[str, Any]],
) -> Tuple[str, Optional[str]]:
    """Return (page_display_with_safe_links, optional_warning_callout)."""
    runes_p56 = _REPO_ROOT / "corpus" / "page_56_runes.md"
    solved_p56 = _REPO_ROOT / "corpus" / "page_56_solved.md"
    runes_p56_sha = compute_file_sha256(runes_p56)
    solved_p56_sha = compute_file_sha256(solved_p56)

    norm_input = (input_file or "").replace("\\", "/")
    is_p56_solved = (
        norm_input.endswith("page_56_solved.md")
        or (solved_p56_sha != "unknown" and input_sha256 == solved_p56_sha)
    )
    if is_p56_solved:
        numbering_link = "[[Corpus and page numbering]]" if "Corpus and page numbering" in sources_notes else "`Corpus and page numbering`"
        warn = (
            "> [!warning] Page 56 source distinction\n"
            f"> This run used `{norm_input or 'page_56_solved.md'}` (a solved-page source), NOT `corpus/page_56_runes.md` / `Page 56 - transcript 56`. "
            f"See {numbering_link}."
        )
        return f"`{norm_input or 'corpus/page_56_solved.md'}` (distinct solved-page source; see {numbering_link})", warn

    is_p56_runes = (
        norm_input.endswith("page_56_runes.md")
        or (runes_p56_sha != "unknown" and input_sha256 == runes_p56_sha)
    )
    if is_p56_runes:
        parts: List[str] = []
        if "Page 56 - transcript 56" in pages_notes:
            parts.append("[[Page 56 - transcript 56]]")
        else:
            parts.append("Page 56 (corpus/page_56_runes.md)")
        if "Corpus and page numbering" in sources_notes:
            parts.append("([[Corpus and page numbering]])")
        return " ".join(parts), None

    if page_id and page_id != "unknown":
        matches = [
            stem
            for stem, meta in pages_notes.items()
            if str(meta.get("page", "")).strip() == str(page_id).strip() and stem != "Page 56 - transcript 56"
        ]
        if len(matches) == 1:
            return f"[[{matches[0]}]]", None
        return f"Page {page_id}", None

    return "unknown", None


def _resolve_method_links(
    method: str,
    methods_notes: Dict[str, Dict[str, Any]],
    sources_notes: Dict[str, Dict[str, Any]],
    hypotheses_notes: Dict[str, Dict[str, Any]],
) -> List[str]:
    m_low = (method or "").strip().lower()
    links: List[str] = []

    if m_low in ("totient-stream", "totient", "totient-stream-script"):
        if "Totient stream method" in methods_notes:
            links.append("[[Totient stream method]]")
        else:
            links.append(method or "unknown")
        return links

    if m_low == "page56-cryptanalysis":
        if "Totient stream method" in methods_notes:
            links.append("[[Totient stream method]]")
        if "Page 56 research script" in sources_notes:
            links.append("[[Page 56 research script]]")
        if "Offset totient keystream hypothesis" in hypotheses_notes:
            links.append("[[Offset totient keystream hypothesis]]")
        return links or [method]

    matches = [
        stem
        for stem, meta in methods_notes.items()
        if stem.lower() == m_low or str(meta.get("method", "")).strip().lower() == m_low
    ]
    if len(matches) == 1:
        return [f"[[{matches[0]}]]"]
    return [method or "unknown"]


def _render_experiment_markdown(
    row: Dict[str, Any],
    existing_text: Optional[str],
    pages_notes: Dict[str, Dict[str, Any]],
    methods_notes: Dict[str, Dict[str, Any]],
    hypotheses_notes: Dict[str, Dict[str, Any]],
    sources_notes: Dict[str, Dict[str, Any]],
) -> str:
    run_id = str(row["run_id"])
    outcome = str(row.get("outcome") or "unknown")
    finished_at = row.get("finished_at") if row.get("finished_at") is not None else "unknown"
    duration_ms = row.get("duration_ms") if row.get("duration_ms") is not None else "unknown"
    exit_code = row.get("exit_code") if row.get("exit_code") is not None else "unknown"
    error_message = row.get("error_message") or ""
    page_id = str(row.get("page_id") or "unknown")
    input_file = str(row.get("input_file") or "unknown")
    input_sha256 = str(row.get("input_sha256") or "unknown")
    method = str(row.get("method") or "unknown")

    managed_order = [
        ("type", "experiment"),
        ("run_id", run_id),
        ("schema_version", int(row.get("schema_version") or 1)),
        ("status", outcome),
        ("outcome", outcome),
        ("entry_point", str(row.get("entry_point") or "unknown")),
        ("method", method),
        ("page_id", page_id),
        ("started_at", str(row.get("started_at") or "unknown")),
        ("finished_at", finished_at),
        ("duration_ms", duration_ms),
        ("exit_code", exit_code),
        ("code_revision", str(row.get("code_revision") or "unknown")),
        ("input_file", input_file),
        ("input_sha256", input_sha256),
    ]
    managed_keys = {k for k, _ in managed_order}

    custom_blocks: List[str] = []
    human_section = f"{_HUMAN_HEADING}\n"
    if existing_text is not None:
        old_fm, old_body = _split_frontmatter(existing_text)
        if old_fm is not None:
            for k, blk in _parse_frontmatter_blocks(old_fm):
                if k not in managed_keys:
                    custom_blocks.append(blk if blk.endswith("\n") else blk + "\n")
        if _START_MARKER in old_body and _END_MARKER in old_body:
            after_end = old_body.split(_END_MARKER, 1)[1]
            idx_human = after_end.find(_HUMAN_HEADING)
            if idx_human != -1:
                human_section = after_end[idx_human:]
            else:
                stripped = after_end.lstrip("\r\n")
                human_section = f"{_HUMAN_HEADING}\n{stripped}" if stripped else f"{_HUMAN_HEADING}\n"
        else:
            prior_body = old_body if old_fm is not None else existing_text
            if prior_body:
                human_section = f"{_HUMAN_HEADING}\n\n{prior_body.lstrip()}"
                if not human_section.endswith("\n"):
                    human_section += "\n"

    fm_lines = ["---\n"]
    for k, v in managed_order:
        fm_lines.append(f"{k}: {_yaml_scalar(v)}\n")
    for blk in custom_blocks:
        fm_lines.append(blk)
    fm_lines.append("---\n")

    page_display, page_warning = _resolve_page_links(
        page_id=page_id,
        input_file=input_file,
        input_sha256=input_sha256,
        pages_notes=pages_notes,
        sources_notes=sources_notes,
    )
    method_links = _resolve_method_links(
        method=method,
        methods_notes=methods_notes,
        sources_notes=sources_notes,
        hypotheses_notes=hypotheses_notes,
    )

    try:
        params_pretty = json.dumps(json.loads(row.get("parameters_json") or "{}"), indent=2, sort_keys=True)
    except Exception:
        params_pretty = str(row.get("parameters_json") or "{}")
    try:
        parsed_scores = json.loads(row.get("scores_json") or "{}")
    except Exception:
        parsed_scores = None
    if isinstance(parsed_scores, dict) and not parsed_scores:
        scores_block = ["unknown"]
    elif parsed_scores is not None:
        scores_block = ["```json", json.dumps(parsed_scores, indent=2, sort_keys=True), "```"]
    else:
        scores_block = ["```json", str(row.get("scores_json") or "{}"), "```"]
    try:
        refs_list = json.loads(row.get("output_refs_json") or "[]")
    except Exception:
        refs_list = []

    body_lines: List[str] = [
        _START_MARKER,
        f"# Experiment `{run_id}`",
        "",
    ]
    if page_warning:
        body_lines.extend([page_warning, ""])
    body_lines.extend([
        "## Summary",
        f"- **Outcome**: `{outcome}` (exit code: `{exit_code}`)",
        f"- **Entry point**: `{row.get('entry_point') or 'unknown'}`",
        f"- **Method**: {', '.join(method_links)}",
        f"- **Page / Input**: {page_display}",
        f"- **Started at**: `{row.get('started_at') or 'unknown'}`",
        f"- **Finished at**: `{finished_at}`",
        f"- **Duration (ms)**: `{duration_ms}`",
        f"- **Code revision**: `{row.get('code_revision') or 'unknown'}`",
        f"- **Input file**: `{input_file}`",
        f"- **Input SHA-256**: `{input_sha256}`",
        f"- **Command**: `{row.get('command') or 'unknown'}`",
    ])
    if error_message:
        body_lines.append(f"- **Error**: `{error_message}`")
    body_lines.extend([
        "",
        "## Parameters",
        "```json",
        params_pretty,
        "```",
        "",
        "## Scores",
        *scores_block,
        "",
        "## Output References",
    ])
    if refs_list:
        for ref in refs_list:
            body_lines.append(f"- `{ref}`")
    else:
        body_lines.append("- `none`")
    body_lines.extend(["", _END_MARKER, ""])

    return "".join(fm_lines) + "\n".join(body_lines) + human_section


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target.parent),
            prefix=f".{target.stem}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = tf.name
            tf.write(content)
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _sweep_row_to_run_dict(sweep: sqlite3.Row) -> Dict[str, Any]:
    s = dict(sweep)
    sweep_id = s.get("sweep_id")
    page = str(s.get("page") or "unknown")
    family = str(s.get("cipher_family") or "unknown")
    digest_raw = f"{sweep_id}:{page}:{family}:{s.get('batch_digest') or ''}:{s.get('created_at') or ''}"
    digest12 = hashlib.sha256(digest_raw.encode("utf-8")).hexdigest()[:12]
    run_id = f"sweep-{sweep_id}-{digest12}"
    return {
        "run_id": run_id,
        "schema_version": 1,
        "started_at": s.get("created_at") or "unknown",
        "finished_at": s.get("created_at") or "unknown",
        "duration_ms": s.get("runtime_ms") if s.get("runtime_ms") is not None else "unknown",
        "outcome": s.get("status") or "completed",
        "exit_code": 0,
        "error_message": None,
        "entry_point": "sweep_summaries",
        "command": "unknown",
        "method": family,
        "parameters_json": s.get("metadata_json") or "{}",
        "page_id": canonical_page(page) if page != "unknown" else "unknown",
        "input_file": "unknown",
        "input_sha256": "unknown",
        "code_revision": "unknown",
        "scores_json": json.dumps(
            {
                "trials_n": s.get("trials_n", 0),
                "seed": s.get("seed", 0),
                "completed_offsets": s.get("completed_offsets", 0),
            },
            sort_keys=True,
        ),
        "output_refs_json": json.dumps([f"sweep_summaries:{sweep_id}"]),
    }


def export_experiments_to_vault(
    db_path: Optional[str] = None,
    vault_dir: Optional[str] = None,
    run_ids: Optional[Sequence[str]] = None,
    method: Optional[str] = None,
    outcome: Optional[str] = None,
    since: Optional[str] = None,
    include_sweeps: bool = False,
) -> Dict[str, Any]:
    """Export experiment_runs (and optionally sweep_summaries) to Obsidian vault Markdown."""
    resolved_db = _resolve_db_path(db_path)
    resolved_vault = Path(vault_dir).expanduser().resolve() if vault_dir is not None else get_vault_dir()
    summary: Dict[str, Any] = {
        "db_path": sanitize_path_for_log(resolved_db),
        "vault_dir": sanitize_path_for_log(resolved_vault),
        "exported_runs": 0,
        "exported_sweeps": 0,
        "files": [],
    }
    if not os.path.exists(resolved_db):
        return summary

    uri = Path(resolved_db).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        tables = {
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        run_rows: List[Dict[str, Any]] = []
        if "experiment_runs" in tables:
            clauses: List[str] = []
            params: List[Any] = []
            if run_ids:
                placeholders = ",".join("?" for _ in run_ids)
                clauses.append(f"run_id IN ({placeholders})")
                params.extend(str(r) for r in run_ids)
            if method:
                clauses.append("method = ?")
                params.append(method)
            if outcome:
                clauses.append("outcome = ?")
                params.append(outcome)
            if since:
                clauses.append("started_at >= ?")
                params.append(since)
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            sql = f"SELECT * FROM experiment_runs {where_sql} ORDER BY started_at ASC, run_id ASC"
            run_rows = [dict(r) for r in conn.execute(sql, params).fetchall()]

        sweep_rows: List[Dict[str, Any]] = []
        if include_sweeps and "sweep_summaries" in tables:
            s_clauses: List[str] = []
            s_params: List[Any] = []
            if method:
                s_clauses.append("cipher_family = ?")
                s_params.append(method)
            if outcome:
                s_clauses.append("status = ?")
                s_params.append(outcome)
            if since:
                s_clauses.append("created_at >= ?")
                s_params.append(since)
            s_where = f"WHERE {' AND '.join(s_clauses)}" if s_clauses else ""
            s_sql = f"SELECT * FROM sweep_summaries {s_where} ORDER BY sweep_id ASC"
            for sr in conn.execute(s_sql, s_params).fetchall():
                converted = _sweep_row_to_run_dict(sr)
                if run_ids and converted["run_id"] not in set(run_ids):
                    continue
                sweep_rows.append(converted)
    finally:
        conn.close()

    exp_dir = resolved_vault / "Experiments"
    existing_by_id = _scan_existing_experiments(exp_dir)
    pages_notes = _scan_vault_notes(resolved_vault / "Pages")
    methods_notes = _scan_vault_notes(resolved_vault / "Methods")
    hypotheses_notes = _scan_vault_notes(resolved_vault / "Hypotheses")
    sources_notes = _scan_vault_notes(resolved_vault / "Sources")

    for is_sweep, row in [(False, r) for r in run_rows] + [(True, s) for s in sweep_rows]:
        rid = str(row["run_id"])
        target_path = existing_by_id.get(rid, exp_dir / f"{rid}.md")
        existing_text: Optional[str] = None
        if target_path.is_file():
            try:
                existing_text = target_path.read_text(encoding="utf-8")
            except OSError:
                existing_text = None
        rendered = _render_experiment_markdown(
            row=row,
            existing_text=existing_text,
            pages_notes=pages_notes,
            methods_notes=methods_notes,
            hypotheses_notes=hypotheses_notes,
            sources_notes=sources_notes,
        )
        _atomic_write_text(target_path, rendered)
        existing_by_id[rid] = target_path
        summary["files"].append(sanitize_path_for_log(target_path))
        if is_sweep:
            summary["exported_sweeps"] += 1
        else:
            summary["exported_runs"] += 1

    return summary
