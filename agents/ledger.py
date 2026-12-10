"""
Ledger — hypothesis tracking module.
Named for the practice of keeping a lab notebook: prevents the crew (or you)
from wasting cycles re-trying approaches that have already failed.

Cicada 3301's Liber Primus has been attacked by thousands of solvers for
over a decade. Without a persistent record, an AI crew will happily
re-suggest "try a Caesar shift" or "try key=LIBERPRIMUS" for the hundredth
time. This module makes every attempt durable and checkable.

Features Level 1 Canonical Deduplication:
- Canonical JSON parameters (sorted keys, compact separators)
- Normalized page representation
- SHA-256 canonical keys for O(1) deduplication
- Preserved historical attempts with safe backup migration
"""

import array
import bisect
import heapq
import logging
import sqlite3
import os
import re
import json
import hashlib
import math
import struct
import sys
import uuid
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Union, Optional, List, Dict, Any, Sequence, Set, Tuple

_DEFAULT_DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "vectordb", "ledger.sqlite3"))
_logger = logging.getLogger(__name__)
_DEFAULT_VECTOR_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "vectordb"))
_INIT_DB_PATH = os.environ.get("TRITHEMIUS_LEDGER_DB") or _DEFAULT_DB_PATH
_INIT_VECTOR_DIR = os.path.dirname(os.path.abspath(_INIT_DB_PATH)) if os.environ.get("TRITHEMIUS_LEDGER_DB") else _DEFAULT_VECTOR_DIR

DB_PATH = _INIT_DB_PATH
VECTOR_DIR = _INIT_VECTOR_DIR


def get_db_path() -> str:
    """Resolve active SQLite ledger path, honoring TRITHEMIUS_LEDGER_DB and DB_PATH patches."""
    if DB_PATH != _INIT_DB_PATH:
        return DB_PATH
    return os.environ.get("TRITHEMIUS_LEDGER_DB") or _DEFAULT_DB_PATH


def _resolve_db_path(db_path: Optional[str]) -> str:
    return db_path if db_path is not None else get_db_path()


def _resolve_db_from_dir(db_dir: Optional[str]) -> str:
    if db_dir is None or db_dir == VECTOR_DIR or db_dir == _DEFAULT_VECTOR_DIR:
        return get_db_path()
    return os.path.join(db_dir, "ledger.sqlite3")


def backup_ledger(db_path: Optional[str] = None) -> Optional[str]:
    """Create a timestamped backup of ledger.sqlite3 using SQLite backup API."""
    resolved = _resolve_db_path(db_path)
    if not os.path.exists(resolved):
        return None
    try:
        parent = os.path.dirname(os.path.abspath(resolved))
        if parent:
            os.makedirs(parent, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = f"{resolved}.{ts}.bak"
        src_conn = sqlite3.connect(resolved)
        dst_conn = sqlite3.connect(backup_path)
        with dst_conn:
            src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()
        return backup_path
    except Exception:
        return None


def _connect(db_path: Optional[str] = None) -> sqlite3.Connection:
    resolved = _resolve_db_path(db_path)
    parent = os.path.dirname(os.path.abspath(resolved))
    if parent:
        os.makedirs(parent, exist_ok=True)
    db_exists = os.path.exists(resolved)

    # Check if migration backup is needed before DDL changes
    if db_exists and os.path.getsize(resolved) > 0:
        chk = None
        try:
            chk = sqlite3.connect(resolved, timeout=5.0)
            user_tables = {
                r[0]
                for r in chk.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            if user_tables and (
                "canonical_attempts" not in user_tables or "experiment_runs" not in user_tables
            ):
                chk.close()
                chk = None
                backup_ledger(resolved)
            elif user_tables:
                need_col_backup = False
                for tbl in ("canonical_attempts", "batch_page_checkpoints"):
                    if tbl in user_tables:
                        t_cols = {r[1] for r in chk.execute(f"PRAGMA table_info({tbl})").fetchall()}
                        if "interrupter_mode" not in t_cols or "unicity_status" not in t_cols:
                            need_col_backup = True
                            break
                if need_col_backup:
                    chk.close()
                    chk = None
                    backup_ledger(resolved)
        except Exception:
            pass
        finally:
            if chk is not None:
                chk.close()

    conn = sqlite3.connect(resolved, timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.OperationalError:
        pass

    # Legacy attempts table preserved for full backward compatibility
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            page TEXT NOT NULL,
            method TEXT NOT NULL,
            key TEXT,
            result TEXT,
            success INTEGER NOT NULL DEFAULT 0,
            notes TEXT,
            timestamp TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_page_method_key
        ON attempts (page, method, key)
    """)

    # Level 1 Canonical attempts table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS canonical_attempts (
            attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
            page TEXT NOT NULL,
            method TEXT NOT NULL,
            method_version INTEGER NOT NULL DEFAULT 1,
            parameters_json TEXT NOT NULL,
            input_digest TEXT NOT NULL,
            canonical_key TEXT NOT NULL UNIQUE,
            score REAL NOT NULL,
            scorer_version INTEGER NOT NULL DEFAULT 1,
            passed_gatekeeper BOOLEAN NOT NULL DEFAULT 0,
            result_preview TEXT,
            interrupter_mode TEXT NOT NULL DEFAULT 'NONE',
            unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_canonical_key
        ON canonical_attempts (canonical_key)
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_canonical_page_method
        ON canonical_attempts (page, method)
    """)
    try:
        cur = conn.execute("PRAGMA table_info(canonical_attempts)")
        cols = [r[1] for r in cur.fetchall()]
        if "word" not in cols:
            conn.execute("ALTER TABLE canonical_attempts ADD COLUMN word TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_canonical_page_word ON canonical_attempts (page, word)")
        if "fingerprint" not in cols:
            conn.execute("ALTER TABLE canonical_attempts ADD COLUMN fingerprint TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_canonical_fingerprint ON canonical_attempts (fingerprint)")
        if "interrupter_mode" not in cols:
            conn.execute("ALTER TABLE canonical_attempts ADD COLUMN interrupter_mode TEXT NOT NULL DEFAULT 'NONE'")
        if "unicity_status" not in cols:
            conn.execute("ALTER TABLE canonical_attempts ADD COLUMN unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE'")
    except Exception:
        pass

    conn.execute("""
        CREATE TABLE IF NOT EXISTS sweep_summaries (
            sweep_id INTEGER PRIMARY KEY AUTOINCREMENT,
            page TEXT NOT NULL,
            cipher_family TEXT NOT NULL,
            trials_n INTEGER NOT NULL DEFAULT 0,
            seed INTEGER NOT NULL DEFAULT 0,
            runtime_ms REAL NOT NULL DEFAULT 0.0,
            metadata_json TEXT NOT NULL,
            batch_digest TEXT,
            status TEXT NOT NULL DEFAULT 'completed',
            completed_offsets INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    try:
        cur = conn.execute("PRAGMA table_info(sweep_summaries)")
        s_cols = [r[1] for r in cur.fetchall()]
        if "batch_digest" not in s_cols:
            conn.execute("ALTER TABLE sweep_summaries ADD COLUMN batch_digest TEXT")
        if "status" not in s_cols:
            conn.execute("ALTER TABLE sweep_summaries ADD COLUMN status TEXT NOT NULL DEFAULT 'completed'")
        if "completed_offsets" not in s_cols:
            conn.execute("ALTER TABLE sweep_summaries ADD COLUMN completed_offsets INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_sweep_batch_digest ON sweep_summaries (batch_digest, status)"
        )
    except Exception:
        pass

    conn.execute("""
        CREATE TABLE IF NOT EXISTS tested_key_chunks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            page TEXT NOT NULL,
            cipher_family TEXT NOT NULL,
            key_count INTEGER NOT NULL DEFAULT 0,
            hashes_zlib BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_tested_key_chunks_scope
        ON tested_key_chunks (page, cipher_family)
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS online_e_stream (
            row_id INTEGER PRIMARY KEY AUTOINCREMENT,
            scope TEXT NOT NULL,
            scope_step INTEGER NOT NULL,
            page TEXT NOT NULL,
            family TEXT NOT NULL,
            e_value REAL NOT NULL,
            gamma_weight REAL NOT NULL,
            alpha_threshold REAL NOT NULL,
            rejected INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(scope, scope_step)
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_online_e_stream_scope
        ON online_e_stream (scope, scope_step)
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS experiment_runs (
            run_id TEXT PRIMARY KEY,
            schema_version INTEGER NOT NULL DEFAULT 1,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            duration_ms REAL,
            outcome TEXT NOT NULL DEFAULT 'running',
            exit_code INTEGER,
            error_message TEXT,
            entry_point TEXT NOT NULL,
            command TEXT NOT NULL,
            method TEXT NOT NULL,
            parameters_json TEXT NOT NULL,
            page_id TEXT NOT NULL,
            input_file TEXT NOT NULL,
            input_sha256 TEXT NOT NULL,
            code_revision TEXT NOT NULL,
            scores_json TEXT NOT NULL DEFAULT '{}',
            output_refs_json TEXT NOT NULL DEFAULT '[]'
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_experiment_runs_started_at
        ON experiment_runs (started_at)
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_experiment_runs_method_page
        ON experiment_runs (method, page_id)
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_experiment_runs_outcome
        ON experiment_runs (outcome)
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS batch_runs (
            batch_id TEXT PRIMARY KEY,
            config_json TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'running',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_batch_runs_status
        ON batch_runs (status, updated_at)
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS batch_page_checkpoints (
            batch_id TEXT NOT NULL,
            canonical_page TEXT NOT NULL,
            canonical_rune_sha256 TEXT NOT NULL,
            solver_digest TEXT NOT NULL,
            policy_version TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            highest_tier_completed INTEGER NOT NULL DEFAULT -1,
            elapsed_sec REAL NOT NULL DEFAULT 0.0,
            termination_reason TEXT,
            escalation_log_json TEXT NOT NULL DEFAULT '[]',
            best_candidate_json TEXT,
            e_stream_state_json TEXT,
            promoted INTEGER NOT NULL DEFAULT 0,
            interrupter_mode TEXT NOT NULL DEFAULT 'NONE',
            unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (batch_id, canonical_page)
        )
    """)
    try:
        cur = conn.execute("PRAGMA table_info(batch_page_checkpoints)")
        cp_cols = [r[1] for r in cur.fetchall()]
        if "e_stream_state_json" not in cp_cols:
            conn.execute("ALTER TABLE batch_page_checkpoints ADD COLUMN e_stream_state_json TEXT")
        if "promoted" not in cp_cols:
            conn.execute("ALTER TABLE batch_page_checkpoints ADD COLUMN promoted INTEGER NOT NULL DEFAULT 0")
        if "interrupter_mode" not in cp_cols:
            conn.execute("ALTER TABLE batch_page_checkpoints ADD COLUMN interrupter_mode TEXT NOT NULL DEFAULT 'NONE'")
        if "unicity_status" not in cp_cols:
            conn.execute("ALTER TABLE batch_page_checkpoints ADD COLUMN unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE'")
    except Exception:
        pass
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_batch_page_checkpoints_status
        ON batch_page_checkpoints (batch_id, status)
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS diagnostic_attempts (
            diag_id INTEGER PRIMARY KEY AUTOINCREMENT,
            tool TEXT NOT NULL,
            target_label TEXT NOT NULL,
            parameters_json TEXT NOT NULL,
            input_digest TEXT NOT NULL,
            status TEXT NOT NULL,
            summary_json TEXT NOT NULL,
            runtime_ms REAL NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_diag_tool_digest
        ON diagnostic_attempts (tool, input_digest)
    """)
    return conn


def _compute_donation_elond_step(
    past_rows: Sequence[Tuple[float, float, Any]],
    e_value: float,
    delta: float = 0.01,
) -> Dict[str, Any]:
    """Compute one step of Donation e-LOND (Xu, Fischer, Ramdas 2026 Eq. 8)."""
    e_val = float(e_value)
    delta_val = float(delta)
    t = len(past_rows) + 1
    gamma_t = 6.0 / (math.pi ** 2 * (t ** 2))
    r_prev = sum(1 for _, _, rej in past_rows if rej)

    w_bar = 0.0
    for e_i, gamma_i, rej_i in past_rows:
        if rej_i:
            contrib = gamma_i * max(
                0.0,
                min(1.0, float(e_i) - 1.0 / (delta_val * gamma_i * (r_prev + 1))),
            )
        else:
            contrib = gamma_i * min(1.0, float(e_i))
        w_bar += contrib

    num = delta_val * gamma_t * (r_prev + 1)
    denom = 1.0 - delta_val * (r_prev + 1) * w_bar
    alpha_t = 1.0 if denom <= num else (num / denom)
    threshold_e = 1.0 / alpha_t
    rejected = bool(e_val >= threshold_e)
    return {
        "scope_step": t,
        "e_value": e_val,
        "delta": delta_val,
        "gamma_t": gamma_t,
        "wealth_donated": w_bar,
        "alpha_t": alpha_t,
        "threshold_e": threshold_e,
        "rejected": rejected,
    }


class InMemoryDonationStream:
    """In-memory shadow state for Donation e-LOND when SQLite writes are deferred."""

    def __init__(self, scope: str, initial_state: Optional[Dict[str, Any]] = None) -> None:
        self.scope = str(scope)
        raw_steps = (initial_state or {}).get("steps") or []
        self.steps: List[Dict[str, Any]] = [dict(s) for s in raw_steps]
        self.pending_rows: List[Dict[str, Any]] = []

    def evaluate(
        self,
        page: Union[int, str],
        family: str,
        e_value: float,
        delta: float = 0.01,
    ) -> Dict[str, Any]:
        """Evaluate one Donation e-LOND step in memory and buffer the pending row."""
        canon_page = canonical_page(page)
        past = [
            (float(s["e_value"]), float(s["gamma_weight"]), bool(s["rejected"]))
            for s in self.steps
        ]
        step = _compute_donation_elond_step(past, e_value, delta=delta)
        row = {
            "scope": self.scope,
            "scope_step": step["scope_step"],
            "page": canon_page,
            "family": str(family),
            "e_value": step["e_value"],
            "gamma_weight": step["gamma_t"],
            "alpha_threshold": step["alpha_t"],
            "rejected": bool(step["rejected"]),
        }
        self.steps.append(row)
        self.pending_rows.append(row)
        return {
            "scope": self.scope,
            "scope_step": step["scope_step"],
            "delta": step["delta"],
            "gamma_t": step["gamma_t"],
            "wealth_donated": step["wealth_donated"],
            "alpha_t": step["alpha_t"],
            "threshold_e": step["threshold_e"],
            "rejected": step["rejected"],
            "supfdr_controlled": True,
        }

    def snapshot(self) -> Dict[str, Any]:
        """Return a JSON-serializable snapshot of all steps in this stream."""
        return {"scope": self.scope, "steps": [dict(s) for s in self.steps]}

    def pending_e_stream_rows(self) -> List[Dict[str, Any]]:
        """Return only the newly evaluated rows buffered in memory."""
        return [dict(r) for r in self.pending_rows]


def get_e_stream_snapshot(scope: str, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Read a JSON-serializable Donation e-LOND stream snapshot for `scope`."""
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            """
            SELECT scope_step, page, family, e_value, gamma_weight, alpha_threshold, rejected
            FROM online_e_stream
            WHERE scope = ?
            ORDER BY scope_step ASC
            """,
            (scope,),
        ).fetchall()
        return {
            "scope": scope,
            "steps": [
                {
                    "scope_step": int(r[0]),
                    "page": str(r[1]),
                    "family": str(r[2]),
                    "e_value": float(r[3]),
                    "gamma_weight": float(r[4]),
                    "alpha_threshold": float(r[5]),
                    "rejected": bool(r[6]),
                }
                for r in rows
            ],
        }
    finally:
        conn.close()


def evaluate_and_record_donation_elond(
    scope: str,
    page: Union[int, str],
    family: str,
    e_value: float,
    delta: float = 0.01,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate and record one step of Donation e-LOND (Xu, Fischer, Ramdas 2026 Eq. 8)."""
    canon_page = canonical_page(page)
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        past_rows = conn.execute(
            """
            SELECT e_value, gamma_weight, rejected
            FROM online_e_stream
            WHERE scope = ?
            ORDER BY scope_step ASC
            """,
            (scope,),
        ).fetchall()

        step = _compute_donation_elond_step(past_rows, e_value, delta=delta)
        conn.execute(
            """
            INSERT INTO online_e_stream
                (scope, scope_step, page, family, e_value, gamma_weight, alpha_threshold, rejected)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scope,
                step["scope_step"],
                canon_page,
                family,
                step["e_value"],
                step["gamma_t"],
                step["alpha_t"],
                1 if step["rejected"] else 0,
            ),
        )
        conn.commit()
        return {
            "scope": scope,
            "scope_step": step["scope_step"],
            "delta": step["delta"],
            "gamma_t": step["gamma_t"],
            "wealth_donated": step["wealth_donated"],
            "alpha_t": step["alpha_t"],
            "threshold_e": step["threshold_e"],
            "rejected": step["rejected"],
            "supfdr_controlled": True,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def record_diagnostic_attempt(
    tool: str,
    target_label: str,
    parameters: Dict[str, Any],
    input_digest: str,
    status: str,
    summary: Dict[str, Any],
    runtime_ms: float,
    db_path: Optional[str] = None,
) -> int:
    """Persist one P3 diagnostic attempt (algebraic, rsa_audit, ecc_stream) in isolated ledger table."""
    conn = _connect(db_path)
    try:
        created_at = datetime.now(timezone.utc).isoformat()
        cur = conn.execute(
            """
            INSERT INTO diagnostic_attempts
                (tool, target_label, parameters_json, input_digest, status, summary_json, runtime_ms, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(tool),
                str(target_label),
                json.dumps(parameters or {}, sort_keys=True),
                str(input_digest),
                str(status),
                json.dumps(summary or {}, sort_keys=True),
                float(runtime_ms),
                created_at,
            ),
        )
        conn.commit()
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def query_diagnostic_attempts(
    tool: Optional[str] = None,
    input_digest: Optional[str] = None,
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query recorded P3 diagnostic attempts filtered optionally by tool and input_digest."""
    conn = _connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        clauses: List[str] = []
        params: List[Any] = []
        if tool is not None:
            clauses.append("tool = ?")
            params.append(str(tool))
        if input_digest is not None:
            clauses.append("input_digest = ?")
            params.append(str(input_digest))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM diagnostic_attempts {where_sql} ORDER BY diag_id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        rows = conn.execute(sql, params).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["parameters"] = json.loads(d["parameters_json"])
            except Exception:
                d["parameters"] = {}
            try:
                d["summary"] = json.loads(d["summary_json"])
            except Exception:
                d["summary"] = {}
            out.append(d)
        return out
    finally:
        conn.close()


def canonical_json(data: Any) -> str:
    """Serialize parameters to canonical JSON: sorted keys, compact separators."""
    if not isinstance(data, dict):
        return json.dumps(data, separators=(",", ":"))
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def compute_canonical_fingerprint(
    page: Union[str, int],
    cipher_family: str,
    mode: str = "",
    key_or_offset: Any = "",
    f_skip: bool = False,
    interrupt_mask: Any = None,
    alphabet_shift: int = 0,
    polarity: int = 1,
    slice_id: str = "",
    reference_source: str = "",
    interrupter_mode: str = "NONE",
) -> str:
    """Compute a deterministic SHA-256 fingerprint across all decryption-affecting parameters."""
    payload = {
        "page": canonical_page(page),
        "cipher_family": str(cipher_family).strip().lower(),
        "mode": str(mode).strip().lower(),
        "key_or_offset": key_or_offset,
        "f_skip": bool(f_skip),
        "interrupt_mask": interrupt_mask,
        "alphabet_shift": int(alphabet_shift),
        "polarity": int(polarity),
        "slice_id": str(slice_id),
        "reference_source": str(reference_source),
    }
    imode = str(interrupter_mode or "NONE").strip().upper()
    if imode != "NONE":
        payload["interrupter_mode"] = imode
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def canonical_page(page: Union[int, str]) -> str:
    """Normalize page string: strip quotes, paths, extensions, flags, and leading zeros unless '0'."""
    if isinstance(page, int):
        return str(page)
    s = str(page).strip().strip("'\"").lower()
    s = os.path.basename(s)
    s = os.path.splitext(s)[0]
    m = re.match(r"^(?:page[_\s-]*)?(\d+)(?:[_\s-].*)?$", s)
    if m:
        return str(int(m.group(1)))
    m = re.search(r"(?:page[_-]?)(\d+)", s)
    if m:
        return str(int(m.group(1)))
    if s.isdigit():
        return str(int(s))
    if s.startswith("page_") or s.startswith("page"):
        s = re.sub(r"^page_?", "", s)
    return s


def canonical_key(page: Union[int, str], method: str, *args, **kwargs) -> str:
    """
    Generate deterministic SHA-256 canonical hash key.
    Accepts:
      canonical_key(page, method, parameters, input_digest, method_version=1)
      OR
      canonical_key(page, method, method_version, parameters, input_digest)
    """
    c_page = canonical_page(page)
    c_method = method.strip().lower()

    method_version = kwargs.get("method_version", 1)
    parameters = kwargs.get("parameters", None)
    input_digest = kwargs.get("input_digest", None)
    interrupter_mode = str(kwargs.get("interrupter_mode", "NONE") or "NONE").strip().upper()

    if len(args) == 3:
        if isinstance(args[0], int):
            method_version, parameters, input_digest = args[0], args[1], args[2]
        else:
            parameters, input_digest, method_version = args[0], args[1], args[2]
    elif len(args) == 2:
        parameters, input_digest = args[0], args[1]
    elif len(args) == 1:
        if parameters is None:
            parameters = args[0]
        elif input_digest is None:
            input_digest = args[0]

    eff_params = parameters
    if interrupter_mode != "NONE":
        if isinstance(eff_params, str):
            try:
                parsed = json.loads(eff_params)
                if isinstance(parsed, dict):
                    eff_params = parsed
            except Exception:
                pass
        if isinstance(eff_params, dict):
            eff_params = dict(eff_params)
            eff_params["interrupter_mode"] = interrupter_mode

    p_json = canonical_json(eff_params)
    raw = f"{c_page}:{c_method}:{method_version}:{p_json}:{input_digest}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def has_attempt_been_tried(page: Union[int, str], method: str, parameters: dict,
                           input_digest: str, method_version: int = 1,
                           db_path: Optional[str] = None) -> Optional[dict]:
    """O(1) lookup against canonical_key index. Returns previous attempt details or None."""
    resolved = _resolve_db_path(db_path)
    if not os.path.exists(resolved):
        return None
    ckey = canonical_key(page, method, parameters, input_digest, method_version=method_version)
    conn = _connect(resolved)
    try:
        cur = conn.execute(
            "SELECT score, passed_gatekeeper, result_preview, scorer_version, created_at "
            "FROM canonical_attempts WHERE canonical_key = ?",
            (ckey,)
        )
        row = cur.fetchone()
    except sqlite3.OperationalError:
        row = None
    finally:
        conn.close()
    if row:
        return {
            "canonical_key": ckey,
            "score": row[0],
            "passed_gatekeeper": bool(row[1]),
            "result_preview": row[2],
            "scorer_version": row[3],
            "created_at": row[4],
        }
    return None


def _build_canonical_attempt_row(
    page: Union[int, str],
    method: str,
    parameters: dict,
    input_digest: str,
    score: float,
    passed: bool,
    result_preview: str = "",
    method_version: int = 1,
    scorer_version: int = 1,
    word: Optional[str] = None,
    interrupter_mode: str = "NONE",
    unicity_status: str = "IDENTIFIABLE",
) -> tuple:
    """Build a canonical_attempts INSERT tuple with normalized page and word."""
    c_imode = str(interrupter_mode or parameters.get("interrupter_mode", "NONE") or "NONE").strip().upper()
    c_unicity = str(unicity_status or "IDENTIFIABLE").strip().upper()
    ckey = canonical_key(
        page, method, parameters, input_digest, method_version=method_version, interrupter_mode=c_imode
    )
    c_page = canonical_page(page)
    c_method = method.strip().lower()
    p_json = canonical_json(parameters)
    preview = (result_preview or "")[:200]
    target_word = word or parameters.get("word") or parameters.get("key") or ""
    target_word = target_word.strip().upper() if isinstance(target_word, str) else ""
    return (
        c_page,
        c_method,
        int(method_version),
        p_json,
        input_digest,
        ckey,
        float(score),
        int(scorer_version),
        1 if passed else 0,
        preview,
        target_word,
        c_imode,
        c_unicity,
    )


def log_canonical_attempt(page: Union[int, str], method: str, parameters: dict,
                          input_digest: str, score: float, passed: bool,
                          result_preview: str = "", method_version: int = 1,
                          scorer_version: int = 1, word: Optional[str] = None,
                          db_path: Optional[str] = None,
                          interrupter_mode: str = "NONE",
                          unicity_status: str = "IDENTIFIABLE") -> bool:
    """Insert or ignore canonical attempt. Returns True if newly logged, False if duplicate."""
    row = _build_canonical_attempt_row(
        page=page,
        method=method,
        parameters=parameters,
        input_digest=input_digest,
        score=score,
        passed=passed,
        result_preview=result_preview,
        method_version=method_version,
        scorer_version=scorer_version,
        word=word,
        interrupter_mode=interrupter_mode,
        unicity_status=unicity_status,
    )

    conn = _connect(db_path)
    try:
        cur = conn.execute("""
            INSERT OR IGNORE INTO canonical_attempts (
                page, method, method_version, parameters_json, input_digest,
                canonical_key, score, scorer_version, passed_gatekeeper, result_preview, word,
                interrupter_mode, unicity_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, row)
        conn.commit()
        inserted = cur.rowcount > 0
        conn.close()
        return inserted
    except Exception:
        conn.close()
        return False


def count_attempts(family: Optional[str] = None, page: Optional[Union[str, int]] = None, db_path: Optional[str] = None) -> int:
    """
    Count total attempts recorded in the ledger, optionally filtered by method family and/or page.
    Used for look-elsewhere multiple-testing corrections across hypothesis families.
    """
    resolved = _resolve_db_path(db_path)
    if not os.path.exists(resolved):
        return 0
    conn = _connect(resolved)
    try:
        where_clauses = []
        params = []
        if page is not None:
            c_p = canonical_page(page)
            where_clauses.append("page = ?")
            params.append(c_p)
        if family is not None:
            where_clauses.append("LOWER(method) LIKE ? ESCAPE '\\'")
            fam_esc = family.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.append(f"%{fam_esc}%")

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        cur = conn.execute(f"SELECT COUNT(*) FROM canonical_attempts {where_sql}", params)
        count_canonical = cur.fetchone()[0]

        cur_leg = conn.execute(f"SELECT COUNT(*) FROM attempts {where_sql}", params)
        count_legacy = cur_leg.fetchone()[0]

        return count_canonical + count_legacy
    except Exception:
        return 0
    finally:
        conn.close()


# -----------------------------------------------------------------------------
# Legacy Interface Helpers
# -----------------------------------------------------------------------------


def has_been_tried(
    page: str,
    method: str,
    key: str = None,
    db_path: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
) -> bool:
    conn = _connect(db_path)
    try:
        c_page = canonical_page(page)
        c_method = method.strip().lower()
        if parameters is not None:
            fp = compute_canonical_fingerprint(
                page=c_page,
                cipher_family=parameters.get("family", c_method),
                mode=parameters.get("mode", ""),
                key_or_offset=parameters.get("key_or_offset", key or ""),
                f_skip=parameters.get("f_skip", False),
                interrupt_mask=parameters.get("interrupt_mask", None),
                alphabet_shift=parameters.get("alphabet_shift", 0),
                polarity=parameters.get("polarity", 1),
                slice_id=parameters.get("slice_id", ""),
                reference_source=parameters.get("source_file", parameters.get("reference_source", "")),
                interrupter_mode=parameters.get("interrupter_mode", "NONE"),
            )
            cur = conn.execute(
                "SELECT 1 FROM canonical_attempts WHERE fingerprint=? LIMIT 1",
                (fp,),
            )
            return cur.fetchone() is not None

        prefix = f"{c_method}:"
        prefix_len = len(prefix)
        if key is not None:
            c_word = str(key).strip().upper()
            cur = conn.execute(
                "SELECT 1 FROM attempts WHERE page=? AND LOWER(method)=? AND UPPER(TRIM(key))=? LIMIT 1",
                (c_page, c_method, c_word),
            )
            found = cur.fetchone() is not None
            if not found:
                cur = conn.execute(
                    "SELECT 1 FROM canonical_attempts "
                    "WHERE page=? AND (LOWER(method)=? OR LOWER(substr(method, 1, ?))=?) AND word=? LIMIT 1",
                    (c_page, c_method, prefix_len, prefix, c_word),
                )
                found = cur.fetchone() is not None
        else:
            cur = conn.execute(
                "SELECT 1 FROM attempts WHERE page=? AND LOWER(method)=? LIMIT 1",
                (c_page, c_method),
            )
            found = cur.fetchone() is not None
            if not found:
                cur = conn.execute(
                    "SELECT 1 FROM canonical_attempts "
                    "WHERE page=? AND (LOWER(method)=? OR LOWER(substr(method, 1, ?))=?) LIMIT 1",
                    (c_page, c_method, prefix_len, prefix),
                )
                found = cur.fetchone() is not None
        return found
    finally:
        conn.close()


def record_sweep_summary_and_candidates(
    page: Union[str, int],
    sweep_meta: Dict[str, Any],
    candidates: List[Dict[str, Any]],
    db_path: Optional[str] = None,
    batch_digest: Optional[str] = None,
    status: str = "completed",
    completed_offsets: int = 0,
) -> int:
    """Persist sweep metadata and surviving candidates in a single SQLite transaction."""
    c_page = canonical_page(page)
    conn = _connect(db_path)
    inserted = 0
    eff_digest = batch_digest if batch_digest is not None else sweep_meta.get("batch_digest")
    eff_status = status or sweep_meta.get("status", "completed")
    eff_completed = int(completed_offsets or sweep_meta.get("completed_offsets", sweep_meta.get("trials_N", 0)))
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO sweep_summaries (page, cipher_family, trials_n, seed, runtime_ms, metadata_json, batch_digest, status, completed_offsets)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    c_page,
                    str(sweep_meta.get("cipher_family", "unknown")),
                    int(sweep_meta.get("trials_N", 0)),
                    int(sweep_meta.get("seed", 0)),
                    float(sweep_meta.get("runtime_ms", 0.0)),
                    canonical_json(sweep_meta),
                    eff_digest,
                    eff_status,
                    eff_completed,
                ),
            )
            for cand in candidates:
                params = dict(cand.get("cipher_params") or {})
                c_method = str(params.get("family", sweep_meta.get("cipher_family", "unknown"))).strip().lower()
                c_imode = str(params.get("interrupter_mode", cand.get("interrupter_mode", "NONE")) or "NONE").strip().upper()
                c_unicity = str(cand.get("unicity_status", sweep_meta.get("unicity_status", "IDENTIFIABLE")) or "IDENTIFIABLE").strip().upper()
                fp = compute_canonical_fingerprint(
                    page=c_page,
                    cipher_family=c_method,
                    mode=params.get("mode", cand.get("mode", "")),
                    key_or_offset=params.get("key_or_offset", cand.get("offset", "")),
                    f_skip=params.get("f_skip", cand.get("f_skip", False)),
                    interrupt_mask=params.get("interrupt_mask", None),
                    alphabet_shift=params.get("alphabet_shift", 0),
                    polarity=params.get("polarity", 1),
                    slice_id=params.get("slice_id", ""),
                    reference_source=params.get("source_file", ""),
                    interrupter_mode=c_imode,
                )
                p_json = canonical_json(params)
                c_key = hashlib.sha256(f"{c_page}:{c_method}:{fp}".encode("utf-8")).hexdigest()
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO canonical_attempts
                    (page, method, method_version, parameters_json, input_digest, canonical_key, score, scorer_version, passed_gatekeeper, result_preview, fingerprint, interrupter_mode, unicity_status)
                    VALUES (?, ?, 1, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                    """,
                    (
                        c_page,
                        c_method,
                        p_json,
                        str(cand.get("candidate_id", fp[:16])),
                        c_key,
                        float(cand.get("score", 0.0)),
                        1 if cand.get("passed", False) else 0,
                        str(cand.get("plaintext_preview", ""))[:200],
                        fp,
                        c_imode,
                        c_unicity,
                    ),
                )
                if cur.rowcount > 0:
                    inserted += 1
    finally:
        conn.close()
    return inserted


def compute_batch_digest(
    page: Union[str, int],
    cipher_family: str,
    mode: str,
    f_skip: bool,
    source_digest: str,
    ciphertext_digest: str,
    start_offset: int,
    end_offset: int,
    step: int,
    interrupt_mask: Any = None,
    alphabet_shift: int = 0,
    polarity: int = 1,
    slice_id: Optional[str] = None,
    scorer_version: str = "v1",
    top_k: int = 20,
    interrupter_mode: str = "NONE",
) -> str:
    """Compute a full 64-hex-char SHA-256 batch digest for O(1) sweep deduplication."""
    payload = {
        "page": canonical_page(page),
        "cipher_family": str(cipher_family).strip().lower(),
        "mode": str(mode).strip().lower(),
        "f_skip": bool(f_skip),
        "source_digest": str(source_digest),
        "ciphertext_digest": str(ciphertext_digest),
        "start_offset": int(start_offset),
        "end_offset": int(end_offset),
        "step": int(step),
        "interrupt_mask": interrupt_mask,
        "alphabet_shift": int(alphabet_shift),
        "polarity": int(polarity),
        "slice_id": slice_id,
        "scorer_version": str(scorer_version),
        "top_k": int(top_k),
    }
    imode = str(interrupter_mode or "NONE").strip().upper()
    if imode != "NONE":
        payload["interrupter_mode"] = imode
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def has_sweep_run(batch_digest: str, db_path: Optional[str] = None) -> bool:
    """Return True only if an identical sweep has completed."""
    resolved = _resolve_db_path(db_path)
    if not os.path.exists(resolved):
        return False
    conn = _connect(resolved)
    try:
        cur = conn.execute(
            "SELECT 1 FROM sweep_summaries WHERE batch_digest=? AND status='completed' LIMIT 1",
            (batch_digest,),
        )
        return cur.fetchone() is not None
    finally:
        conn.close()


def _fp64(
    page: Union[str, int],
    cipher_family: str,
    mode: str = "",
    key_or_offset: Any = "",
    f_skip: bool = False,
    interrupt_mask: Any = None,
    alphabet_shift: int = 0,
    polarity: int = 1,
    slice_id: str = "",
    reference_source: str = "",
    interrupter_mode: str = "NONE",
) -> int:
    """Truncated big-endian uint64 from canonical SHA-256 fingerprint."""
    payload = {
        "page": canonical_page(page),
        "cipher_family": str(cipher_family).strip().lower(),
        "mode": str(mode).strip().lower(),
        "key_or_offset": key_or_offset,
        "f_skip": bool(f_skip),
        "interrupt_mask": interrupt_mask,
        "alphabet_shift": int(alphabet_shift),
        "polarity": int(polarity),
        "slice_id": str(slice_id),
        "reference_source": str(reference_source),
    }
    imode = str(interrupter_mode or "NONE").strip().upper()
    if imode != "NONE":
        payload["interrupter_mode"] = imode
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).digest()
    return struct.unpack(">Q", digest[:8])[0]


def _merge_sorted_unique(arrays: Sequence[array.array]) -> array.array:
    """Linear O(sum N_i) merge of sorted uint64 arrays without building a Python set."""
    out = array.array("Q")
    prev: Optional[int] = None
    for val in heapq.merge(*arrays):
        if val != prev:
            out.append(val)
            prev = val
    return out


class TestedKeySet:
    """
    Append-only, byte-transposed zlib-compressed uint64 key-fingerprint set.
    Provides O(log N) lookup via bisect_left and bounded-RAM merging.
    """

    VERSION = 1
    COMPACT_THRESHOLD = 16

    def __init__(self, page: Union[str, int], cipher_family: str, arr: Optional[array.array] = None):
        self.page = canonical_page(page)
        self.cipher_family = str(cipher_family).strip().lower()
        self._arr = arr if arr is not None else array.array("Q")

    def __len__(self) -> int:
        return len(self._arr)

    def contains(self, h: int) -> bool:
        idx = bisect.bisect_left(self._arr, h)
        return idx < len(self._arr) and self._arr[idx] == h

    @classmethod
    def encode_blob(cls, arr: array.array) -> bytes:
        if len(arr) == 0:
            return bytes([cls.VERSION]) + zlib.compress(b"", level=6)
        work = arr
        if sys.byteorder != "little":
            work = array.array("Q", arr)
            work.byteswap()
        mv = memoryview(work).cast("B")
        transposed = b"".join(mv[i::8].tobytes() for i in range(7, -1, -1))
        return bytes([cls.VERSION]) + zlib.compress(transposed, level=6)

    @classmethod
    def decode_blob(cls, blob: bytes) -> array.array:
        if not blob:
            return array.array("Q")
        version = blob[0]
        if version != cls.VERSION:
            raise ValueError(f"Unsupported TestedKeySet blob version: {version}")
        transposed = zlib.decompress(blob[1:])
        if len(transposed) == 0:
            return array.array("Q")
        if len(transposed) % 8 != 0:
            raise ValueError(f"Corrupt TestedKeySet payload length: {len(transposed)}")
        count = len(transposed) // 8
        out = bytearray(len(transposed))
        out_mv = memoryview(out)
        for plane_idx, byte_pos in enumerate(range(7, -1, -1)):
            out_mv[byte_pos::8] = transposed[plane_idx * count : (plane_idx + 1) * count]
        arr = array.array("Q")
        arr.frombytes(out)
        if sys.byteorder != "little":
            arr.byteswap()
        return arr

    @classmethod
    def load(cls, page: Union[str, int], cipher_family: str, db_path: Optional[str] = None) -> "TestedKeySet":
        c_page = canonical_page(page)
        c_fam = str(cipher_family).strip().lower()
        conn = _connect(db_path)
        try:
            rows = conn.execute(
                "SELECT hashes_zlib FROM tested_key_chunks WHERE page=? AND cipher_family=? ORDER BY id ASC",
                (c_page, c_fam),
            ).fetchall()
        finally:
            conn.close()
        if not rows:
            return cls(c_page, c_fam)
        chunks = [cls.decode_blob(bytes(r[0])) for r in rows]
        merged = chunks[0] if len(chunks) == 1 else _merge_sorted_unique(chunks)
        return cls(c_page, c_fam, merged)

    @classmethod
    def filter_untested(
        cls,
        page: Union[str, int],
        cipher_family: str,
        param_dicts: Sequence[Dict[str, Any]],
        db_path: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], List[int]]:
        key_set = cls.load(page, cipher_family, db_path=db_path)
        c_page = key_set.page
        c_fam = key_set.cipher_family
        untested_dicts: List[Dict[str, Any]] = []
        untested_hashes: List[int] = []
        seen: Set[int] = set()
        for d in param_dicts:
            h = _fp64(
                page=c_page,
                cipher_family=d.get("family", c_fam),
                mode=d.get("mode", ""),
                key_or_offset=d.get("key_or_offset", d.get("key", "")),
                f_skip=d.get("f_skip", False),
                interrupt_mask=d.get("interrupt_mask", None),
                alphabet_shift=d.get("alphabet_shift", 0),
                polarity=d.get("polarity", 1),
                slice_id=d.get("slice_id", ""),
                reference_source=d.get("source_file", d.get("reference_source", "")),
                interrupter_mode=d.get("interrupter_mode", "NONE"),
            )
            if h in seen or key_set.contains(h):
                continue
            seen.add(h)
            untested_dicts.append(d)
            untested_hashes.append(h)
        return untested_dicts, untested_hashes

    def add_and_save(self, new_hashes: Sequence[int], db_path: Optional[str] = None) -> int:
        if not new_hashes:
            return 0
        delta_sorted = sorted(set(int(h) for h in new_hashes))
        delta_arr = array.array("Q")
        for h in delta_sorted:
            if not self.contains(h):
                delta_arr.append(h)
        if len(delta_arr) == 0:
            return 0

        blob = self.encode_blob(delta_arr)
        conn = _connect(db_path)
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO tested_key_chunks (page, cipher_family, key_count, hashes_zlib) VALUES (?, ?, ?, ?)",
                    (self.page, self.cipher_family, len(delta_arr), sqlite3.Binary(blob)),
                )
                cnt = conn.execute(
                    "SELECT COUNT(*) FROM tested_key_chunks WHERE page=? AND cipher_family=?",
                    (self.page, self.cipher_family),
                ).fetchone()[0]
                if cnt >= self.COMPACT_THRESHOLD:
                    rows = conn.execute(
                        "SELECT hashes_zlib FROM tested_key_chunks WHERE page=? AND cipher_family=? ORDER BY id ASC",
                        (self.page, self.cipher_family),
                    ).fetchall()
                    compacted = _merge_sorted_unique([self.decode_blob(bytes(r[0])) for r in rows])
                    comp_blob = self.encode_blob(compacted)
                    conn.execute(
                        "DELETE FROM tested_key_chunks WHERE page=? AND cipher_family=?",
                        (self.page, self.cipher_family),
                    )
                    conn.execute(
                        "INSERT INTO tested_key_chunks (page, cipher_family, key_count, hashes_zlib) VALUES (?, ?, ?, ?)",
                        (self.page, self.cipher_family, len(compacted), sqlite3.Binary(comp_blob)),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

        self._arr = _merge_sorted_unique([self._arr, delta_arr])
        return len(delta_arr)


def summary(db_path: Optional[str] = None) -> str:
    """Quick human-readable summary of everything tried so far."""
    conn = _connect(db_path)
    cur = conn.execute(
        "SELECT page, COUNT(*), SUM(success) FROM attempts GROUP BY page"
    )
    rows = cur.fetchall()
    conn.close()
    if not rows:
        return "No attempts logged yet."
    lines = [f"{page}: {count} attempts, {succ or 0} successful" for page, count, succ in rows]
    return "\n".join(lines)


def record_attempt(
    page: Union[str, int],
    word: str,
    method: str = "UNKNOWN",
    score: float = 0.0,
    passed: bool = False,
    notes: str = "",
    parameters: Optional[dict] = None,
    result_preview: str = "",
    db_dir: Optional[str] = None,
    sync_vector: bool = False,
) -> bool:
    """
    Records a cryptanalytic attempt into the SQLite ledger.
    Ensures that words tested on a page are never re-tested.
    """
    c_page = canonical_page(page)
    word_clean = word.strip().upper()
    if not word_clean:
        return False
    c_method = method.strip().upper()
    params = dict(parameters or {})
    params["word"] = word_clean

    db_sqlite = _resolve_db_from_dir(db_dir)
    preview = result_preview or (notes[:200] if notes else "")
    try:
        return log_canonical_attempt(
            page=c_page,
            method=c_method,
            parameters=params,
            input_digest=f"word_{word_clean}",
            score=score,
            passed=passed,
            result_preview=preview,
            word=word_clean,
            db_path=db_sqlite,
        )
    except Exception:
        return False


def _build_attempts_batch_rows(attempts: List[Dict[str, Any]]) -> List[tuple]:
    """Build canonical_attempts INSERT tuples from record_attempts_batch dictionaries."""
    rows: List[tuple] = []
    for a in attempts:
        w = str(a.get("word", "")).strip().upper()
        if not w:
            continue
        p = canonical_page(a.get("page", "unknown"))
        m = str(a.get("method", "UNKNOWN")).strip().lower()
        score = float(a.get("score", 0.0))
        passed = 1 if bool(a.get("passed", False)) else 0
        preview = str(a.get("result_preview", ""))[:200]
        params = a.get("parameters") or {"word": w}
        p_json = canonical_json(params)
        digest = f"word_{w}"
        c_imode = str(a.get("interrupter_mode", params.get("interrupter_mode", "NONE")) or "NONE").strip().upper()
        c_unicity = str(a.get("unicity_status", "IDENTIFIABLE") or "IDENTIFIABLE").strip().upper()
        ckey = canonical_key(p, m, params, digest, method_version=1, interrupter_mode=c_imode)
        rows.append((p, m, 1, p_json, digest, ckey, score, 1, passed, preview, w, c_imode, c_unicity))
    return rows


def record_attempts_batch(
    attempts: List[Dict[str, Any]],
    db_dir: Optional[str] = None,
    sync_vector: bool = False,
) -> int:
    """
    Batch records multiple cryptanalytic attempts into the SQLite ledger in one transaction.
    """
    if not attempts:
        return 0

    rows = _build_attempts_batch_rows(attempts)
    if not rows:
        return 0

    db_sqlite = _resolve_db_from_dir(db_dir)
    conn = None
    try:
        conn = _connect(db_sqlite)
        before = conn.total_changes
        with conn:
            conn.executemany(
                """
                INSERT OR IGNORE INTO canonical_attempts (
                    page, method, method_version, parameters_json, input_digest,
                    canonical_key, score, scorer_version, passed_gatekeeper, result_preview, word,
                    interrupter_mode, unicity_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return conn.total_changes - before
    except Exception:
        return 0
    finally:
        if conn is not None:
            conn.close()


def get_tested_words(
    page: Optional[Union[str, int]] = None,
    method: Optional[str] = None,
    db_dir: Optional[str] = None,
    method_prefix: Optional[str] = None,
) -> Set[str]:
    """
    Retrieves all words that have already been tested from the SQLite ledger.
    If page is specified, returns words tested on that page.
    If method is specified, returns words tested with that exact method.
    If method_prefix is specified, restricts SQLite rows to methods starting with that prefix.
    """
    tested: Set[str] = set()
    c_page = canonical_page(page) if page is not None else None
    c_method = method.strip().upper() if method is not None else None
    c_prefix = method_prefix.strip().upper() if method_prefix is not None else None

    # Query SQLite canonical_attempts and legacy attempts for full coverage
    db_sqlite = _resolve_db_from_dir(db_dir)
    if os.path.exists(db_sqlite):
        conn = None
        try:
            conn = sqlite3.connect(db_sqlite)
            conn.execute("PRAGMA busy_timeout=30000")
            query = "SELECT word, parameters_json FROM canonical_attempts"
            params = []
            clauses = []
            if c_page is not None:
                clauses.append("page = ?")
                params.append(c_page)
            if c_method is not None:
                clauses.append("LOWER(method) = ?")
                params.append(c_method.lower())
            if c_prefix is not None:
                clauses.append("LOWER(method) LIKE ? ESCAPE '\\'")
                esc_pref = c_prefix.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                params.append(f"{esc_pref}%")
            if clauses:
                query += " WHERE " + " AND ".join(clauses)

            try:
                cur = conn.execute(query, params)
                for r_word, r_json in cur.fetchall():
                    if r_word:
                        tested.add(r_word.strip().upper())
                    elif r_json:
                        try:
                            p = json.loads(r_json)
                            if isinstance(p, dict) and "word" in p and p["word"]:
                                tested.add(str(p["word"]).strip().upper())
                            elif isinstance(p, dict) and "key" in p and p["key"]:
                                tested.add(str(p["key"]).strip().upper())
                        except (ValueError, TypeError):
                            pass
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc).lower():
                    _logger.warning("SQLite error querying canonical_attempts in get_tested_words: %s", exc)
                    raise

            leg_query = "SELECT key FROM attempts"
            leg_params = []
            leg_clauses = ["key IS NOT NULL"]
            if c_page is not None:
                leg_clauses.append("page = ?")
                leg_params.append(c_page)
            if c_method is not None:
                leg_clauses.append("LOWER(method) = ?")
                leg_params.append(c_method.lower())
            if c_prefix is not None:
                leg_clauses.append("LOWER(method) LIKE ? ESCAPE '\\'")
                esc_pref = c_prefix.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                leg_params.append(f"{esc_pref}%")
            leg_query += " WHERE " + " AND ".join(leg_clauses)
            try:
                cur_leg = conn.execute(leg_query, leg_params)
                for (k,) in cur_leg.fetchall():
                    if k:
                        clean_k = k.split()[0].strip().upper()
                        if clean_k:
                            tested.add(clean_k)
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc).lower():
                    _logger.warning("SQLite error querying attempts in get_tested_words: %s", exc)
                    raise
        except sqlite3.Error as exc:
            _logger.warning("SQLite error in get_tested_words: %s", exc)
            raise
        finally:
            if conn is not None:
                conn.close()

    return tested


def get_tested_cribs_by_mode(
    page: Union[str, int],
    db_path: Optional[str] = None,
) -> Dict[str, Set[str]]:
    """
    Return phase-isolated, mode-aware tested crib words for a page from SQLite.
    Strictly ignores non-crib-drag methods (e.g. DICTIONARY_*, METAL_COMPOUND_*).
    Legacy 'CRIB_DRAG' rows without a mode suffix map to 'sub'.
    """
    by_mode: Dict[str, Set[str]] = {"sub": set(), "beaufort": set(), "add": set()}
    c_page = canonical_page(page)
    db_sqlite = _resolve_db_path(db_path)
    if not os.path.exists(db_sqlite):
        return by_mode

    conn = None
    try:
        conn = sqlite3.connect(db_sqlite)
        conn.execute("PRAGMA busy_timeout=30000")
        cur = conn.execute(
            "SELECT method, word, parameters_json FROM canonical_attempts "
            "WHERE page = ? AND (LOWER(method) = 'crib_drag' OR LOWER(method) LIKE 'crib_drag\\_%' ESCAPE '\\')",
            (c_page,),
        )
        for m_raw, r_word, r_json in cur.fetchall():
            w = r_word.strip().upper() if r_word else ""
            p_mode = ""
            if r_json:
                try:
                    p = json.loads(r_json)
                    if isinstance(p, dict):
                        if not w and p.get("word"):
                            w = str(p["word"]).strip().upper()
                        if p.get("cipher_mode"):
                            p_mode = str(p["cipher_mode"]).strip().lower()
                except (ValueError, TypeError):
                    pass
            if not w:
                continue
            m_up = str(m_raw or "").strip().upper()
            if m_up == "CRIB_DRAG_BEAUFORT" or p_mode == "beaufort":
                by_mode["beaufort"].add(w)
            elif m_up == "CRIB_DRAG_ADD" or p_mode == "add":
                by_mode["add"].add(w)
            else:
                by_mode["sub"].add(w)
    except sqlite3.OperationalError as exc:
        if "no such table" not in str(exc).lower():
            _logger.warning("SQLite error in get_tested_cribs_by_mode: %s", exc)
            raise
    except sqlite3.Error as exc:
        _logger.warning("SQLite error in get_tested_cribs_by_mode: %s", exc)
        raise
    finally:
        if conn is not None:
            conn.close()
    return by_mode


def is_word_tested(word: str, page: Optional[Union[str, int]] = None, method: Optional[str] = None, db_dir: Optional[str] = None) -> bool:
    """Returns True if word has already been tested for page/method."""
    return word.strip().upper() in get_tested_words(page=page, method=method, db_dir=db_dir)


def filter_untested_words(words: List[str], page: Optional[Union[str, int]] = None, method: Optional[str] = None, db_dir: Optional[str] = None) -> List[str]:
    """Filters a candidate wordlist, returning strictly words that have NOT been tested."""
    tested = get_tested_words(page=page, method=method, db_dir=db_dir)
    return [w for w in words if w.strip().upper() not in tested]


def query_similar_attempts(query_word_or_text: str, n_results: int = 5, page: Optional[str] = None, db_dir: Optional[str] = None) -> List[dict]:
    """
    Queries the SQLite ledger using case-insensitive substring matching to retrieve matching attempted hypotheses.
    """
    q_clean = (query_word_or_text or "").strip().upper()
    if not q_clean:
        return []
    db_sqlite = _resolve_db_from_dir(db_dir)
    if not os.path.exists(db_sqlite):
        return []
    c_page = canonical_page(page) if page is not None else None
    conn = None
    try:
        conn = sqlite3.connect(db_sqlite)
        conn.execute("PRAGMA busy_timeout=30000")
        like_pat = f"%{q_clean}%"
        params: List[Any] = [like_pat, like_pat, like_pat]
        sql = (
            "SELECT page, method, word, score, created_at FROM canonical_attempts "
            "WHERE (UPPER(COALESCE(word, '')) LIKE ? OR UPPER(method) LIKE ? OR UPPER(COALESCE(parameters_json, '')) LIKE ?)"
        )
        if c_page is not None:
            sql += " AND page = ?"
            params.append(c_page)
        sql += " ORDER BY score DESC, attempt_id DESC LIMIT ?"
        params.append(max(1, int(n_results)))
        rows = conn.execute(sql, params).fetchall()
        return [
            {
                "id": f"{r_page}:{r_method}:{r_word or ''}",
                "word": r_word or "",
                "page": r_page or "",
                "method": r_method or "",
                "score": float(r_score or 0.0),
                "match_type": "substring",
                "document": f"Attempted keyword '{r_word or ''}' on page {r_page} using method {r_method}.",
                "timestamp": r_ts or "",
            }
            for r_page, r_method, r_word, r_score, r_ts in rows
        ]
    except Exception:
        return []
    finally:
        if conn is not None:
            conn.close()


def get_attempts_stats(page: Optional[str] = None, db_dir: Optional[str] = None) -> dict:
    """Returns summary telemetry of recorded attempts from the SQLite ledger."""
    c_page = canonical_page(page) if page is not None else None
    tested = get_tested_words(page=c_page, db_dir=db_dir)
    total_attempts = count_attempts(page=c_page, db_path=_resolve_db_from_dir(db_dir))
    return {
        "page": c_page,
        "tested_words_count": len(tested),
        "total_attempts": total_attempts,
        "sample_words": sorted(list(tested))[:10],
    }


def compute_corpus_manifest_sha256(corpus_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Compute deterministic SHA-256 digests for canonical corpus/page_*_runes.md files."""
    root = Path(corpus_dir) if corpus_dir is not None else (Path(__file__).resolve().parent.parent / "corpus")
    if not root.is_dir():
        return {"corpus_dir": str(root), "file_count": 0, "files": {}, "manifest_sha256": ""}

    files_sha: Dict[str, str] = {}
    agg = hashlib.sha256()
    for path in sorted(root.glob("page_*_runes.md")):
        if not path.is_file():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        files_sha[path.name] = digest
        agg.update(f"{path.name}:{digest}\n".encode("utf-8"))

    return {
        "corpus_dir": str(root),
        "file_count": len(files_sha),
        "files": files_sha,
        "manifest_sha256": agg.hexdigest() if files_sha else "",
    }


def export_ledger_json(
    output_path: Union[str, Path],
    db_path: Optional[Union[str, Path]] = None,
    corpus_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Export sweep summaries, canonical attempts, detector_power, and corpus SHA-256 pin as JSON."""
    resolved_db = _resolve_db_path(str(db_path) if db_path is not None else None)
    manifest = compute_corpus_manifest_sha256(corpus_dir)
    payload: Dict[str, Any] = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "db_path": resolved_db,
        "corpus_manifest": manifest,
        "sweep_summaries": [],
        "canonical_attempts": [],
        "detector_power": [],
        "experiment_runs": [],
        "diagnostic_attempts": [],
    }

    if os.path.exists(resolved_db):
        conn = sqlite3.connect(resolved_db, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            tables = {
                r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "sweep_summaries" in tables:
                payload["sweep_summaries"] = [
                    dict(r) for r in conn.execute("SELECT * FROM sweep_summaries ORDER BY sweep_id ASC").fetchall()
                ]
            if "canonical_attempts" in tables:
                payload["canonical_attempts"] = [
                    dict(r) for r in conn.execute("SELECT * FROM canonical_attempts ORDER BY attempt_id ASC").fetchall()
                ]
            if "detector_power" in tables:
                payload["detector_power"] = [
                    dict(r) for r in conn.execute("SELECT * FROM detector_power ORDER BY detector_id, family, n_symbols").fetchall()
                ]
            if "experiment_runs" in tables:
                payload["experiment_runs"] = [
                    dict(r) for r in conn.execute("SELECT * FROM experiment_runs ORDER BY started_at ASC, run_id ASC").fetchall()
                ]
            if "diagnostic_attempts" in tables:
                payload["diagnostic_attempts"] = [
                    dict(r) for r in conn.execute("SELECT * FROM diagnostic_attempts ORDER BY diag_id ASC").fetchall()
                ]
        finally:
            conn.close()

    out_p = Path(output_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return payload


def create_or_resume_batch(
    batch_id: Optional[str] = None,
    config: Optional[Dict[str, Any]] = None,
    resume: bool = False,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a new batch_runs row or load an existing batch and its page checkpoints."""
    conn = _connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE")
        if resume:
            if batch_id is not None:
                row = conn.execute(
                    "SELECT * FROM batch_runs WHERE batch_id = ?",
                    (batch_id,),
                ).fetchone()
                if row is None:
                    raise ValueError(f"Batch '{batch_id}' not found")
            else:
                row = conn.execute(
                    "SELECT * FROM batch_runs WHERE status != 'completed' "
                    "ORDER BY updated_at DESC, rowid DESC LIMIT 1"
                ).fetchone()
                if row is None:
                    row = conn.execute(
                        "SELECT * FROM batch_runs ORDER BY updated_at DESC, rowid DESC LIMIT 1"
                    ).fetchone()
                if row is None:
                    raise ValueError("No batch run found to resume")
            resolved_id = str(row["batch_id"])
            res_config = json.loads(row["config_json"]) if row["config_json"] else {}
            res_status = str(row["status"])
            created_at = str(row["created_at"])
            updated_at = str(row["updated_at"])
        else:
            resolved_id = batch_id or (
                datetime.now(timezone.utc).strftime("batch_%Y%m%dT%H%M%SZ_") + uuid.uuid4().hex[:8]
            )
            existing = conn.execute(
                "SELECT 1 FROM batch_runs WHERE batch_id = ?",
                (resolved_id,),
            ).fetchone()
            if existing is not None:
                raise ValueError(f"Batch '{resolved_id}' already exists; pass resume=True to resume")
            cfg_json = canonical_json(config or {})
            conn.execute(
                "INSERT INTO batch_runs (batch_id, config_json, status) VALUES (?, ?, 'running')",
                (resolved_id, cfg_json),
            )
            row = conn.execute(
                "SELECT * FROM batch_runs WHERE batch_id = ?",
                (resolved_id,),
            ).fetchone()
            res_config = dict(config or {})
            res_status = str(row["status"])
            created_at = str(row["created_at"])
            updated_at = str(row["updated_at"])

        cp_rows = conn.execute(
            "SELECT * FROM batch_page_checkpoints WHERE batch_id = ? ORDER BY canonical_page ASC",
            (resolved_id,),
        ).fetchall()
        checkpoints: Dict[str, Dict[str, Any]] = {}
        for cp in cp_rows:
            cp_dict = dict(cp)
            cp_dict["escalation_log"] = json.loads(cp_dict.get("escalation_log_json") or "[]")
            best_raw = cp_dict.get("best_candidate_json")
            cp_dict["best_candidate"] = json.loads(best_raw) if best_raw else None
            e_raw = cp_dict.get("e_stream_state_json")
            cp_dict["e_stream_state"] = json.loads(e_raw) if e_raw else None
            cp_dict["promoted"] = bool(cp_dict.get("promoted", 0))
            checkpoints[str(cp_dict["canonical_page"])] = cp_dict

        conn.commit()
        return {
            "batch_id": resolved_id,
            "config": res_config,
            "status": res_status,
            "created_at": created_at,
            "updated_at": updated_at,
            "resumed": bool(resume),
            "checkpoints": checkpoints,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def record_diagnostic_attempt(
    tool: str,
    target_label: str,
    parameters: Dict[str, Any],
    input_digest: str,
    status: str,
    summary: Dict[str, Any],
    runtime_ms: float,
    db_path: Optional[str] = None,
) -> int:
    """Persist one P3 diagnostic attempt (algebraic, rsa_audit, ecc_stream) in isolated ledger table."""
    conn = _connect(db_path)
    try:
        created_at = datetime.now(timezone.utc).isoformat()
        cur = conn.execute(
            """
            INSERT INTO diagnostic_attempts
                (tool, target_label, parameters_json, input_digest, status, summary_json, runtime_ms, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(tool),
                str(target_label),
                json.dumps(parameters or {}, sort_keys=True),
                str(input_digest),
                str(status),
                json.dumps(summary or {}, sort_keys=True),
                float(runtime_ms),
                created_at,
            ),
        )
        conn.commit()
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def query_diagnostic_attempts(
    tool: Optional[str] = None,
    input_digest: Optional[str] = None,
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query recorded P3 diagnostic attempts filtered optionally by tool and input_digest."""
    conn = _connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        clauses: List[str] = []
        params: List[Any] = []
        if tool is not None:
            clauses.append("tool = ?")
            params.append(str(tool))
        if input_digest is not None:
            clauses.append("input_digest = ?")
            params.append(str(input_digest))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM diagnostic_attempts {where_sql} ORDER BY diag_id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        rows = conn.execute(sql, params).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["parameters"] = json.loads(d["parameters_json"])
            except Exception:
                d["parameters"] = {}
            try:
                d["summary"] = json.loads(d["summary_json"])
            except Exception:
                d["summary"] = {}
            out.append(d)
        return out
    finally:
        conn.close()


def commit_page_batch_result(
    batch_id: str,
    page: Union[int, str],
    canonical_rune_sha256: str,
    solver_digest: str,
    policy_version: str,
    status: str,
    highest_tier_completed: int = -1,
    elapsed_sec: float = 0.0,
    termination_reason: Optional[str] = None,
    escalation_log: Optional[List[Dict[str, Any]]] = None,
    best_candidate: Optional[Dict[str, Any]] = None,
    pending_ledger_writes: Optional[Dict[str, Any]] = None,
    batch_status: Optional[str] = None,
    db_path: Optional[str] = None,
    e_stream_state: Optional[Dict[str, Any]] = None,
    promoted: bool = False,
    interrupter_mode: str = "NONE",
    unicity_status: str = "IDENTIFIABLE",
) -> Dict[str, Any]:
    """Atomically upsert a batch page checkpoint and commit deferred ledger writes."""
    canon_page = canonical_page(page)
    esc_json = json.dumps(escalation_log or [], sort_keys=True)
    best_json = json.dumps(best_candidate, sort_keys=True) if best_candidate is not None else None
    e_json = json.dumps(e_stream_state, sort_keys=True) if e_stream_state is not None else None
    promoted_int = 1 if promoted else 0
    c_imode = str(interrupter_mode or "NONE").strip().upper()
    c_unicity = str(unicity_status or "IDENTIFIABLE").strip().upper()
    writes = pending_ledger_writes or {}

    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            INSERT INTO batch_page_checkpoints (
                batch_id, canonical_page, canonical_rune_sha256, solver_digest,
                policy_version, status, highest_tier_completed, elapsed_sec,
                termination_reason, escalation_log_json, best_candidate_json,
                e_stream_state_json, promoted, interrupter_mode, unicity_status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(batch_id, canonical_page) DO UPDATE SET
                canonical_rune_sha256 = excluded.canonical_rune_sha256,
                solver_digest = excluded.solver_digest,
                policy_version = excluded.policy_version,
                status = excluded.status,
                highest_tier_completed = excluded.highest_tier_completed,
                elapsed_sec = excluded.elapsed_sec,
                termination_reason = excluded.termination_reason,
                escalation_log_json = excluded.escalation_log_json,
                best_candidate_json = excluded.best_candidate_json,
                e_stream_state_json = excluded.e_stream_state_json,
                promoted = excluded.promoted,
                interrupter_mode = excluded.interrupter_mode,
                unicity_status = excluded.unicity_status,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                batch_id,
                canon_page,
                canonical_rune_sha256,
                solver_digest,
                policy_version,
                status,
                int(highest_tier_completed),
                float(elapsed_sec),
                termination_reason,
                esc_json,
                best_json,
                e_json,
                promoted_int,
                c_imode,
                c_unicity,
            ),
        )

        if batch_status is not None:
            conn.execute(
                "UPDATE batch_runs SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE batch_id = ?",
                (batch_status, batch_id),
            )
        else:
            conn.execute(
                "UPDATE batch_runs SET updated_at = CURRENT_TIMESTAMP WHERE batch_id = ?",
                (batch_id,),
            )

        canon_rows: List[tuple] = []
        for item in writes.get("canonical_attempts") or []:
            canon_rows.append(
                _build_canonical_attempt_row(
                    page=item.get("page", canon_page),
                    method=item["method"],
                    parameters=item.get("parameters") or {},
                    input_digest=item.get("input_digest", ""),
                    score=float(item.get("score", 0.0)),
                    passed=bool(item.get("passed", False)),
                    result_preview=str(item.get("result_preview", "")),
                    method_version=int(item.get("method_version", 1)),
                    scorer_version=int(item.get("scorer_version", 1)),
                    word=item.get("word"),
                    interrupter_mode=str(item.get("interrupter_mode", c_imode) or "NONE"),
                    unicity_status=str(item.get("unicity_status", c_unicity) or "IDENTIFIABLE"),
                )
            )
        tested_rows = _build_attempts_batch_rows(writes.get("tested_keys") or [])
        all_attempt_rows = canon_rows + tested_rows
        attempts_inserted = 0
        if all_attempt_rows:
            before = conn.total_changes
            conn.executemany(
                """
                INSERT OR IGNORE INTO canonical_attempts (
                    page, method, method_version, parameters_json, input_digest,
                    canonical_key, score, scorer_version, passed_gatekeeper, result_preview, word,
                    interrupter_mode, unicity_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                all_attempt_rows,
            )
            attempts_inserted = conn.total_changes - before

        e_rows = [
            (
                str(r["scope"]),
                int(r["scope_step"]),
                canonical_page(r.get("page", canon_page)),
                str(r["family"]),
                float(r["e_value"]),
                float(r["gamma_weight"]),
                float(r["alpha_threshold"]),
                1 if r.get("rejected") else 0,
            )
            for r in (writes.get("online_e_stream") or [])
        ]
        e_inserted = 0
        if e_rows:
            before_e = conn.total_changes
            conn.executemany(
                """
                INSERT OR IGNORE INTO online_e_stream
                    (scope, scope_step, page, family, e_value, gamma_weight, alpha_threshold, rejected)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                e_rows,
            )
            e_inserted = conn.total_changes - before_e

        conn.commit()
        return {
            "batch_id": batch_id,
            "canonical_page": canon_page,
            "status": status,
            "canonical_attempts_inserted": attempts_inserted,
            "e_stream_rows_inserted": e_inserted,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def record_diagnostic_attempt(
    tool: str,
    target_label: str,
    parameters: Dict[str, Any],
    input_digest: str,
    status: str,
    summary: Dict[str, Any],
    runtime_ms: float,
    db_path: Optional[str] = None,
) -> int:
    """Persist one P3 diagnostic attempt (algebraic, rsa_audit, ecc_stream) in isolated ledger table."""
    conn = _connect(db_path)
    try:
        created_at = datetime.now(timezone.utc).isoformat()
        cur = conn.execute(
            """
            INSERT INTO diagnostic_attempts
                (tool, target_label, parameters_json, input_digest, status, summary_json, runtime_ms, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(tool),
                str(target_label),
                json.dumps(parameters or {}, sort_keys=True),
                str(input_digest),
                str(status),
                json.dumps(summary or {}, sort_keys=True),
                float(runtime_ms),
                created_at,
            ),
        )
        conn.commit()
        return int(cur.lastrowid or 0)
    finally:
        conn.close()


def query_diagnostic_attempts(
    tool: Optional[str] = None,
    input_digest: Optional[str] = None,
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query recorded P3 diagnostic attempts filtered optionally by tool and input_digest."""
    conn = _connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        clauses: List[str] = []
        params: List[Any] = []
        if tool is not None:
            clauses.append("tool = ?")
            params.append(str(tool))
        if input_digest is not None:
            clauses.append("input_digest = ?")
            params.append(str(input_digest))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM diagnostic_attempts {where_sql} ORDER BY diag_id DESC LIMIT ?"
        params.append(max(1, int(limit)))
        rows = conn.execute(sql, params).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["parameters"] = json.loads(d["parameters_json"])
            except Exception:
                d["parameters"] = {}
            try:
                d["summary"] = json.loads(d["summary_json"])
            except Exception:
                d["summary"] = {}
            out.append(d)
        return out
    finally:
        conn.close()
