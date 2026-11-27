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
import sqlite3
import os
import re
import json
import math
import hashlib
import struct
import sys
import zlib
from datetime import datetime, timezone
from typing import Union, Optional, List, Dict, Any, Sequence, Set, Tuple

_DEFAULT_DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "vectordb", "ledger.sqlite3"))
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


def get_vector_dir() -> str:
    """Resolve active ledger directory, honoring VECTOR_DIR patches and env overrides."""
    if VECTOR_DIR != _INIT_VECTOR_DIR:
        return VECTOR_DIR
    env_db = os.environ.get("TRITHEMIUS_LEDGER_DB")
    if env_db:
        return os.path.dirname(os.path.abspath(env_db))
    return _DEFAULT_VECTOR_DIR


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

    # Check if migration is needed before schema changes
    if db_exists:
        try:
            chk = sqlite3.connect(resolved)
            cur = chk.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='canonical_attempts'")
            has_canonical = cur.fetchone() is not None
            chk.close()
            if not has_canonical:
                backup_ledger(resolved)
        except Exception:
            pass

    conn = sqlite3.connect(resolved)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except Exception:
        pass
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")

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
    return conn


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

    p_json = canonical_json(parameters)
    raw = f"{c_page}:{c_method}:{method_version}:{p_json}:{input_digest}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def has_attempt_been_tried(page: Union[int, str], method: str, parameters: dict,
                           input_digest: str, method_version: int = 1,
                           db_path: Optional[str] = None) -> Optional[dict]:
    """O(1) lookup against canonical_key index. Returns previous attempt details or None."""
    ckey = canonical_key(page, method, parameters, input_digest, method_version=method_version)
    conn = _connect(db_path)
    cur = conn.execute(
        "SELECT score, passed_gatekeeper, result_preview, scorer_version, created_at "
        "FROM canonical_attempts WHERE canonical_key = ?",
        (ckey,)
    )
    row = cur.fetchone()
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


def log_canonical_attempt(page: Union[int, str], method: str, parameters: dict,
                          input_digest: str, score: float, passed: bool,
                          result_preview: str = "", method_version: int = 1,
                          scorer_version: int = 1, word: Optional[str] = None,
                          db_path: Optional[str] = None) -> bool:
    """Insert or ignore canonical attempt. Returns True if newly logged, False if duplicate."""
    ckey = canonical_key(page, method, parameters, input_digest, method_version=method_version)
    c_page = canonical_page(page)
    c_method = method.strip().lower()
    p_json = canonical_json(parameters)
    preview = (result_preview or "")[:200]
    target_word = (word or parameters.get("word") or parameters.get("key") or "")
    if isinstance(target_word, str):
        target_word = target_word.strip().upper()
    else:
        target_word = ""

    conn = _connect(db_path)
    try:
        cur = conn.execute("""
            INSERT OR IGNORE INTO canonical_attempts (
                page, method, method_version, parameters_json, input_digest,
                canonical_key, score, scorer_version, passed_gatekeeper, result_preview, word
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            c_page, c_method, int(method_version), p_json, input_digest,
            ckey, float(score), int(scorer_version), 1 if passed else 0, preview, target_word
        ))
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
    try:
        conn = _connect(resolved)
        where_clauses = []
        params = []
        if page is not None:
            c_p = canonical_page(page)
            where_clauses.append("page = ?")
            params.append(c_p)
        if family is not None:
            where_clauses.append("method LIKE ?")
            params.append(f"%{family.strip().lower()}%")

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        cur = conn.execute(f"SELECT COUNT(*) FROM canonical_attempts {where_sql}", params)
        count_canonical = cur.fetchone()[0]

        cur_leg = conn.execute(f"SELECT COUNT(*) FROM attempts {where_sql}", params)
        count_legacy = cur_leg.fetchone()[0]

        conn.close()
        return count_canonical + count_legacy
    except Exception:
        return 0


# -----------------------------------------------------------------------------
# Legacy Interface (Preserved for compatibility)
# -----------------------------------------------------------------------------

def log_attempt(page: str, method: str, key: str = None, result: str = None,
                success: bool = False, notes: str = None, db_path: Optional[str] = None):
    conn = _connect(db_path)
    conn.execute(
        "INSERT INTO attempts (page, method, key, result, success, notes, timestamp) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (canonical_page(page), method, key, result, int(success), notes, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()


def has_been_tried(
    page: str,
    method: str,
    key: str = None,
    db_path: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
) -> bool:
    conn = _connect(db_path)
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
        )
        cur = conn.execute(
            "SELECT 1 FROM canonical_attempts WHERE fingerprint=? LIMIT 1",
            (fp,),
        )
        found = cur.fetchone() is not None
        conn.close()
        return found

    prefix = f"{c_method}:"
    prefix_len = len(prefix)
    if key is not None:
        cur = conn.execute(
            "SELECT 1 FROM attempts WHERE page=? AND method=? AND key=? LIMIT 1",
            (page, method, key),
        )
        found = cur.fetchone() is not None
        if not found:
            c_word = str(key).strip().upper()
            cur = conn.execute(
                "SELECT 1 FROM canonical_attempts "
                "WHERE page=? AND (method=? OR substr(method, 1, ?)=?) AND word=? LIMIT 1",
                (c_page, c_method, prefix_len, prefix, c_word),
            )
            found = cur.fetchone() is not None
    else:
        cur = conn.execute(
            "SELECT 1 FROM attempts WHERE page=? AND method=? LIMIT 1",
            (page, method),
        )
        found = cur.fetchone() is not None
        if not found:
            cur = conn.execute(
                "SELECT 1 FROM canonical_attempts "
                "WHERE page=? AND (method=? OR substr(method, 1, ?)=?) LIMIT 1",
                (c_page, c_method, prefix_len, prefix),
            )
            found = cur.fetchone() is not None
    conn.close()
    return found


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
                )
                p_json = canonical_json(params)
                c_key = hashlib.sha256(f"{c_page}:{c_method}:{fp}".encode("utf-8")).hexdigest()
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO canonical_attempts
                    (page, method, method_version, parameters_json, input_digest, canonical_key, score, scorer_version, passed_gatekeeper, result_preview, fingerprint)
                    VALUES (?, ?, 1, ?, ?, ?, ?, 1, ?, ?, ?)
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


def get_history(page: str = None, method: str = None, successful_only: bool = False, db_path: Optional[str] = None) -> list:
    conn = _connect(db_path)
    query = "SELECT page, method, key, result, success, notes, timestamp FROM attempts WHERE 1=1"
    params = []
    if page:
        query += " AND page=?"
        params.append(page)
    if method:
        query += " AND method=?"
        params.append(method)
    if successful_only:
        query += " AND success=1"
    query += " ORDER BY timestamp DESC"

    cur = conn.execute(query, params)
    rows = cur.fetchall()
    conn.close()

    cols = ["page", "method", "key", "result", "success", "notes", "timestamp"]
    return [dict(zip(cols, row)) for row in rows]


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
    try:
        log_canonical_attempt(
            page=c_page,
            method=c_method,
            parameters=params,
            input_digest=f"word_{word_clean}",
            score=score,
            passed=passed,
            result_preview=result_preview,
            word=word_clean,
            db_path=db_sqlite,
        )
    except Exception:
        pass

    return True


def record_attempts_batch(
    attempts: List[Dict[str, Any]],
    db_dir: Optional[str] = None,
    sync_vector: bool = False,
) -> int:
    """
    Batch records multiple cryptanalytic attempts into the SQLite ledger.
    """
    if not attempts:
        return 0

    valid_attempts = []
    for a in attempts:
        w = str(a.get("word", "")).strip().upper()
        if not w:
            continue
        p = canonical_page(a.get("page", "unknown"))
        m = str(a.get("method", "UNKNOWN")).strip().upper()
        score = float(a.get("score", 0.0))
        passed = bool(a.get("passed", False))
        preview = str(a.get("result_preview", ""))[:200]
        valid_attempts.append({
            "page": p,
            "word": w,
            "method": m,
            "score": score,
            "passed": passed,
            "result_preview": preview,
            "parameters": a.get("parameters") or {"word": w},
        })

    if not valid_attempts:
        return 0

    db_sqlite = _resolve_db_from_dir(db_dir)
    try:
        for a in valid_attempts:
            log_canonical_attempt(
                page=a["page"],
                method=a["method"],
                parameters=a["parameters"],
                input_digest=f"word_{a['word']}",
                score=a["score"],
                passed=a["passed"],
                result_preview=a["result_preview"],
                word=a["word"],
                db_path=db_sqlite,
            )
    except Exception:
        pass

    return len(valid_attempts)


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
        try:
            conn = sqlite3.connect(db_sqlite)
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
                clauses.append("LOWER(method) LIKE ?")
                params.append(f"{c_prefix.lower()}%")
            if clauses:
                query += " WHERE " + " AND ".join(clauses)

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
                    except Exception:
                        pass

            leg_query = "SELECT key FROM attempts"
            leg_params = []
            leg_clauses = ["key IS NOT NULL"]
            if c_page is not None:
                leg_clauses.append("page = ?")
                leg_params.append(c_page)
            if c_method is not None:
                leg_clauses.append("method = ?")
                leg_params.append(c_method)
            if c_prefix is not None:
                leg_clauses.append("method LIKE ?")
                leg_params.append(f"{c_prefix}%")
            leg_query += " WHERE " + " AND ".join(leg_clauses)
            cur_leg = conn.execute(leg_query, leg_params)
            for (k,) in cur_leg.fetchall():
                if k:
                    clean_k = k.split()[0].strip().upper()
                    if clean_k:
                        tested.add(clean_k)
            conn.close()
        except Exception:
            pass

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

    try:
        conn = sqlite3.connect(db_sqlite)
        cur = conn.execute(
            "SELECT method, word, parameters_json FROM canonical_attempts "
            "WHERE page = ? AND (LOWER(method) = 'crib_drag' OR LOWER(method) LIKE 'crib_drag_%')",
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
        conn.close()
    except sqlite3.Error:
        pass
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
    try:
        conn = sqlite3.connect(db_sqlite)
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
        conn.close()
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
