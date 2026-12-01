"""
Evidence — Epistemic Evidence Register and Bayesian Hypothesis Accounting.
Standard library only: sqlite3, os, datetime. Zero external dependencies.

Enforces statistical rigor in cryptanalytic accounting:
A negative result is informative only in proportion to the statistical power of the detector.
- outcome 'positive' -> 'candidate'
- outcome 'negative' with detector_power >= 0.90 -> 'excluded'
- outcome 'negative' with detector_power < 0.90 -> 'inconclusive'
- Computes Bayesian posterior probabilities following negative trials.
"""

from __future__ import annotations
import sqlite3
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union

_DEFAULT_DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "vectordb", "ledger.sqlite3"))
_INIT_DB_PATH = os.environ.get("TRITHEMIUS_LEDGER_DB") or _DEFAULT_DB_PATH
DB_PATH = _INIT_DB_PATH


def _resolve_db_path(db_path: Optional[str]) -> str:
    if db_path is not None:
        return db_path
    if DB_PATH != _INIT_DB_PATH:
        return DB_PATH
    return os.environ.get("TRITHEMIUS_LEDGER_DB") or _DEFAULT_DB_PATH


def evidence_status(
    outcome: str,
    detector_power: float,
    threshold: float = 0.9,
    conditional: bool = False,
) -> str:
    """
    Classify hypothesis trial outcome:
    outcome in {'positive', 'negative'}.
    detector_power: empirical P(detect | planted cipher of this family and length).
    Returns 'candidate', 'conditional_negative', 'excluded', or 'inconclusive'.
    """
    clean_outcome = outcome.strip().lower()
    if clean_outcome == "positive":
        return "candidate"
    if conditional:
        return "conditional_negative"
    if detector_power >= threshold:
        return "excluded"
    return "inconclusive"


def posterior_after_negative(prior: float, detector_power: float) -> float:
    """
    Bayesian update of hypothesis probability P(H) following a negative test result:
    P(neg | H) = 1 - power, P(neg | not H) = 1.
    Posterior odds = prior_odds * (1 - detector_power).
    """
    if prior <= 0.0:
        return 0.0
    if prior >= 1.0:
        return 1.0
    if detector_power >= 1.0:
        return 0.0

    prior_odds = prior / (1.0 - prior)
    post_odds = prior_odds * (1.0 - detector_power)
    return post_odds / (1.0 + post_odds)


def init_evidence_schema(db_path: Optional[Union[str, Path]] = None) -> None:
    """Ensure detector_power table and epistemic columns exist in SQLite database."""
    resolved = _resolve_db_path(str(db_path) if db_path is not None else None)
    parent = os.path.dirname(os.path.abspath(resolved))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(resolved)
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS detector_power (
                detector_id TEXT NOT NULL,
                family      TEXT NOT NULL,
                n_symbols   INTEGER NOT NULL,
                power       REAL NOT NULL,
                trials      INTEGER NOT NULL,
                measured_at TEXT NOT NULL,
                anti_repeat_p_keep REAL DEFAULT 1.0,
                corpus_sha256 TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                PRIMARY KEY (detector_id, family, n_symbols)
            );
        """)
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(detector_power)").fetchall()
        }
        migrations = (
            ("anti_repeat_p_keep", "REAL DEFAULT 1.0"),
            ("corpus_sha256", "TEXT DEFAULT ''"),
            ("notes", "TEXT DEFAULT ''"),
        )
        for col, col_def in migrations:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE detector_power ADD COLUMN {col} {col_def};")
        conn.commit()
    finally:
        conn.close()


def record_detector_power(
    detector_id: str,
    family: str,
    n_symbols: int,
    power: float,
    trials: int,
    db_path: Optional[Union[str, Path]] = None,
    anti_repeat_p_keep: float = 1.0,
    corpus_sha256: str = "",
    notes: str = "",
) -> None:
    """Persist empirical detector power measurement to the ledger."""
    resolved = _resolve_db_path(str(db_path) if db_path is not None else None)
    init_evidence_schema(resolved)
    conn = sqlite3.connect(resolved)
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute("""
            INSERT OR REPLACE INTO detector_power (
                detector_id, family, n_symbols, power, trials, measured_at,
                anti_repeat_p_keep, corpus_sha256, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            detector_id,
            family,
            int(n_symbols),
            float(power),
            int(trials),
            ts,
            float(anti_repeat_p_keep),
            str(corpus_sha256 or ""),
            str(notes or ""),
        ))
        conn.commit()
    finally:
        conn.close()


def record_plant_and_recover_report(
    report: Dict[str, Any],
    db_path: Optional[Union[str, Path]] = None,
    corpus_sha256: str = "",
    donation_rejected: Optional[bool] = None,
) -> None:
    """Persist a pure plant_and_recover_benchmark report dictionary to SQLite."""
    notes = str(report.get("notes", ""))
    if donation_rejected is not None:
        tag = f"donation_rejected={bool(donation_rejected)}"
        notes = f"{notes}; {tag}" if notes else tag
    record_detector_power(
        detector_id=str(report.get("detector_id", "unknown")),
        family=str(report.get("family", "unknown")),
        n_symbols=int(report.get("n_symbols", 0)),
        power=float(report.get("power", 0.0)),
        trials=int(report.get("trials", 0)),
        db_path=db_path,
        anti_repeat_p_keep=float(report.get("anti_repeat_p_keep", 1.0)),
        corpus_sha256=str(corpus_sha256 or report.get("corpus_sha256", "")),
        notes=notes,
    )


def get_detector_power(
    detector_id: str,
    family: str,
    n_symbols: int,
    db_path: Optional[str] = None,
) -> Optional[float]:
    """Retrieve recorded empirical power for a given detector, family, and text length."""
    resolved = _resolve_db_path(db_path)
    if not os.path.exists(resolved):
        return None
    conn = sqlite3.connect(resolved)
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        cur = conn.execute("""
            SELECT power FROM detector_power
            WHERE detector_id = ? AND family = ? AND n_symbols = ?
        """, (detector_id, family, n_symbols))
        row = cur.fetchone()
        return float(row[0]) if row else None
    except sqlite3.OperationalError:
        return None
    finally:
        conn.close()
