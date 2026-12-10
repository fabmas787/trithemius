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
import json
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
    from agents.ledger import get_db_path

    return get_db_path()


def _canonical_params_json(
    params_json: str = "{}",
    params: Optional[Dict[str, Any]] = None,
) -> str:
    if params is not None:
        return json.dumps(params, sort_keys=True, separators=(",", ":"))
    raw = (params_json or "{}").strip()
    if not raw:
        return "{}"
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return json.dumps(parsed, sort_keys=True, separators=(",", ":"))
    except Exception:
        pass
    return raw


def evidence_status(
    outcome: str,
    detector_power: Optional[float],
    threshold: float = 0.9,
    conditional: bool = False,
    unicity_status: str = "IDENTIFIABLE",
) -> str:
    """
    Classify hypothesis trial outcome:
    outcome in {'positive', 'negative'}.
    detector_power: empirical P(detect | planted cipher of this family and length) or None.
    Returns 'candidate', 'conditional_negative', 'excluded', or 'inconclusive'.
    """
    clean_outcome = outcome.strip().lower()
    if clean_outcome == "positive":
        return "candidate"
    if str(unicity_status or "IDENTIFIABLE").strip().upper() == "UNDERDETERMINED":
        return "inconclusive"
    if conditional:
        return "conditional_negative"
    if detector_power is None or detector_power < threshold:
        return "inconclusive"
    return "excluded"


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


_DETECTOR_POWER_DDL = """
    CREATE TABLE IF NOT EXISTS {table} (
        detector_id TEXT NOT NULL,
        family      TEXT NOT NULL,
        n_symbols   INTEGER NOT NULL,
        interrupter_mode TEXT NOT NULL DEFAULT 'NONE',
        params_json TEXT NOT NULL DEFAULT '{}',
        unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE',
        power       REAL NOT NULL,
        trials      INTEGER NOT NULL,
        measured_at TEXT NOT NULL,
        anti_repeat_p_keep REAL DEFAULT 1.0,
        corpus_sha256 TEXT DEFAULT '',
        notes TEXT DEFAULT '',
        PRIMARY KEY (detector_id, family, n_symbols, interrupter_mode, params_json)
    );
"""


def invalidate_underdetermined_exclusions(
    db_path: Optional[Union[str, Path]] = None,
    language_entropy_bits: float = 2.5,
) -> int:
    """
    Mark legacy detector_power rows whose cipher family is information-theoretically
    UNDERDETERMINED at their recorded n_symbols without deleting historical rows.
    """
    resolved = _resolve_db_path(str(db_path) if db_path is not None else None)
    if not os.path.exists(resolved):
        return 0
    from ciphers.unicity import classify_unicity, estimate_keyspace_entropy_bits

    conn = sqlite3.connect(resolved)
    conn.execute("PRAGMA busy_timeout=30000")
    updated = 0
    try:
        rows = conn.execute(
            """
            SELECT detector_id, family, n_symbols, interrupter_mode, params_json, unicity_status, notes
            FROM detector_power
            WHERE unicity_status != 'UNDERDETERMINED'
            """
        ).fetchall()
        for det_id, fam, n_sym, imode, p_json, _u_stat, notes in rows:
            try:
                parsed = json.loads(p_json or "{}")
            except Exception:
                parsed = {}
            if not isinstance(parsed, dict):
                parsed = {}

            if not parsed:
                # Exempt legacy parameterless rows unless minimum keyspace is known without params
                try:
                    estimate_keyspace_entropy_bits(str(fam))
                except ValueError:
                    continue

            report = classify_unicity(str(fam), int(n_sym), language_entropy_bits=language_entropy_bits, **parsed)
            if report.get("status") == "UNDERDETERMINED":
                cur_notes = str(notes or "")
                if "underdetermined_cap=true" not in cur_notes:
                    new_notes = f"{cur_notes}; underdetermined_cap=true" if cur_notes else "underdetermined_cap=true"
                else:
                    new_notes = cur_notes
                conn.execute(
                    """
                    UPDATE detector_power
                    SET unicity_status = 'UNDERDETERMINED', notes = ?
                    WHERE detector_id = ? AND family = ? AND n_symbols = ?
                      AND interrupter_mode = ? AND params_json = ?
                    """,
                    (new_notes, det_id, fam, n_sym, imode, p_json),
                )
                updated += 1
        if updated:
            conn.commit()
    except sqlite3.OperationalError:
        return 0
    finally:
        conn.close()
    return updated


def init_evidence_schema(db_path: Optional[Union[str, Path]] = None) -> None:
    """Ensure detector_power table and epistemic columns exist in SQLite database."""
    resolved = _resolve_db_path(str(db_path) if db_path is not None else None)
    parent = os.path.dirname(os.path.abspath(resolved))
    if parent:
        os.makedirs(parent, exist_ok=True)

    conn = sqlite3.connect(resolved)
    conn.execute("PRAGMA busy_timeout=30000")
    rebuilt = False
    try:
        table_exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='detector_power'"
        ).fetchone() is not None

        if not table_exists:
            conn.execute(_DETECTOR_POWER_DDL.replace("{table}", "detector_power"))
            conn.commit()
            return

        info = conn.execute("PRAGMA table_info(detector_power)").fetchall()
        existing_cols = {row[1] for row in info}
        pk_cols = [row[1] for row in sorted((r for r in info if r[5] > 0), key=lambda r: r[5])]
        target_pk = ["detector_id", "family", "n_symbols", "interrupter_mode", "params_json"]
        needs_rebuild = (
            pk_cols != target_pk
            or "interrupter_mode" not in existing_cols
            or "params_json" not in existing_cols
            or "unicity_status" not in existing_cols
        )
        if not needs_rebuild:
            return

        conn.close()
        if os.path.exists(resolved) and os.path.getsize(resolved) > 0:
            from agents.ledger import backup_ledger

            backup_ledger(resolved)

        conn = sqlite3.connect(resolved)
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DROP TABLE IF EXISTS detector_power_new")
        conn.execute(_DETECTOR_POWER_DDL.replace("{table}", "detector_power_new"))

        imode_expr = "COALESCE(interrupter_mode, 'NONE')" if "interrupter_mode" in existing_cols else "'NONE'"
        pjson_expr = "COALESCE(params_json, '{}')" if "params_json" in existing_cols else "'{}'"
        ustat_expr = "COALESCE(unicity_status, 'IDENTIFIABLE')" if "unicity_status" in existing_cols else "'IDENTIFIABLE'"
        ar_expr = "COALESCE(anti_repeat_p_keep, 1.0)" if "anti_repeat_p_keep" in existing_cols else "1.0"
        sha_expr = "COALESCE(corpus_sha256, '')" if "corpus_sha256" in existing_cols else "''"
        notes_expr = "COALESCE(notes, '')" if "notes" in existing_cols else "''"

        conn.execute(
            f"""
            INSERT INTO detector_power_new (
                detector_id, family, n_symbols, interrupter_mode, params_json,
                unicity_status, power, trials, measured_at,
                anti_repeat_p_keep, corpus_sha256, notes
            )
            SELECT
                detector_id, family, n_symbols, {imode_expr}, {pjson_expr},
                {ustat_expr}, power, trials, measured_at,
                {ar_expr}, {sha_expr}, {notes_expr}
            FROM detector_power
            """
        )
        conn.execute("DROP TABLE detector_power")
        conn.execute("ALTER TABLE detector_power_new RENAME TO detector_power")
        conn.commit()
        rebuilt = True
    finally:
        conn.close()

    if rebuilt:
        invalidate_underdetermined_exclusions(db_path=resolved)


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
    interrupter_mode: str = "NONE",
    params_json: str = "{}",
    params: Optional[Dict[str, Any]] = None,
    unicity_status: Optional[str] = None,
) -> None:
    """Persist empirical detector power measurement to the ledger."""
    resolved = _resolve_db_path(str(db_path) if db_path is not None else None)
    init_evidence_schema(resolved)
    c_imode = str(interrupter_mode or "NONE").strip().upper()
    c_params_json = _canonical_params_json(params_json=params_json, params=params)
    eff_unicity = str(unicity_status).strip().upper() if unicity_status is not None else "IDENTIFIABLE"
    if unicity_status is None:
        try:
            from ciphers.unicity import classify_unicity, estimate_keyspace_entropy_bits

            parsed = json.loads(c_params_json)
            if isinstance(parsed, dict):
                estimate_keyspace_entropy_bits(family, **parsed)
                eff_unicity = classify_unicity(family, int(n_symbols), **parsed)["status"]
        except Exception:
            eff_unicity = "IDENTIFIABLE"

    conn = sqlite3.connect(resolved)
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        ts = datetime.now(timezone.utc).isoformat()
        conn.execute("""
            INSERT OR REPLACE INTO detector_power (
                detector_id, family, n_symbols, interrupter_mode, params_json,
                unicity_status, power, trials, measured_at,
                anti_repeat_p_keep, corpus_sha256, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            detector_id,
            family,
            int(n_symbols),
            c_imode,
            c_params_json,
            eff_unicity,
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
        interrupter_mode=str(report.get("interrupter_mode", "NONE") or "NONE"),
        params_json=str(report.get("params_json", "{}") or "{}"),
        params=report.get("params") if isinstance(report.get("params"), dict) else None,
        unicity_status=report.get("unicity_status"),
    )


def get_detector_power(
    detector_id: str,
    family: str,
    n_symbols: int,
    db_path: Optional[str] = None,
    interrupter_mode: str = "NONE",
    params_json: str = "{}",
    params: Optional[Dict[str, Any]] = None,
) -> Optional[float]:
    """Retrieve recorded empirical power for a given detector, family, mode, and text length."""
    resolved = _resolve_db_path(db_path)
    if not os.path.exists(resolved):
        return None
    c_imode = str(interrupter_mode or "NONE").strip().upper()
    c_params_json = _canonical_params_json(params_json=params_json, params=params)
    conn = sqlite3.connect(resolved)
    conn.execute("PRAGMA busy_timeout=30000")
    try:
        cur = conn.execute("""
            SELECT power FROM detector_power
            WHERE detector_id = ? AND family = ? AND n_symbols = ?
              AND interrupter_mode = ? AND params_json = ?
        """, (detector_id, family, n_symbols, c_imode, c_params_json))
        row = cur.fetchone()
        if row is not None:
            return float(row[0])
        return None
    except sqlite3.OperationalError:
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
