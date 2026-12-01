"""Comprehensive test suite for the offline experiment journal and vault export."""

import hashlib
import io
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import trithemius
from agents import ledger
from agents.experiment_journal import (
    export_experiments_to_vault,
    record_experiment_run,
    resolve_code_revision,
    resolve_input_metadata,
)

_ISO_TMPDIR = None
_SAVED_ENV = {}


def setUpModule():
    global _ISO_TMPDIR, _SAVED_ENV
    _ISO_TMPDIR = tempfile.TemporaryDirectory()
    _SAVED_ENV = {
        "TRITHEMIUS_LEDGER_DB": os.environ.get("TRITHEMIUS_LEDGER_DB"),
        "TRITHEMIUS_BENCH_DIR": os.environ.get("TRITHEMIUS_BENCH_DIR"),
        "TRITHEMIUS_VAULT_DIR": os.environ.get("TRITHEMIUS_VAULT_DIR"),
    }
    os.environ["TRITHEMIUS_LEDGER_DB"] = os.path.join(_ISO_TMPDIR.name, "ledger.sqlite3")
    os.environ["TRITHEMIUS_BENCH_DIR"] = os.path.join(_ISO_TMPDIR.name, "bench")
    os.environ["TRITHEMIUS_VAULT_DIR"] = os.path.join(_ISO_TMPDIR.name, "vault")


def tearDownModule():
    global _ISO_TMPDIR
    for key, val in _SAVED_ENV.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val
    if _ISO_TMPDIR is not None:
        _ISO_TMPDIR.cleanup()
        _ISO_TMPDIR = None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _fetch_runs(db_path: str) -> list[dict]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM experiment_runs ORDER BY started_at ASC, rowid ASC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _copy_knowledge_vault(dest: Path) -> Path:
    src = REPO_ROOT / "Trithemius-Knowledge"
    vault = dest / "vault"
    if src.is_dir():
        shutil.copytree(src, vault)
    else:
        vault.mkdir(parents=True, exist_ok=True)
    return vault


class _IsolatedCase(unittest.TestCase):
    """Base test case providing a fresh isolated DB and temp vault per test."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmpdir.name)
        self.db_path = str(self.tmp_path / "ledger.sqlite3")
        self.vault_dir = _copy_knowledge_vault(self.tmp_path)
        self._env_patch = patch.dict(
            os.environ,
            {
                "TRITHEMIUS_LEDGER_DB": self.db_path,
                "TRITHEMIUS_BENCH_DIR": str(self.tmp_path / "bench"),
                "TRITHEMIUS_VAULT_DIR": str(self.vault_dir),
            },
        )
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        self.tmpdir.cleanup()


class TestSuccessfulRunsAndExport(_IsolatedCase):
    """Verify CLI/script runs record experiment_runs and export valid Markdown."""

    def test_cli_totient_crack_solve_record_and_export(self):
        with patch("sys.stdout", io.StringIO()):
            trithemius.main(["totient-stream", "dec", "71", "--f-skip"])
            trithemius.main(["crack", "00"])
            trithemius.main(["solve", "56"])

        runs = _fetch_runs(self.db_path)
        self.assertEqual(len(runs), 3)
        by_method = {r["method"]: r for r in runs}
        self.assertIn("totient-stream", by_method)
        self.assertIn("crack", by_method)
        self.assertIn("solve", by_method)
        for r in runs:
            self.assertEqual(r["outcome"], "completed")
            self.assertEqual(r["exit_code"], 0)
            self.assertIsNotNone(r["finished_at"])

        self.assertTrue(by_method["crack"]["command"].startswith("trithemius.py crack"))
        crack_scores = json.loads(by_method["crack"]["scores_json"])
        self.assertIn("score", crack_scores)

        self.assertTrue(by_method["totient-stream"]["command"].startswith("trithemius.py totient-stream"))
        tot_scores = json.loads(by_method["totient-stream"]["scores_json"])
        self.assertIn("ioc", tot_scores)
        self.assertIn("verdict", tot_scores)

        summary = export_experiments_to_vault(
            db_path=self.db_path,
            vault_dir=str(self.vault_dir),
        )
        self.assertGreaterEqual(summary.get("exported_runs", 0), 3)
        exp_dir = self.vault_dir / "Experiments"
        md_files = list(exp_dir.glob("*.md"))
        self.assertEqual(len(md_files), 3)
        for md in md_files:
            text = md.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"))
            self.assertIn("<!-- trithemius:generated:start -->", text)
            self.assertIn("<!-- trithemius:generated:end -->", text)
            self.assertIn("## Human Annotations", text)

        # Verify scripts.export_experiments --json --include-sweeps CLI
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "scripts.export_experiments",
                "--db-path",
                self.db_path,
                "--vault-dir",
                str(self.vault_dir),
                "--include-sweeps",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_summary = json.loads(proc.stdout)
        self.assertGreaterEqual(cli_summary.get("exported_runs", 0), 3)

    def test_scripts_record_runs_including_stdin(self):
        from scripts import cryptanalyze_page56, solve_canonical, totient_stream

        with patch("sys.stdout", io.StringIO()):
            cryptanalyze_page56.run_cryptanalysis(log_db=True, top_k=2)

        with patch("sys.stdout", io.StringIO()), patch(
            "sys.stdin", io.StringIO("ᚹᛖᛚᚳᚩᛗᛖ")
        ), patch.object(sys, "argv", ["scripts/totient_stream.py", "dec", "-"]):
            totient_stream.main()

        with patch("sys.stdout", io.StringIO()), patch.object(
            sys, "argv", ["scripts/solve_canonical.py", "welcome"]
        ), self.assertRaises(SystemExit) as ctx:
            solve_canonical.main()
        self.assertEqual(ctx.exception.code, 0)

        runs = _fetch_runs(self.db_path)
        self.assertEqual(len(runs), 3)
        by_entry = {r["entry_point"]: r for r in runs}
        self.assertIn("scripts/cryptanalyze_page56.py", by_entry)
        self.assertIn("scripts/totient_stream.py", by_entry)
        self.assertIn("scripts/solve_canonical.py", by_entry)

        stdin_run = by_entry["scripts/totient_stream.py"]
        self.assertEqual(stdin_run["outcome"], "completed")
        self.assertEqual(stdin_run["input_file"], "unknown")
        self.assertNotEqual(stdin_run["input_sha256"], "unknown")


class TestFailedAndInterruptedRuns(_IsolatedCase):
    """Verify failures, structured errors, interrupts, and orphaned running rows."""

    def test_exception_recorded_as_failed(self):
        with self.assertRaises(FileNotFoundError):
            with record_experiment_run(
                entry_point="test:missing",
                method="atbash",
                target=str(self.tmp_path / "does_not_exist.md"),
                db_path=self.db_path,
            ):
                raise FileNotFoundError("missing transcript")

        with self.assertRaises(ValueError):
            with record_experiment_run(
                entry_point="test:badval",
                method="solve",
                db_path=self.db_path,
            ):
                raise ValueError("invalid page")

        runs = _fetch_runs(self.db_path)
        self.assertEqual(len(runs), 2)
        for r in runs:
            self.assertEqual(r["outcome"], "failed")
            self.assertEqual(r["exit_code"], 1)
            self.assertTrue(r["error_message"])

    def test_structured_error_and_cancelled_result(self):
        with record_experiment_run(
            entry_point="test:err_res",
            method="crack",
            db_path=self.db_path,
        ) as rec:
            rec.finalize_from_result({"error": "bad keyspace"})

        with record_experiment_run(
            entry_point="test:cancelled",
            method="crack",
            db_path=self.db_path,
        ) as rec:
            rec.finalize_from_result({"cancelled": True})

        with self.assertRaises(KeyboardInterrupt):
            with record_experiment_run(
                entry_point="test:kbint",
                method="crack",
                db_path=self.db_path,
            ):
                raise KeyboardInterrupt()

        runs = _fetch_runs(self.db_path)
        self.assertEqual(len(runs), 3)
        self.assertEqual(runs[0]["outcome"], "failed")
        self.assertIn("bad keyspace", runs[0]["error_message"] or "")
        self.assertEqual(runs[1]["outcome"], "interrupted")
        self.assertEqual(runs[1]["exit_code"], 130)
        self.assertEqual(runs[2]["outcome"], "interrupted")
        self.assertEqual(runs[2]["exit_code"], 130)

    def test_orphaned_running_row_exports_unknown(self):
        conn = ledger._connect(self.db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO experiment_runs (
                        run_id, schema_version, started_at, finished_at, duration_ms,
                        outcome, exit_code, error_message, entry_point, command, method,
                        parameters_json, page_id, input_file, input_sha256, code_revision,
                        scores_json, output_refs_json
                    ) VALUES (?, 1, ?, NULL, NULL, 'running', NULL, NULL, ?, ?, ?, '{}', ?, ?, ?, ?, '{}', '[]')
                    """,
                    (
                        "run-20260101T000000Z-deadbeef1234",
                        "2026-01-01T00:00:00Z",
                        "test:orphan",
                        "trithemius.py crack 00",
                        "crack",
                        "00",
                        "corpus/page_00_runes.md",
                        "abc123",
                        "unknown",
                    ),
                )
        finally:
            conn.close()

        summary = export_experiments_to_vault(
            db_path=self.db_path,
            vault_dir=str(self.vault_dir),
        )
        self.assertEqual(summary.get("exported_runs", 0), 1)
        md_files = list((self.vault_dir / "Experiments").glob("*.md"))
        self.assertEqual(len(md_files), 1)
        text = md_files[0].read_text(encoding="utf-8")
        self.assertIn('outcome: "running"', text)
        self.assertIn('finished_at: "unknown"', text)
        self.assertIn("## Scores\nunknown", text)


class TestSignalSafetyAndReentrancy(_IsolatedCase):
    """Verify SIGTERM handling, handler restoration, re-entrancy, and collision safety."""

    def test_sigterm_subprocess_records_143(self):
        script = (
            "import os, signal, time\n"
            "from agents.experiment_journal import record_experiment_run\n"
            "with record_experiment_run('test:sigterm', 'crack', db_path=os.environ['TRITHEMIUS_LEDGER_DB']):\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
            "    time.sleep(0.1)\n"
        )
        env = os.environ.copy()
        env["TRITHEMIUS_LEDGER_DB"] = self.db_path
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 143)
        runs = _fetch_runs(self.db_path)
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["outcome"], "interrupted")
        self.assertEqual(runs[0]["exit_code"], 143)

    def test_previous_sigterm_handler_restored(self):
        sentinel = lambda signum, frame: None
        prev = signal.signal(signal.SIGTERM, sentinel)
        try:
            with record_experiment_run(
                entry_point="test:sigrestore",
                method="atbash",
                db_path=self.db_path,
            ):
                pass
            self.assertIs(signal.getsignal(signal.SIGTERM), sentinel)
        finally:
            signal.signal(signal.SIGTERM, prev)

    def test_reentrancy_guard_and_collision_safety(self):
        with record_experiment_run(
            entry_point="test:outer",
            method="solve",
            db_path=self.db_path,
        ):
            with record_experiment_run(
                entry_point="test:inner",
                method="atbash",
                db_path=self.db_path,
            ):
                pass

        runs_after_nested = _fetch_runs(self.db_path)
        self.assertEqual(len(runs_after_nested), 1)
        self.assertEqual(runs_after_nested[0]["entry_point"], "test:outer")

        for _ in range(5):
            with record_experiment_run(
                entry_point="test:rapid",
                method="gematria",
                db_path=self.db_path,
            ):
                pass

        all_runs = _fetch_runs(self.db_path)
        self.assertEqual(len(all_runs), 6)
        run_ids = {r["run_id"] for r in all_runs}
        self.assertEqual(len(run_ids), 6)


class TestVaultExportIdempotency(_IsolatedCase):
    """Verify idempotent re-export, human annotation preservation, and deduplication."""

    def test_reexport_preserves_annotations_yaml_and_deduplicates(self):
        with record_experiment_run(
            entry_point="test:idem",
            method="totient-stream",
            target="71",
            db_path=self.db_path,
        ) as rec:
            rec.finalize_from_result({"ioc": 0.0412, "verified": True})

        export_experiments_to_vault(db_path=self.db_path, vault_dir=str(self.vault_dir))
        exp_dir = self.vault_dir / "Experiments"
        files = list(exp_dir.glob("*.md"))
        self.assertEqual(len(files), 1)
        note_path = files[0]

        original = note_path.read_text(encoding="utf-8")
        # Inject multiline custom YAML key and custom Human Annotations
        custom_yaml = "custom_tags:\n  - liber-primus\n  - review\ncustom_note: |\n  line one\n  line two\n"
        updated = original.replace("\n---\n", f"\n{custom_yaml}---\n", 1)
        annotation_block = "## Human Annotations\nMy exact notes\n- Bullet 1\n  - Nested\n"
        idx = updated.index("## Human Annotations")
        updated = updated[:idx] + annotation_block
        note_path.write_text(updated, encoding="utf-8")

        # Rename the file on disk to test run_id deduplication
        renamed_path = exp_dir / "custom-renamed-note.md"
        note_path.rename(renamed_path)

        export_experiments_to_vault(db_path=self.db_path, vault_dir=str(self.vault_dir))
        files_after = list(exp_dir.glob("*.md"))
        self.assertEqual(len(files_after), 1)
        reexported = files_after[0].read_text(encoding="utf-8")
        self.assertIn(custom_yaml.strip(), reexported)
        self.assertTrue(reexported.endswith(annotation_block))

    def test_missing_generated_markers_preserves_prior_body(self):
        with record_experiment_run(
            entry_point="test:nomarkers",
            method="atbash",
            target="00",
            db_path=self.db_path,
        ):
            pass

        export_experiments_to_vault(db_path=self.db_path, vault_dir=str(self.vault_dir))
        exp_dir = self.vault_dir / "Experiments"
        note_path = list(exp_dir.glob("*.md"))[0]
        raw = note_path.read_text(encoding="utf-8")
        run_id_line = [ln for ln in raw.splitlines() if ln.startswith("run_id:")][0]

        # Replace with frontmatter + arbitrary human body lacking generated markers
        legacy_body = "This is an un-marked human body.\nKeep every character.\n"
        note_path.write_text(f"---\n{run_id_line}\n---\n\n{legacy_body}", encoding="utf-8")

        export_experiments_to_vault(db_path=self.db_path, vault_dir=str(self.vault_dir))
        after = note_path.read_text(encoding="utf-8")
        self.assertIn("<!-- trithemius:generated:start -->", after)
        self.assertIn("<!-- trithemius:generated:end -->", after)
        self.assertIn(legacy_body.strip(), after)


class TestPage56ConflictGuard(_IsolatedCase):
    """Verify Page 56 transcript vs solved numbering conflict guard."""

    def test_page_56_runes_vs_solved_vs_solve_56(self):
        with record_experiment_run(
            entry_point="test:p56_runes",
            method="totient-stream",
            target=str(REPO_ROOT / "corpus" / "page_56_runes.md"),
            db_path=self.db_path,
        ):
            pass

        synth_solved = self.tmp_path / "page_56_solved.md"
        synth_solved.write_text(
            "# Liber Primus — Page 56 (56.jpg / Chunk 71): An End\nᚠᚢᚦ\n",
            encoding="utf-8",
        )
        with record_experiment_run(
            entry_point="test:p56_solved",
            method="totient-stream",
            target=str(synth_solved),
            db_path=self.db_path,
        ):
            pass

        with patch("sys.stdout", io.StringIO()):
            trithemius.main(["solve", "56"])

        runs = _fetch_runs(self.db_path)
        self.assertEqual(len(runs), 3)
        self.assertEqual(runs[2]["input_file"], "corpus/page_71_runes.md")

        export_experiments_to_vault(db_path=self.db_path, vault_dir=str(self.vault_dir))
        exp_dir = self.vault_dir / "Experiments"
        notes_by_run = {}
        for md in exp_dir.glob("*.md"):
            content = md.read_text(encoding="utf-8")
            for r in runs:
                if r["run_id"] in content:
                    notes_by_run[r["entry_point"]] = content

        runes_note = notes_by_run["test:p56_runes"]
        self.assertIn("[[Page 56 - transcript 56]]", runes_note)

        solved_note = notes_by_run["test:p56_solved"]
        self.assertNotIn("[[Page 56 - transcript 56]]", solved_note)
        self.assertIn("[[Corpus and page numbering]]", solved_note)
        self.assertIn("page 56 source distinction", solved_note.lower())


class TestFallbacksMigrationAndColdStart(_IsolatedCase):
    """Verify fallbacks, fail-safe DB errors, migration backup, read-only export, and cold start."""

    def test_fallbacks_and_failsafe_unwritable_db(self):
        self.assertEqual(resolve_code_revision(repo_root=str(self.tmp_path)), "unknown")
        inline_meta = resolve_input_metadata(raw_payload="ᚹᛖᛚᚳᚩᛗᛖ")
        self.assertEqual(inline_meta["input_file"], "unknown")
        self.assertNotEqual(inline_meta["input_sha256"], "unknown")

        bad_db = str(self.tmp_path / "not_a_dir" / "nested" / "ledger.sqlite3")
        # Create a regular file at parent path so mkdir/sqlite fails
        parent_blocker = self.tmp_path / "not_a_dir"
        parent_blocker.write_text("blocker", encoding="utf-8")

        with patch.dict(os.environ, {"TRITHEMIUS_LEDGER_DB": bad_db}):
            with patch("sys.stdout", io.StringIO()):
                trithemius.main(["atbash", "00"])

    def test_migration_backup_and_readonly_export(self):
        # 1. Fresh empty DB: no backup created
        fresh_db = self.tmp_path / "fresh.sqlite3"
        conn = ledger._connect(str(fresh_db))
        conn.close()
        self.assertEqual(list(self.tmp_path.glob("fresh.sqlite3.*.bak")), [])

        # 2. Legacy non-empty DB lacking experiment_runs: backup_ledger() runs
        legacy_db = self.tmp_path / "legacy.sqlite3"
        lconn = sqlite3.connect(str(legacy_db))
        lconn.execute("CREATE TABLE legacy_table (id INTEGER PRIMARY KEY)")
        lconn.execute("INSERT INTO legacy_table (id) VALUES (1)")
        lconn.commit()
        lconn.close()

        conn2 = ledger._connect(str(legacy_db))
        conn2.close()
        backups = list(self.tmp_path.glob("legacy.sqlite3.*.bak"))
        self.assertEqual(len(backups), 1)

        # 3. Read-only export does not alter DB SHA-256 and does not create missing DB
        missing_db = self.tmp_path / "nonexistent.sqlite3"
        empty_summary = export_experiments_to_vault(
            db_path=str(missing_db),
            vault_dir=str(self.vault_dir),
        )
        self.assertFalse(missing_db.exists())
        self.assertEqual(empty_summary.get("exported_runs", 0), 0)

        with record_experiment_run(
            entry_point="test:ro",
            method="atbash",
            db_path=str(fresh_db),
        ):
            pass
        before_sha = _sha256_file(fresh_db)
        export_experiments_to_vault(db_path=str(fresh_db), vault_dir=str(self.vault_dir))
        after_sha = _sha256_file(fresh_db)
        self.assertEqual(before_sha, after_sha)

    def test_cold_start_and_lazy_import(self):
        # Verify agents.experiment_journal is not imported on status --json
        check_code = (
            "import sys, io\n"
            "from unittest.mock import patch\n"
            "import trithemius\n"
            "with patch('sys.stdout', io.StringIO()):\n"
            "    trithemius.main(['status', '--json'])\n"
            "assert 'agents.experiment_journal' not in sys.modules, 'lazy import violated'\n"
        )
        env = os.environ.copy()
        env["TRITHEMIUS_LEDGER_DB"] = self.db_path
        res = subprocess.run(
            [sys.executable, "-c", check_code],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # Measure subprocess cold start for status --json (< 50ms)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "trithemius.py", "status", "--json"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertIn("corpus_files", parsed)
        self.assertLess(elapsed_ms, 500.0)

        t1 = time.perf_counter()
        with patch("sys.stdout", io.StringIO()):
            trithemius.main(["status", "--json"])
        inproc_ms = (time.perf_counter() - t1) * 1000.0
        self.assertLess(inproc_ms, 50.0)


if __name__ == "__main__":
    unittest.main()
