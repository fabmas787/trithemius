import hashlib
import io
import json
import multiprocessing
import os
import signal
import sqlite3
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

from agents import ledger
from ciphers import taxonomy
from workstation.cli.parser import main as cli_main
from workstation.ui.repl import _parse_crack_args, dispatch_repl_command, validate_solver_command

BASE_DIR = Path(__file__).resolve().parent.parent
CORPUS_DIR = BASE_DIR / "corpus"


def _snapshot_corpus_hashes(corpus_dir: Path) -> Dict[str, str]:
    """Return {relative_path: sha256} for every file under corpus_dir."""
    hashes: Dict[str, str] = {}
    for path in sorted(corpus_dir.rglob("*")):
        if path.is_file():
            rel = str(path.relative_to(corpus_dir))
            hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _slow_spawn_worker_for_timeout_test(
    result_queue: Any,
    mp_cancel_event: Any,
    ignore_sigterm: bool = True,
) -> None:
    """Module-level spawn worker that emits Tier 0 then stalls until SIGTERM/SIGKILL."""
    if ignore_sigterm:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    result_queue.put(
        {
            "tier": 0,
            "escalation_entry": {"tier": 0, "name": "baseline_triage", "status": "completed"},
            "best_candidate": {"z_score": 1.5, "method": "vigenere"},
        }
    )
    # Sleep long enough to trigger parent two-stage timeout (grace + SIGTERM + SIGKILL)
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        time.sleep(0.05)


_ISO_TMPDIR = None
_SAVED_ENV: Dict[str, Any] = {}


def setUpModule() -> None:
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


def tearDownModule() -> None:
    global _ISO_TMPDIR
    for key, val in _SAVED_ENV.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val
    if _ISO_TMPDIR is not None:
        _ISO_TMPDIR.cleanup()
        _ISO_TMPDIR = None


class TestPlanEscalationTiers(unittest.TestCase):
    """Verify deterministic signal-driven Tier 0-3 escalation planning."""

    def test_no_signal_skips_tier1(self) -> None:
        from workstation.services.batch_crack_service import plan_escalation_tiers

        triage = {
            "rune_count": 80,
            "doubles_elevation_ratio": 0.95,
            "fehu_count": 2,
            "classification": "UNKNOWN",
            "normalized_kappa": 1.30,
            "bigram_ic": 0.01,
        }
        tiers = plan_escalation_tiers(triage, periods=[], remaining_sec=200.0, config={"seed": 7})
        self.assertEqual([t.tier for t in tiers], [0, 1, 2, 3])
        self.assertFalse(tiers[0].skipped)
        self.assertTrue(tiers[1].skipped)
        self.assertEqual(tiers[1].skip_reason, "skipped_no_signal")
        self.assertFalse(tiers[2].skipped)
        self.assertTrue(tiers[2].kwargs["extended_dict"])
        self.assertFalse(tiers[3].skipped)
        self.assertEqual(tiers[3].kwargs["seed"], 7)

    def test_all_tier1_signals_and_budget_guards(self) -> None:
        from workstation.services.batch_crack_service import plan_escalation_tiers

        triage = {
            "rune_count": 50,
            "doubles_elevation_ratio": 0.25,
            "fehu_positions": [3, 14],
            "classification": "PERIODIC_POLYALPHABETIC",
            "normalized_kappa": 1.60,
            "bigram_ic": 0.002,
        }
        tiers_low = plan_escalation_tiers(triage, periods=[(5, 0.72)], remaining_sec=20.0)
        t1 = tiers_low[1]
        self.assertFalse(t1.skipped)
        self.assertTrue(t1.kwargs.get("f_skip"))
        self.assertTrue(t1.kwargs.get("include_rotations"))
        self.assertTrue(t1.kwargs.get("anti_repeat"))
        self.assertTrue(t1.kwargs.get("route_2d"))
        self.assertTrue(tiers_low[2].skipped)
        self.assertEqual(tiers_low[2].skip_reason, "insufficient_budget")
        self.assertTrue(tiers_low[3].skipped)
        self.assertEqual(tiers_low[3].skip_reason, "insufficient_budget")

        triage_aperiodic = {
            "rune_count": 45,
            "doubles_elevation_ratio": 0.9,
            "classification": "APERIODIC_OR_STREAM",
            "normalized_kappa": 1.05,
        }
        tiers_mid = plan_escalation_tiers(triage_aperiodic, periods=[], remaining_sec=35.0)
        self.assertFalse(tiers_mid[1].skipped)
        self.assertTrue(tiers_mid[1].kwargs.get("sbox"))
        self.assertEqual(tiers_mid[1].kwargs.get("hill_dim"), 2)
        self.assertFalse(tiers_mid[2].skipped)
        self.assertFalse(tiers_mid[2].kwargs.get("extended_dict"))
        self.assertTrue(tiers_mid[3].skipped)


class TestInMemoryDonationStreamParity(unittest.TestCase):
    """Verify InMemoryDonationStream matches SQLite evaluate_and_record_donation_elond()."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmpdir.name, "parity.sqlite3")

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_exact_parity_with_sqlite_and_snapshot_resume(self) -> None:
        e_values = [0.4, 1.2, 500.0, 0.8, 3000.0, 2.5, 0.1, 4500.0]
        scope = "batch:test_parity:page_56"
        stream = ledger.InMemoryDonationStream(scope=scope)

        for idx, e_val in enumerate(e_values):
            if idx == 4:
                # Simulate tier boundary serialization and restore
                snap = stream.snapshot()
                stream = ledger.InMemoryDonationStream(scope=scope, initial_state=snap)

            sql_res = ledger.evaluate_and_record_donation_elond(
                scope=scope,
                page=56,
                family="vigenere",
                e_value=e_val,
                delta=0.01,
                db_path=self.db_path,
            )
            mem_res = stream.evaluate(
                page=56,
                family="vigenere",
                e_value=e_val,
                delta=0.01,
            )
            self.assertEqual(mem_res["scope"], sql_res["scope"])
            self.assertEqual(mem_res["scope_step"], sql_res["scope_step"])
            self.assertAlmostEqual(mem_res["gamma_t"], sql_res["gamma_t"], places=12)
            self.assertAlmostEqual(mem_res["wealth_donated"], sql_res["wealth_donated"], places=12)
            self.assertAlmostEqual(mem_res["alpha_t"], sql_res["alpha_t"], places=12)
            self.assertAlmostEqual(mem_res["threshold_e"], sql_res["threshold_e"], places=12)
            self.assertEqual(mem_res["rejected"], sql_res["rejected"])


class TestCrackLiberPrimusDeferredAndCached(unittest.TestCase):
    """Verify crack_liber_primus(defer_ledger_writes=True, skip_baseline=True)."""

    def test_defer_ledger_writes_and_skip_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            iso_db = os.path.join(tmpdir, "deferred_only.sqlite3")
            with patch.dict(os.environ, {"TRITHEMIUS_LEDGER_DB": iso_db}):
                sample_runes = "ᚠᚢᚦᚩᚱᚳᚷᚹᚻᚾᛁᛂᛇᛈᛉᛋᛏᛒᛖᛗᛚᛝᛟᛞᚪᚫᚣᛡᛠ" * 2
                res_t0 = taxonomy.crack_liber_primus(
                    sample_runes,
                    page_id="56",
                    top_k=2,
                    crib_limit=0,
                    use_metal=False,
                    use_ane=False,
                    use_donation_fdr=True,
                    defer_ledger_writes=True,
                    donation_scope="batch:test:page_56",
                )
                self.assertIn("pending_ledger_writes", res_t0)
                self.assertIn("e_stream_state", res_t0)
                self.assertFalse(
                    os.path.exists(iso_db),
                    "defer_ledger_writes=True must not create or write SQLite ledger",
                )

                cached_triage = res_t0.get("triage")
                cached_periods = res_t0.get("periods")
                res_t1 = taxonomy.crack_liber_primus(
                    sample_runes,
                    page_id="56",
                    top_k=2,
                    crib_limit=0,
                    use_metal=False,
                    use_ane=False,
                    use_donation_fdr=True,
                    defer_ledger_writes=True,
                    donation_scope="batch:test:page_56",
                    initial_e_stream_state=res_t0.get("e_stream_state"),
                    cached_triage=cached_triage,
                    cached_periods=cached_periods,
                    skip_baseline=True,
                )
                self.assertIn("pending_ledger_writes", res_t1)
                self.assertEqual(res_t1.get("triage"), cached_triage)
                self.assertFalse(os.path.exists(iso_db))


class TestDiscoverUnsolvedPages(unittest.TestCase):
    """Verify discover_unsolved_pages() filtering and exclusions."""

    def test_discovery_excludes_solved_harvest_and_duplicates(self) -> None:
        from ciphers.solved_pages import resolve_solved_chunk, resolve_solved_page
        from workstation.services.batch_crack_service import discover_unsolved_pages

        self.assertIsNone(resolve_solved_page(str(CORPUS_DIR / "page_56_runes.md")))
        self.assertIsNone(resolve_solved_chunk(56))
        self.assertEqual(resolve_solved_page(56).id, "an_end")
        self.assertEqual(resolve_solved_chunk(71).id, "an_end")

        real_pages = {p["page_num"] for p in discover_unsolved_pages(corpus_dir=CORPUS_DIR)}
        for unsolved_num in (16, 56, 57):
            self.assertIn(unsolved_num, real_pages)
        for solved_num in (0, 14, 71, 72):
            self.assertNotIn(solved_num, real_pages)

        with tempfile.TemporaryDirectory() as tmpdir:
            cdir = Path(tmpdir)
            # Chunks 00, 14, 71, 72 are solved; 16, 56, 57, 58, 59 are unsolved.
            for p_num in (0, 14, 16, 56, 57, 58, 59, 71, 72):
                (cdir / f"page_{p_num:02d}_runes.md").write_text("ᚠᚢᚦ", encoding="utf-8")
            (cdir / "harvest_page_58_runes.md").write_text("ᚠᚢᚦ", encoding="utf-8")
            dup_dir = cdir / "_duplicates"
            dup_dir.mkdir()
            (dup_dir / "page_60_runes.md").write_text("ᚠᚢᚦ", encoding="utf-8")

            all_unsolved = discover_unsolved_pages(corpus_dir=cdir)
            self.assertEqual([p["page_num"] for p in all_unsolved], [16, 56, 57, 58, 59])

            filtered = discover_unsolved_pages(pages_spec="59", corpus_dir=cdir)
            self.assertEqual([p["page_num"] for p in filtered], [59])

            ranged = discover_unsolved_pages(pages_spec="58-59", corpus_dir=cdir)
            self.assertEqual([p["page_num"] for p in ranged], [58, 59])


class TestCheckpointUpsertAndInvalidation(unittest.TestCase):
    """Verify batch_page_checkpoints upsert and zero duplicate rows."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmpdir.name, "checkpoint.sqlite3")

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_upsert_and_invalidation_no_duplicate_rows(self) -> None:
        batch = ledger.create_or_resume_batch(
            batch_id="batch_upsert_test",
            config={"timeout": 60},
            resume=False,
            db_path=self.db_path,
        )
        self.assertEqual(batch["batch_id"], "batch_upsert_test")

        # Initial timed_out commit
        ledger.commit_page_batch_result(
            batch_id="batch_upsert_test",
            page="56",
            canonical_rune_sha256="sha_v1",
            solver_digest="solver_v1",
            policy_version="v1",
            status="timed_out",
            highest_tier_completed=1,
            elapsed_sec=60.0,
            termination_reason="sigkill_timeout",
            escalation_log=[{"tier": 0, "status": "completed"}, {"tier": 1, "status": "completed"}],
            best_candidate={"z_score": 2.1},
            db_path=self.db_path,
        )

        # Upsert on retry / invalidation (new digest)
        ledger.commit_page_batch_result(
            batch_id="batch_upsert_test",
            page="page_56_runes.md",
            canonical_rune_sha256="sha_v2",
            solver_digest="solver_v2",
            policy_version="v1",
            status="completed",
            highest_tier_completed=3,
            elapsed_sec=12.5,
            termination_reason="tiers_exhausted",
            escalation_log=[{"tier": 0, "status": "completed"}],
            best_candidate={"z_score": 3.4},
            db_path=self.db_path,
        )

        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(
                "SELECT canonical_page, canonical_rune_sha256, solver_digest, status, highest_tier_completed "
                "FROM batch_page_checkpoints WHERE batch_id = ?",
                ("batch_upsert_test",),
            ).fetchall()
            self.assertEqual(len(rows), 1, "Upsert must not create duplicate rows for (batch_id, canonical_page)")
            self.assertEqual(rows[0][0], "56")
            self.assertEqual(rows[0][1], "sha_v2")
            self.assertEqual(rows[0][2], "solver_v2")
            self.assertEqual(rows[0][3], "completed")
            self.assertEqual(rows[0][4], 3)
        finally:
            conn.close()


class TestTwoStageSpawnTimeout(unittest.TestCase):
    """Verify two-stage spawn timeout without Queue deadlock."""

    def test_composite_cancel_event(self) -> None:
        from workstation.services.batch_crack_service import _CompositeCancelEvent

        ctx = multiprocessing.get_context("spawn")
        mp_ev = ctx.Event()
        comp = _CompositeCancelEvent(mp_ev)
        self.assertFalse(comp.is_set())
        comp.set_local()
        self.assertTrue(comp.is_set())

    def test_spawn_sigkill_preserves_streamed_tier_without_deadlock(self) -> None:
        from workstation.services.batch_crack_service import _drain_queue_nowait

        ctx = multiprocessing.get_context("spawn")
        result_queue = ctx.Queue()
        mp_cancel_event = ctx.Event()
        proc = ctx.Process(
            target=_slow_spawn_worker_for_timeout_test,
            args=(result_queue, mp_cancel_event, True),
            daemon=False,
        )
        start_ts = time.monotonic()
        proc.start()

        collected: List[Dict[str, Any]] = []
        grace_sent = False
        timeout = 0.8
        grace = 0.3
        termination_reason = "none"

        try:
            while proc.is_alive():
                _drain_queue_nowait(result_queue, collected)
                elapsed = time.monotonic() - start_ts
                if not grace_sent and elapsed >= (timeout - grace):
                    mp_cancel_event.set()
                    grace_sent = True
                if elapsed >= timeout:
                    proc.terminate()
                    proc.join(timeout=0.3)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(timeout=1.0)
                        termination_reason = "sigkill_timeout"
                    else:
                        termination_reason = "sigterm_timeout"
                    break
                time.sleep(0.02)
            _drain_queue_nowait(result_queue, collected)
        finally:
            result_queue.close()
            result_queue.cancel_join_thread()

        self.assertEqual(termination_reason, "sigkill_timeout")
        self.assertFalse(proc.is_alive())
        self.assertGreaterEqual(len(collected), 1)
        self.assertEqual(collected[0]["tier"], 0)
        self.assertEqual(collected[0]["escalation_entry"]["status"], "completed")


class TestBenjaminiHochbergBatchPAdj(unittest.TestCase):
    """Verify BH batch_p_adj excludes timed-out null pages."""

    def test_bh_excludes_null_timed_out_pages(self) -> None:
        from workstation.services.batch_crack_service import compute_benjamini_hochberg

        records = [
            {
                "canonical_page": "56",
                "status": "completed",
                "promoted": True,
                "best_candidate": {
                    "z_score": 6.0,
                    "z_crit": 4.0,
                    "aligned_word_ratio": 0.75,
                    "is_statistically_significant": True,
                    "e_value": 1000.0,
                },
                "e_stream_state": {"steps": [{"e_value": 1000.0}]},
            },
            {
                "canonical_page": "57",
                "status": "completed",
                "promoted": False,
                "best_candidate": {
                    "z_score": 1.2,
                    "z_crit": 4.0,
                    "aligned_word_ratio": 0.1,
                    "is_statistically_significant": False,
                    "e_value": 2.0,
                },
                "e_stream_state": {"steps": [{"e_value": 2.0}]},
            },
            {
                "canonical_page": "58",
                "status": "timed_out",
                "promoted": False,
                "best_candidate": None,
                "e_stream_state": None,
            },
        ]
        compute_benjamini_hochberg(records)

        # M = 2 scored pages: p_56 = 0.001, p_57 = 0.5 -> p_adj_56 = 0.002, p_adj_57 = 0.5
        self.assertAlmostEqual(records[0]["batch_p_adj"], 0.002, places=9)
        self.assertEqual(records[0]["promotion_status"], "confirmed")
        self.assertAlmostEqual(records[1]["batch_p_adj"], 0.5, places=9)
        self.assertEqual(records[1]["promotion_status"], "not_promoted")
        self.assertIsNone(records[2]["batch_p_value"])
        self.assertIsNone(records[2]["batch_p_adj"])


class TestBatchResumeAndRetryTimedOut(unittest.TestCase):
    """Verify BatchCrackRunner --resume, --retry-timed-out, and atomic reports."""

    def test_resume_and_retry_timed_out(self) -> None:
        from workstation.services import batch_crack_service
        from workstation.services.batch_crack_service import BatchCrackRunner

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cdir = tmp / "corpus"
            rdir = tmp / "reports"
            cdir.mkdir()
            (cdir / "page_58_runes.md").write_text("ᚠᚢᚦᚩᚱᚳᚷᚹ", encoding="utf-8")
            (cdir / "page_59_runes.md").write_text("ᚻᚾᛁᛂᛇᛈᛉᛋ", encoding="utf-8")
            db_path = str(tmp / "batch_resume.sqlite3")

            calls: List[str] = []

            def _fake_spawn(req: Dict[str, Any], timeout: float, **_kw: Any) -> Dict[str, Any]:
                page_id = str(req["page_id"])
                calls.append(page_id)
                if page_id == "59" and calls.count("59") == 1:
                    return {
                        "status": "timed_out",
                        "highest_tier_completed": 1,
                        "elapsed_sec": timeout,
                        "termination_reason": "sigkill_timeout",
                        "escalation_log": [{"tier": 0, "status": "completed"}],
                        "best_candidate": None,
                        "e_stream_state": None,
                        "pending_ledger_writes": {},
                        "promoted": False,
                    }
                return {
                    "status": "completed",
                    "highest_tier_completed": 3,
                    "elapsed_sec": 0.2,
                    "termination_reason": "tiers_exhausted",
                    "escalation_log": [{"tier": 0, "status": "completed"}],
                    "best_candidate": {
                        "method": "vigenere",
                        "key_latin": "DIVINITY",
                        "plaintext_latin": "A" * 80,
                        "plaintext_latin_wiki": "A" * 80,
                        "z_score": 2.0,
                        "e_value": 4.0,
                    },
                    "e_stream_state": {"steps": [{"e_value": 4.0}]},
                    "pending_ledger_writes": {},
                    "promoted": False,
                }

            with patch.dict(os.environ, {"TRITHEMIUS_LEDGER_DB": db_path}), patch.object(
                batch_crack_service, "_run_page_in_spawn_worker", side_effect=_fake_spawn
            ):
                runner = BatchCrackRunner(corpus_dir=cdir, reports_dir=rdir)
                res1 = runner.run(batch_id="b1", timeout=5.0)
                self.assertEqual(calls, ["58", "59"])
                self.assertEqual(res1["executed_pages"], 2)
                self.assertTrue(Path(res1["report_json_path"]).is_file())
                self.assertTrue(Path(res1["report_md_path"]).is_file())

                # Resume without retry_timed_out skips both 58 (completed) and 59 (timed_out)
                res2 = runner.run(batch_id="b1", resume=True, timeout=5.0)
                self.assertEqual(calls, ["58", "59"])
                self.assertEqual(res2["executed_pages"], 0)
                self.assertEqual(res2["skipped_pages"], 2)

                # Retry timed-out re-runs ONLY 59
                res3 = runner.run(batch_id="b1", retry_timed_out=True, timeout=10.0)
                self.assertEqual(calls, ["58", "59", "59"])
                self.assertEqual(res3["executed_pages"], 1)
                self.assertEqual(res3["skipped_pages"], 1)

                report_json = json.loads(Path(res3["report_json_path"]).read_text(encoding="utf-8"))
                self.assertEqual(len(report_json["pages"]), 2)


class TestAutoFlagConflictRejection(unittest.TestCase):
    """Verify --auto conflict rejection in CLI, REPL, and TUI pre-tab validation."""

    def test_repl_and_tui_reject_auto_with_tier_flags(self) -> None:
        for flag in (
            "--deep",
            "--compound",
            "--f-skip",
            "--rotations",
            "--anti-repeat",
            "--route-2d",
            "--sbox",
            "--hill-dim=2",
            "--extended-dict",
            "--randomize",
        ):
            with self.subTest(flag=flag):
                parsed, err = _parse_crack_args(["56", "--auto", flag])
                self.assertIsNone(parsed)
                self.assertIsNotNone(err)
                self.assertIn("--auto", err)

                tui_err = validate_solver_command(f"/crack 56 --auto {flag}")
                self.assertIsNotNone(tui_err)
                self.assertIn("--auto", tui_err)

        # Orthogonal runtime flags are allowed
        ok_parsed, ok_err = _parse_crack_args(["56", "--auto", "--timeout", "30", "--seed", "42", "--no-metal", "--no-ane"])
        self.assertIsNone(ok_err)
        self.assertIsNotNone(ok_parsed)
        self.assertTrue(ok_parsed["auto"])
        self.assertEqual(ok_parsed["timeout"], 30.0)
        self.assertIsNone(validate_solver_command("/crack 56 --auto --timeout 30 --seed 42 --no-metal --no-ane"))

    def test_cli_rejects_auto_with_tier_flags(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            cli_main(["crack", "56", "--auto", "--deep"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_repl_crack_batch_prints_cli_only_notice(self) -> None:
        from workstation.core.workstation import TerminalWorkstation

        ws = TerminalWorkstation()
        buf = io.StringIO()
        with redirect_stdout(buf):
            dispatch_repl_command(ws, "/crack-batch")
        out = buf.getvalue().lower()
        self.assertIn("cli", out)
        self.assertIn("crack-batch", out)


class TestZeroCorpusMutation(unittest.TestCase):
    """Verify batch discovery and dry-run never mutate corpus/."""

    def test_corpus_unchanged_after_discovery_and_dry_run(self) -> None:
        from workstation.services.batch_crack_service import BatchCrackRunner, discover_unsolved_pages

        before = _snapshot_corpus_hashes(CORPUS_DIR)
        pages = discover_unsolved_pages(corpus_dir=CORPUS_DIR)
        self.assertGreater(len(pages), 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            runner = BatchCrackRunner(corpus_dir=CORPUS_DIR, reports_dir=Path(tmpdir))
            dry = runner.run(dry_run=True, max_pages=3)
            self.assertTrue(dry["dry_run"])
            self.assertLessEqual(len(dry["planned_pages"]), 3)

        after = _snapshot_corpus_hashes(CORPUS_DIR)
        self.assertEqual(before, after, "corpus/ must never be mutated by batch discovery or dry-run")


class TestBatchCheckpointMetadataAndExport(unittest.TestCase):
    """Verify e_stream_state/promoted persistence, original config preservation, and mixed-key sort."""

    def test_checkpoint_persists_e_stream_state_promoted_and_config_on_export(self) -> None:
        from workstation.services.batch_crack_service import BatchCrackRunner

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "ledger.sqlite3")
            reports_dir = Path(tmpdir) / "reports"
            orig_cfg = {
                "timeout": 42.0,
                "pages": "56",
                "seed": 777,
                "policy_version": "v1_saved",
                "solver_digest": "digest_saved",
            }
            ledger.create_or_resume_batch(
                batch_id="batch_meta_test",
                config=orig_cfg,
                resume=False,
                db_path=db_path,
            )
            e_state = {"wealth": 1.25, "t": 3}
            ledger.commit_page_batch_result(
                batch_id="batch_meta_test",
                page="56",
                canonical_rune_sha256="sha56",
                solver_digest="digest_saved",
                policy_version="v1_saved",
                status="completed",
                highest_tier_completed=2,
                elapsed_sec=1.5,
                termination_reason="tiers_exhausted",
                escalation_log=[{"tier": 0, "status": "completed"}],
                best_candidate={"score": -2.4, "p_value": 0.25},
                e_stream_state=e_state,
                promoted=True,
                batch_status="completed",
                db_path=db_path,
            )
            # Also insert a non-numeric page checkpoint key to ensure mixed sorting never raises TypeError
            ledger.commit_page_batch_result(
                batch_id="batch_meta_test",
                page="welcome",
                canonical_rune_sha256="sha_w",
                solver_digest="digest_saved",
                policy_version="v1_saved",
                status="completed",
                db_path=db_path,
            )

            resumed = ledger.create_or_resume_batch(batch_id="batch_meta_test", resume=True, db_path=db_path)
            self.assertEqual(resumed["checkpoints"]["56"]["e_stream_state"], e_state)
            self.assertTrue(resumed["checkpoints"]["56"]["promoted"])

            with patch.dict(os.environ, {"TRITHEMIUS_LEDGER_DB": db_path}):
                runner = BatchCrackRunner(corpus_dir=CORPUS_DIR, reports_dir=reports_dir)
                report = runner.run(
                    batch_id="batch_meta_test",
                    export_report=True,
                    timeout=999.0,
                    seed=1234,
                )

            self.assertEqual(report["config"]["timeout"], 42.0)
            self.assertEqual(report["config"]["seed"], 777)
            self.assertEqual(report["policy_version"], "v1_saved")
            self.assertEqual(report["solver_digest"], "digest_saved")
            by_page = {p["canonical_page"]: p for p in report["pages"]}
            self.assertEqual(by_page["56"]["e_stream_state"], e_state)
            self.assertTrue(by_page["56"]["promoted"])
            self.assertIn("welcome", by_page)


if __name__ == "__main__":
    unittest.main()
