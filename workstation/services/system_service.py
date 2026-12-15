"""
System, hardware, ledger, telemetry, and configuration service.
Manages hardware acceleration (Metal/ANE), cryptographic ledger, hardware profiles, and system telemetry.
"""

import os
from typing import Any, Optional

from ciphers.opsec import CICADA_KEY_ID, CICADA_FINGERPRINT
from workstation.core.results import HardwareResult, LedgerResult, StatusResult
from workstation.settings import current as current_settings

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS_DIR = os.path.join(BASE_DIR, "corpus")


class SystemService:
    """Service dedicated to workstation system telemetry, hardware acceleration, and ledger inspection."""

    def __init__(self, workstation: Optional[Any] = None) -> None:
        self.ws = workstation

    def run_hardware(self) -> HardwareResult:
        """Query and benchmark Apple Silicon Metal GPU and Apple Neural Engine acceleration."""
        try:
            from ciphers.metal_accel import get_metal_device_info, benchmark_metal_throughput, is_metal_available
            from ciphers.ane_engine import get_ane_device_info
            from ciphers.rust_accel import get_rust_status

            metal_info = get_metal_device_info()
            bm = benchmark_metal_throughput(num_words=1000, period=17) if is_metal_available() else {}
            ane_info = get_ane_device_info()
            return HardwareResult(
                metal_gpu=metal_info,
                benchmark=bm,
                neural_engine=ane_info,
                rust_status=get_rust_status(),
            )
        except Exception as e:
            return HardwareResult(error=str(e), rust_status="unavailable")

    def run_ledger(self, target: Optional[str] = None) -> LedgerResult:
        """Inspect recorded cryptanalytic attempts in the SQLite hypothesis ledger."""
        try:
            from agents.ledger import get_attempts_stats, query_similar_attempts, canonical_page
            c_page = canonical_page(target) if target else None
            stats = get_attempts_stats(page=c_page)
            sim_hits = []
            if target and not target.isdigit() and len(target) >= 3:
                sim_hits = query_similar_attempts(target, n_results=5, page=c_page)
            return LedgerResult(
                page=c_page,
                stats=stats,
                similar_hypotheses=sim_hits,
            )
        except Exception as e:
            return LedgerResult(error=str(e), page=target)

    def _is_json_ui(self) -> bool:
        from workstation.ui.json_renderer import JsonRenderer

        return bool(self.ws and isinstance(getattr(self.ws, "ui", None), JsonRenderer))

    def run_profile(self, mode: Optional[str] = None, quiet: Optional[bool] = None) -> bool:
        """Display or toggle hardware memory profile."""
        if quiet is None:
            quiet = self._is_json_ui()
        settings = current_settings()
        low_spec = self.ws.low_spec if self.ws else settings.low_spec
        if not mode:
            if not quiet:
                prof = "LOW-SPEC" if low_spec else "STANDARD"
                print(f"[*] Current Profile: {prof}")
                print("Usage: /profile <standard|low-spec>")
            return low_spec
        choice = mode.lower().strip()
        if choice in ("low", "low-spec", "lowspec"):
            low_spec = True
            settings.low_spec = True
            if not quiet:
                print("[+] Hardware Profile: LOW-SPEC enabled (reduced memory footprint).\n")
        elif choice in ("standard", "std", "high"):
            low_spec = False
            settings.low_spec = False
            if not quiet:
                print("[+] Hardware Profile: STANDARD enabled.\n")
        else:
            if not quiet:
                print("[!] Valid options: /profile standard | /profile low-spec")
        if self.ws:
            self.ws.low_spec = low_spec
        return low_spec

    def run_status(self) -> StatusResult:
        """Print workstation status telemetry."""
        from ciphers.rust_accel import get_rust_status

        files = [f for f in os.listdir(CORPUS_DIR) if os.path.isfile(os.path.join(CORPUS_DIR, f)) and not f.startswith(".")] if os.path.exists(CORPUS_DIR) else []
        low_spec = self.ws.low_spec if self.ws else current_settings().low_spec
        profile_desc = "LOW-SPEC" if low_spec else "STANDARD"

        telemetry = StatusResult(
            profile_desc=profile_desc,
            corpus_files=len(files),
            pgp_key_id=CICADA_KEY_ID,
            pgp_fingerprint=CICADA_FINGERPRINT[:19],
            rust_status=get_rust_status(),
        )
        if self.ws and hasattr(self.ws, "ui"):
            self.ws.ui.print_status(telemetry)
        return telemetry

    def run_bench(
        self,
        profile: bool = False,
        compare: str = None,
        save_baseline: str = None,
        quiet: Optional[bool] = None,
    ) -> dict:
        """Execute microsecond latency benchmark suite and profiling directly from workstation."""
        import scripts.benchmark as bench_module

        if quiet is None:
            quiet = self._is_json_ui()
        if profile:
            import cProfile, pstats
            pstats_path = bench_module.get_profile_pstats()
            pstats_dir = os.path.dirname(pstats_path)
            if pstats_dir:
                os.makedirs(pstats_dir, exist_ok=True)
            pr = cProfile.Profile()
            pr.enable()
            bench_module.run_benchmark()
            pr.disable()
            pr.dump_stats(pstats_path)
            if not quiet:
                print(f"[+] Saved cProfile stats to: {pstats_path}")
                print("\n=== Top 20 Hotspots by Cumulative Time ===")
                ps = pstats.Stats(pr).sort_stats(pstats.SortKey.CUMULATIVE)
                ps.print_stats(20)
            return {"profiled": True, "profile_pstats": pstats_path}
        else:
            res = bench_module.run_benchmark()
            bench_module.save_history_entry(res)
            baseline_data = None
            if compare:
                baselines = bench_module.load_baselines()
                if compare in baselines:
                    baseline_data = baselines[compare]["results"]
                elif not quiet:
                    print(f"[!] Warning: baseline '{compare}' not found.")
            if not quiet:
                bench_module.print_telemetry_table(res, baseline_results=baseline_data, baseline_name=compare)
            if save_baseline:
                bench_module.save_baseline(save_baseline, res)
                if not quiet:
                    print(f"[+] Saved baseline '{save_baseline}'.")
            return {
                "results": res,
                "compare": compare,
                "baseline_found": baseline_data is not None if compare else None,
                "save_baseline": save_baseline,
            }

    def run_export(
        self,
        db_path: Optional[str] = None,
        vault_dir: Optional[str] = None,
        run_ids: Optional[list] = None,
        method: Optional[str] = None,
        outcome: Optional[str] = None,
        since: Optional[str] = None,
        include_sweeps: bool = False,
        quiet: Optional[bool] = None,
    ) -> dict:
        """Export SQLite experiment runs to Obsidian vault Markdown notes."""
        from agents.experiment_journal import export_experiments_to_vault

        if quiet is None:
            quiet = self._is_json_ui()
        summary = export_experiments_to_vault(
            db_path=db_path,
            vault_dir=vault_dir,
            run_ids=run_ids,
            method=method,
            outcome=outcome,
            since=since,
            include_sweeps=include_sweeps,
        )
        if not quiet:
            print(
                f"Exported {summary['exported_runs']} experiment run(s) "
                f"and {summary['exported_sweeps']} sweep(s) to {summary['vault_dir']}"
            )
        return summary

    def run_calibrate(
        self,
        families: Optional[list] = None,
        lengths: Optional[list] = None,
        trials: int = 50,
        seed: int = 3301,
        db_path: Optional[str] = None,
        quiet: Optional[bool] = None,
    ) -> dict:
        """Calibrate empirical cipher detector power (Plant-and-Recover)."""
        import scripts.calibrate_power as cal_mod

        if quiet is None:
            quiet = self._is_json_ui()
        eff_families = families if families is not None else ["vigenere_periodic", "affine_z29"]
        eff_lengths = lengths if lengths is not None else [200, 400]
        reports = cal_mod.calibrate_power(
            families=eff_families,
            lengths=eff_lengths,
            trials=trials,
            seed=seed,
            db_path=db_path,
        )
        if not quiet:
            for r in reports:
                print(
                    f"{r['detector_id']:<28} N={r['n_symbols']:<4} trials={r['trials']:<3} "
                    f"power={r['power']:.4f} unicity={r['unicity_status']}"
                )
        return {"reports": reports}
