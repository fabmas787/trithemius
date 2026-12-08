"""
Benchmark and profiling harness for Trithemius Cryptanalytic Workstation.
Measures execution latencies with microsecond accuracy using time.perf_counter,
isolating cold vs warm paths (accounting for LRU caches), storing baseline runs,
and providing optional cProfile hotspot profiling.
"""

import os
import sys
import gc
import json
import time
import cProfile
import pstats
import platform
from typing import Dict, Any, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    from ciphers import agrippa, kasiski, entropy, taxonomy, skip_beam, spectral_masc
except ImportError:
    import agrippa
    import kasiski
    import entropy
    import taxonomy
    import skip_beam
    import spectral_masc

DB_DIR = os.path.join(BASE_DIR, "vectordb")
BENCH_DIR = os.environ.get("TRITHEMIUS_BENCH_DIR", DB_DIR)
_INIT_BENCH_DIR = BENCH_DIR
_INIT_HISTORY_FILE = os.path.join(BENCH_DIR, "bench_history.jsonl")
_INIT_BASELINES_FILE = os.path.join(BENCH_DIR, "bench_baselines.json")
_INIT_PROFILE_PSTATS = os.path.join(BENCH_DIR, "benchmark_profile.pstats")
HISTORY_FILE = _INIT_HISTORY_FILE
BASELINES_FILE = _INIT_BASELINES_FILE
PROFILE_PSTATS = _INIT_PROFILE_PSTATS


def get_bench_dir() -> str:
    """Resolve active benchmark directory dynamically from TRITHEMIUS_BENCH_DIR or monkeypatched BENCH_DIR."""
    if BENCH_DIR != _INIT_BENCH_DIR:
        return BENCH_DIR
    env_dir = os.environ.get("TRITHEMIUS_BENCH_DIR", "").strip()
    return env_dir or DB_DIR


def get_history_file() -> str:
    """Resolve benchmark history path, honoring dynamic env overrides and monkeypatches."""
    if HISTORY_FILE != _INIT_HISTORY_FILE:
        return HISTORY_FILE
    return os.path.join(get_bench_dir(), "bench_history.jsonl")


def get_baselines_file() -> str:
    """Resolve benchmark baselines path, honoring dynamic env overrides and monkeypatches."""
    if BASELINES_FILE != _INIT_BASELINES_FILE:
        return BASELINES_FILE
    return os.path.join(get_bench_dir(), "bench_baselines.json")


def get_profile_pstats() -> str:
    """Resolve benchmark pstats path, honoring dynamic env overrides and monkeypatches."""
    if PROFILE_PSTATS != _INIT_PROFILE_PSTATS:
        return PROFILE_PSTATS
    return os.path.join(get_bench_dir(), "benchmark_profile.pstats")


def time_callable(fn, *args, iterations: int = 20, warmup: int = 3, clear_cache_fn=None) -> Dict[str, float]:
    """Execute a callable with warmup, optional cache clearing per iteration, and guaranteed GC restoration."""
    # Warmup
    for _ in range(warmup):
        if clear_cache_fn:
            clear_cache_fn()
        fn(*args)

    durations: List[float] = []
    gc_was_enabled = gc.isenabled()
    try:
        for _ in range(iterations):
            if clear_cache_fn:
                clear_cache_fn()
            gc.collect()
            gc.disable()
            try:
                t0 = time.perf_counter()
                fn(*args)
                t1 = time.perf_counter()
                durations.append(t1 - t0)
            finally:
                if gc_was_enabled:
                    gc.enable()
    finally:
        if gc_was_enabled and not gc.isenabled():
            gc.enable()

    if not durations:
        return {
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "min_ms": 0.0,
            "max_ms": 0.0,
            "mean_ms": 0.0,
            "iterations": 0,
        }

    durations.sort()
    n = len(durations)
    p50 = durations[n // 2]
    p95_idx = min(n - 1, int(round(0.95 * (n - 1))))
    p95 = durations[p95_idx]
    min_t = durations[0]
    max_t = durations[-1]
    mean_t = sum(durations) / max(1, n)

    # Convert to milliseconds
    return {
        "p50_ms": p50 * 1000.0,
        "p95_ms": p95 * 1000.0,
        "min_ms": min_t * 1000.0,
        "max_ms": max_t * 1000.0,
        "mean_ms": mean_t * 1000.0,
        "iterations": n,
    }


def clear_agrippa_caches():
    agrippa.is_prime.cache_clear()
    agrippa.prime_factors.cache_clear()


def run_benchmark() -> Dict[str, Any]:
    """Run all benchmark components and return structured metrics."""
    bench_dir = get_bench_dir()
    if bench_dir:
        os.makedirs(bench_dir, exist_ok=True)
    sample_rune_page = "ᛋᚩᛗᛖ᛫ᚹᛁᛋᛞᚩᛗ᛫ᚦᛖ᛫ᛈᚱᛁᛗᛖᛋ᛫ᚪᚱᛖ᛫ᛋᚪᚳᚱᛖᛞ"
    sample_key = "DIVINITY"
    sample_num = 3301

    results: Dict[str, Any] = {}

    # 1. Modulo-29 Runic Vigenère Decryption
    def bench_vigenere():
        kasiski.rune_vigenere_decode(sample_rune_page, sample_key)

    results["vigenere_mod29_warm"] = time_callable(bench_vigenere, iterations=50)

    # 2. Gematria Primus Arithmetic & Totient
    def bench_gematria():
        s = agrippa.gematria_prime_sum(sample_rune_page)
        agrippa.euler_totient(sample_num)
        agrippa.is_prime(sample_num)
        agrippa.prime_factors(sample_num)
        return s

    results["gematria_sacred_math_cold"] = time_callable(bench_gematria, iterations=25, clear_cache_fn=clear_agrippa_caches)
    results["gematria_sacred_math_warm"] = time_callable(bench_gematria, iterations=50)

    # 3. Shannon Entropy & Signal Features
    sample_text = sample_rune_page * 10
    def bench_entropy():
        entropy.extract_signal_features(sample_text)

    results["entropy_features"] = time_callable(bench_entropy, iterations=30)

    # 4. Micro-benchmark: Pair-table build (Phase 0)
    sample_indices = [i % 29 for i in range(120)]
    def bench_pair_table():
        taxonomy.compute_t_table(sample_indices, period=8)
    results["pair_table_build"] = time_callable(bench_pair_table, iterations=30)

    # 5. Micro-benchmark: Sliding-window entropy on >= 1 MB buffer (Phase 0)
    large_1mb_buffer = (sample_rune_page * 35000)[:1_000_000]
    if len(large_1mb_buffer) < 1_000_000:
        large_1mb_buffer = ("ABCDEF" * 170000)[:1_000_000]
    def bench_sliding_1mb():
        entropy.sliding_window_entropy(large_1mb_buffer, window_size=256, step=64)
    results["entropy_sliding_1mb"] = time_callable(bench_sliding_1mb, iterations=5, warmup=1)

    # 6. Micro-benchmark: Exact F-skip Viterbi decoding
    fskip_indices = [(i * 7 + (0 if i % 9 == 0 else 1)) % 29 for i in range(180)]
    fskip_key = [3, 11, 19, 2, 17, 23, 5, 13]
    def bench_viterbi_fskip():
        taxonomy.viterbi_f_skip_decode(fskip_indices, fskip_key)
    results["viterbi_f_skip"] = time_callable(bench_viterbi_fskip, iterations=15, warmup=2)

    # 7. Micro-benchmark: Skip-aware anti-repeat beam decoder
    skip_ct, _ = skip_beam.simulate_anti_repeat_cipher(
        fskip_indices[:120], fskip_key, p_keep=0.18, mode="sub", seed=3301
    )
    def bench_skip_beam():
        skip_beam.decode_skip_aware_beam(
            skip_ct, fskip_key, beam_width=96, max_skip=4, lm_order=3, mode="sub", skip_model="strict_rejection"
        )
    results["skip_aware_beam"] = time_callable(bench_skip_beam, iterations=8, warmup=1)

    # 8. Micro-benchmark: MASC 5-gram beam search + 2-opt polish
    masc_lm = spectral_masc.build_high_order_z29_lm(order=5, cache_dir=None)
    masc_ct = [(x * 5 + 3) % 29 for x in fskip_indices]
    def bench_masc_beam():
        spectral_masc.solve_masc_beam_search(
            masc_ct, lm=masc_lm, beam_width=160, polish_with_sa=False, seed=3301
        )
    results["masc_beam_search"] = time_callable(bench_masc_beam, iterations=5, warmup=1)

    return results


def save_history_entry(results: Dict[str, Any]):
    """Append benchmark run to vectordb/bench_history.jsonl (or TRITHEMIUS_BENCH_DIR)."""
    hist_file = get_history_file()
    hist_dir = os.path.dirname(hist_file)
    if hist_dir:
        os.makedirs(hist_dir, exist_ok=True)
    entry = {
        "timestamp": time.time(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "results": results,
    }
    with open(hist_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def load_baselines(baselines_file: Optional[str] = None, strict: bool = False) -> Dict[str, Any]:
    target = baselines_file or get_baselines_file()
    if os.path.exists(target):
        try:
            with open(target, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError(f"Expected JSON object in {target}")
            return data
        except Exception as exc:
            if strict:
                raise ValueError(f"Corrupt baselines file {target}: {exc}") from exc
            sys.stderr.write(f"[!] Warning: corrupt baselines file {target}: {exc}\n")
            return {}
    return {}


def save_baseline(name: str, results: Dict[str, Any], baselines_file: Optional[str] = None):
    target = baselines_file or get_baselines_file()
    target_dir = os.path.dirname(target)
    if target_dir:
        os.makedirs(target_dir, exist_ok=True)
    baselines = load_baselines(baselines_file=target, strict=True)
    baselines[name] = {
        "timestamp": time.time(),
        "results": results,
    }
    tmp_path = f"{target}.{os.getpid()}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(baselines, f, indent=2)
    os.replace(tmp_path, target)


def print_telemetry_table(results: Dict[str, Any], baseline_results: Optional[Dict[str, Any]] = None, baseline_name: Optional[str] = None):
    """Print formatted terminal comparison table."""
    print("\n+--- [TRITHEMIUS PERFORMANCE BENCHMARK] ---------------------------------------------+")
    print(f"| {'Benchmark Component':<36} | {'p50 (ms)':<9} | {'Min (ms)':<9} | {'Max (ms)':<9} |" + (f" {'Delta':<10} |" if baseline_results else ""))
    print("+--------------------------------------+-----------+-----------+-----------+" + ("------------+" if baseline_results else ""))

    for key, data in results.items():
        if data.get("skipped"):
            val_str = f"| {key:<36} | {'SKIPPED':<9} | {'-':<9} | {'-':<9} |"
            if baseline_results:
                val_str += f" {'-':<10} |"
            print(val_str)
            continue

        p50 = data["p50_ms"]
        min_v = data["min_ms"]
        max_v = data["max_ms"]

        delta_str = ""
        if baseline_results:
            if key in baseline_results and not baseline_results[key].get("skipped"):
                base_p50 = baseline_results[key]["p50_ms"]
                if base_p50 > 0:
                    pct = ((p50 - base_p50) / base_p50) * 100.0
                    sign = "+" if pct > 0 else ""
                    delta_str = f" {sign}{pct:5.1f}%    |"
                else:
                    delta_str = f" {'-':<10} |"
            else:
                delta_str = f" {'-':<10} |"

        row = f"| {key:<36} | {p50:9.4f} | {min_v:9.4f} | {max_v:9.4f} |" + delta_str
        print(row)

    print("+--------------------------------------+-----------+-----------+-----------+" + ("------------+" if baseline_results else ""))
    if baseline_name:
        print(f"  * Compared against baseline: '{baseline_name}' (negative delta = faster)")
    print("")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Trithemius Benchmarking & Profiling Harness")
    parser.add_argument("--profile", action="store_true", help="Run cProfile hotspot profiling")
    parser.add_argument("--save-baseline", type=str, default=None, help="Save run as tagged baseline name")
    parser.add_argument("--compare", type=str, default=None, help="Compare results against a saved baseline")
    args = parser.parse_args()

    if args.profile:
        print("[*] Running cProfile instrumentation pass...")
        pstats_path = get_profile_pstats()
        pstats_dir = os.path.dirname(pstats_path)
        if pstats_dir:
            os.makedirs(pstats_dir, exist_ok=True)
        pr = cProfile.Profile()
        pr.enable()
        run_benchmark()
        pr.disable()
        pr.dump_stats(pstats_path)
        print(f"[+] Saved cProfile stats to: {pstats_path}")
        print("\n=== Top 20 Hotspots by Cumulative Time ===")
        ps = pstats.Stats(pr).sort_stats(pstats.SortKey.CUMULATIVE)
        ps.print_stats(20)
        return

    print("[*] Running microsecond-precision component benchmarks...")
    results = run_benchmark()
    save_history_entry(results)

    baseline_data = None
    baselines_path = get_baselines_file()
    if args.compare:
        baselines = load_baselines(baselines_file=baselines_path)
        if args.compare in baselines:
            baseline_data = baselines[args.compare]["results"]
        else:
            print(f"[!] Warning: baseline '{args.compare}' not found in {baselines_path}.")

    print_telemetry_table(results, baseline_results=baseline_data, baseline_name=args.compare)

    if args.save_baseline:
        save_baseline(args.save_baseline, results, baselines_file=baselines_path)
        print(f"[+] Saved baseline '{args.save_baseline}' to {baselines_path}")


if __name__ == "__main__":
    main()
