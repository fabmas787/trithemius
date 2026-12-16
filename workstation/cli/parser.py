"""
Command-Line Interface argument parser and dispatcher for Trithemius.
"""

import os
import sys
import math
import argparse
from typing import Optional, Sequence

from workstation.ui.json_renderer import JsonRenderer

CORPUS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "corpus")
DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "vectordb")


def _positive_int(value: str) -> int:
    """Parse a strictly positive integer (> 0) for CLI flags."""
    try:
        ivalue = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid positive integer value: {value!r}")
    if ivalue <= 0:
        raise argparse.ArgumentTypeError(f"expected positive integer (> 0), got {value!r}")
    return ivalue


def _positive_float(value: str) -> float:
    """Parse a strictly positive finite float (> 0) for CLI flags."""
    try:
        fvalue = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid positive number value: {value!r}")
    if not math.isfinite(fvalue) or fvalue <= 0.0:
        raise argparse.ArgumentTypeError(f"expected positive number (> 0), got {value!r}")
    return fvalue


def _non_negative_int(value: str) -> int:
    """Parse a non-negative integer (>= 0) for CLI flags."""
    try:
        ivalue = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid non-negative integer value: {value!r}")
    if ivalue < 0:
        raise argparse.ArgumentTypeError(f"expected non-negative integer (>= 0), got {value!r}")
    return ivalue


def _validate_skip_indices(value: str) -> str:
    """Validate comma-separated integer tokens for --skip-indices."""
    tokens = [tok.strip() for tok in value.split(",")]
    if not tokens or any(tok == "" for tok in tokens):
        raise argparse.ArgumentTypeError(
            f"invalid --skip-indices value: {value!r} (expected comma-separated integers)"
        )
    for tok in tokens:
        try:
            int(tok)
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"invalid integer {tok!r} in --skip-indices"
            )
    return value


def _parse_skip_indices(
    raw: Optional[str],
    parser: Optional[argparse.ArgumentParser] = None,
) -> Optional[set]:
    """Parse comma-separated skip indices, calling parser.error on invalid tokens."""
    if raw is None:
        return None
    tokens = [tok.strip() for tok in raw.split(",")]
    if not tokens or any(tok == "" for tok in tokens):
        msg = f"invalid --skip-indices value: {raw!r} (expected comma-separated integers)"
        if parser is not None:
            parser.error(msg)
        raise ValueError(msg)
    skips = set()
    for tok in tokens:
        try:
            skips.add(int(tok))
        except ValueError:
            msg = f"invalid integer {tok!r} in --skip-indices"
            if parser is not None:
                parser.error(msg)
            raise ValueError(msg)
    return skips


def build_parser() -> argparse.ArgumentParser:
    global_parent = argparse.ArgumentParser(add_help=False)
    global_parent.add_argument(
        "--low-spec", action="store_true", default=argparse.SUPPRESS, help="Enable low-RAM/CPU profile"
    )
    global_parent.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Format CLI output as machine-readable JSON"
    )
    global_parent.add_argument(
        "--no-metal",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Force CPU execution instead of Apple Silicon Metal GPU shaders",
    )
    global_parent.add_argument(
        "--no-ane",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Skip Apple Neural Engine (CoreML) semantic reranking",
    )

    parser = argparse.ArgumentParser(description="Trithemius Liber Primus Cryptanalytic Workstation")
    parser.add_argument("--low-spec", action="store_true", default=None, help="Enable low-RAM/CPU profile")
    parser.add_argument("--json", action="store_true", help="Format CLI output as machine-readable JSON")
    parser.add_argument(
        "--no-metal",
        action="store_true",
        default=None,
        help="Force CPU execution instead of Apple Silicon Metal GPU shaders",
    )
    parser.add_argument(
        "--no-ane",
        action="store_true",
        default=None,
        help="Skip Apple Neural Engine (CoreML) semantic reranking",
    )
    parser.add_argument(
        "--tui",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable interactive Textual TUI dashboard",
    )

    subparsers = parser.add_subparsers(dest="subcommand", help="Direct CLI subcommand")

    # help subcommand
    p_hlp = subparsers.add_parser("help", parents=[global_parent], help="Display command reference manual or command details")
    p_hlp.add_argument("command", nargs="?", default=None, help="Command to look up (e.g. gematria, vigenere)")

    # gematria subcommand
    p_gem = subparsers.add_parser("gematria", parents=[global_parent], help="Gematria Primus prime sum, totient, and Atbash")
    p_gem.add_argument("text", type=str, help="Runes, Latin text, filepath, or corpus page number")

    # atbash subcommand
    p_atb = subparsers.add_parser("atbash", parents=[global_parent], help="Modulo-29 Atbash and Caesar-shifted Atbash reflection cipher")
    p_atb.add_argument("text", type=str, help="Ciphertext, plaintext, filepath, or corpus page number")
    p_atb.add_argument("--shift", "-s", type=int, default=0, help="Caesar shift applied after Atbash in F_29 (default: 0; Koan 1 uses 3)")

    # vigenere subcommand
    p_vig = subparsers.add_parser("vigenere", parents=[global_parent], help="Modulo-29 or Modulo-26 Vigenère cryptanalysis")
    p_vig.add_argument("mode", choices=["enc", "dec", "encode", "decode"], help="Cipher mode")
    p_vig.add_argument("text", type=str, help="Plaintext, ciphertext, filepath, or corpus page number")
    p_vig.add_argument("key", type=str, help="Key string or runes")
    p_vig.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause")
    p_vig.add_argument("--skip-indices", type=_validate_skip_indices, default=None, help="Comma-separated explicit skip indices")

    # totient-stream subcommand
    p_tot = subparsers.add_parser("totient-stream", aliases=["totient"], parents=[global_parent], help="Liber Primus Prime Totient Stream Cipher (phi(p) = p - 1)")
    p_tot.add_argument("mode", choices=["enc", "dec", "encode", "decode"], help="Cipher mode")
    p_tot.add_argument("text", type=str, help="Plaintext, ciphertext, filepath, or corpus page number")
    p_tot.add_argument("--offset", type=_non_negative_int, default=0, help="Prime sequence offset (default: 0)")
    p_tot.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause (skip index 56)")
    p_tot.add_argument("--skip-indices", type=_validate_skip_indices, default=None, help="Comma-separated explicit skip indices")
    p_tot.add_argument("--no-separators", action="store_true", help="Strip Futhorc word separators from output")
    p_tot.add_argument("-o", "--output", type=str, default=None, help="Write result text (or JSON with --json) to file")
    p_tot.add_argument("-q", "--quiet", action="store_true", help="Print only the decoded/encoded output text")
    p_tot.add_argument("--no-log", action="store_true", help="Disable experiment journal logging")

    # solve subcommand
    p_slv = subparsers.add_parser("solve", parents=[global_parent], help="Solve and verify canonical Liber Primus solved pages")
    p_slv.add_argument("target", nargs="?", default="all", help="Target page identifier (e.g. 0, welcome, koan1, 56, all)")
    p_slv.add_argument("-v", "--verbose", action="store_true", help="Print verbose step-by-step telemetry")
    p_slv.add_argument("--no-log", action="store_true", help="Disable experiment journal logging")

    # crack subcommand
    p_crk = subparsers.add_parser("crack", parents=[global_parent], help="Liber Primus GF(29) Cryptanalytic Cascade Solver")
    p_crk.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page number")
    p_crk.add_argument(
        "--preset",
        type=str,
        choices=["auto", "fast", "standard", "deep", "exhaustive"],
        default=None,
        help="Solver preset (auto, fast, standard, deep, exhaustive)",
    )
    p_crk.add_argument(
        "--stage",
        action="append",
        default=None,
        help="Enable specific solver stage(s) (repeatable or comma-separated: deep,compound,f-skip,rotations,anti-repeat,route-2d,sbox,extended-dict,randomize,hill:2|3|4)",
    )
    p_crk.add_argument("--timeout", type=_positive_float, default=None, help="Hard per-page wall-clock timeout in seconds (spawns isolated worker with --preset auto)")
    p_crk.add_argument("--top-k", type=_positive_int, default=None, help="Number of highest-scoring candidate decryptions to validate and display (default: 5)")
    p_crk.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo surrogate tests")
    p_crk.add_argument(
        "--interrupter-mode",
        type=str,
        choices=["none", "plaintext-pause", "ciphertext-passthrough"],
        default=None,
        help="Explicit Fehu trigger domain: none, plaintext-pause, or ciphertext-passthrough",
    )

    p_crk_adv = p_crk.add_argument_group("Advanced Statistical & Crib Tuning")
    p_crk_adv.add_argument("--crib-limit", type=_non_negative_int, default=None, help="Cap the number of crib words dragged across the ciphertext in Stage 7 (0 skips Stage 7; lower = faster triage)")
    p_crk_adv.add_argument("--force-retest-cribs", action="store_true", help="Ignore prior ledger exclusions and re-test Phase 9 cribs")
    p_crk_adv.add_argument("--unaligned-cribs", action="store_true", help="Disable word-boundary alignment in Phase 9 crib dragging")
    p_crk_adv.add_argument("--zlead", "--z-lead", dest="zlead", action="store_true", help="Sort leaderboard by Z-score descending (highest first)")
    p_crk_adv.add_argument("--betting-mc", action="store_true", help="Use binomial-mixture betting sequential Monte Carlo for early stopping")
    p_crk_adv.add_argument("--glm", action="store_true", help="Score shortlist candidates with 4-gram GLM Z_29 language model")
    p_crk_adv.add_argument("--fdr", action="store_true", help="Apply Donation e-LOND sequential FDR gating on significance")
    p_crk_adv.add_argument("--prng-budget", type=_non_negative_int, default=0, help="Expand per-second PRNG timestamp sweep up to N seeds (default: 0)")

    # Deprecated hidden aliases preserved for backwards compatibility
    p_crk.add_argument("--deep", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--compound", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--randomize", "--random", dest="randomize", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--rotations", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--f-skip", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--extended-dict", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--anti-repeat", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--hill-dim", type=_non_negative_int, default=0, help=argparse.SUPPRESS)
    p_crk.add_argument("--sbox", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--route-2d", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--auto", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--algebraic", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--rsa-audit", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--ecc-stream", action="store_true", default=False, help=argparse.SUPPRESS)
    p_crk.add_argument("--max-degree", type=_positive_int, default=None, help=argparse.SUPPRESS)
    p_crk.add_argument("--max-monomials", type=_positive_int, default=None, help=argparse.SUPPRESS)
    p_crk.add_argument("--max-steps", type=_positive_int, default=None, help=argparse.SUPPRESS)
    p_crk.add_argument("--ecc-prime", type=_positive_int, default=None, help=argparse.SUPPRESS)
    p_crk.add_argument("--ecc-curve", type=str, default=None, help=argparse.SUPPRESS)

    # algebraic subcommand
    p_alg = subparsers.add_parser("algebraic", parents=[global_parent], help="Bounded Macaulay/XL algebraic solver over GF(29)")
    p_alg.add_argument("target", type=str, help="JSON file path or inline polynomial system")
    p_alg.add_argument("--max-degree", type=_positive_int, default=2, help="Macaulay degree cap (1..4, default: 2)")
    p_alg.add_argument("--max-monomials", type=_positive_int, default=256, help="Macaulay monomial cap (1..1024, default: 256)")
    p_alg.add_argument("--timeout", type=_positive_float, default=None, help="Wall-clock cap in seconds (0 < t <= 60, default: 10)")
    p_alg.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed")

    # rsa-audit subcommand
    p_rsa = subparsers.add_parser("rsa-audit", parents=[global_parent], help="Bounded RSA/OpenPGP audit (Wiener, Fermat, Pollard, Batch GCD)")
    p_rsa.add_argument("target", type=str, help="Key file path, PGP block, or N=...,e=... literal")
    p_rsa.add_argument("--max-steps", type=_positive_int, default=None, help="Iteration cap (1..500000, default: 50000)")
    p_rsa.add_argument("--timeout", type=_positive_float, default=None, help="Wall-clock cap in seconds (0 < t <= 60, default: 10)")
    p_rsa.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed")

    # ecc-stream subcommand
    p_ecc = subparsers.add_parser("ecc-stream", parents=[global_parent], help="Bounded short-Weierstrass E(F_p) coordinate keystream sweep")
    p_ecc.add_argument("target", type=str, help="Runes, filepath, or corpus page number")
    p_ecc.add_argument("--ecc-prime", type=_positive_int, default=3301, help="Odd prime modulus <= 64 bits (default: 3301)")
    p_ecc.add_argument("--ecc-curve", type=str, default=None, help="Specific curve coefficients a,b (e.g. 1,1)")
    p_ecc.add_argument("--max-steps", type=_positive_int, default=None, help="Step iteration cap (1..100000, default: 10000)")
    p_ecc.add_argument("--timeout", type=_positive_float, default=None, help="Wall-clock cap in seconds (0 < t <= 60, default: 10)")
    p_ecc.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed")

    # exact-cpsat subcommand
    p_cpsat = subparsers.add_parser("exact-cpsat", parents=[global_parent], help="Optional OR-Tools CP-SAT exact certifier & UNSAT-core prover")
    p_cpsat.add_argument("target", type=str, help="Runes, filepath, or corpus page number")
    p_cpsat.add_argument("--mode", choices=["masc_bigram", "homophonic_bigram"], default="masc_bigram", help="Model mode (default: masc_bigram)")
    p_cpsat.add_argument("--k-plain", type=int, default=29, help="Plaintext alphabet size 20..29 (default: 29)")
    p_cpsat.add_argument("--crib", type=str, default=None, help="Optional comma-separated cipher:plain index pairs (e.g. 1:5,2:10)")
    p_cpsat.add_argument("--no-word-patterns", action="store_true", help="Disable 1-rune and 2-rune Futhorc word-pattern assumptions")
    p_cpsat.add_argument("--timeout", type=_positive_float, default=None, help="Wall-clock cap in seconds (0 < t <= 60, default: 15)")
    p_cpsat.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed")

    # crack-batch subcommand
    p_crkb = subparsers.add_parser("crack-batch", parents=[global_parent], help="Unattended sequential batch sweep across unsolved corpus pages")
    p_crkb.add_argument("--timeout", type=_positive_float, default=180.0, help="Hard per-page wall-clock timeout in seconds (default: 180)")
    p_crkb.add_argument("--pages", type=str, default=None, help="Filter target pages (e.g. 56,57 or 10-20)")
    p_crkb.add_argument("--dry-run", action="store_true", help="Discover and plan unsolved pages without executing solvers")
    p_crkb.add_argument("--max-pages", type=_positive_int, default=None, help="Maximum number of newly executed pages in this run")
    p_crkb.add_argument("--resume", action="store_true", help="Resume the latest incomplete batch (or --batch-id)")
    p_crkb.add_argument("--batch-id", type=str, default=None, help="Explicit batch ID to create, resume, or export")
    p_crkb.add_argument("--retry-timed-out", action="store_true", help="Implies --resume and re-queues timed_out/interrupted pages")
    p_crkb.add_argument("--export-report", action="store_true", help="Re-render .json and .md reports for --batch-id without running solvers")
    p_crkb.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo tests")

    # triage subcommand
    p_trg = subparsers.add_parser("triage", parents=[global_parent], help="Statistical triage & cipher classification")
    p_trg.add_argument("text", type=str, help="Ciphertext, filepath, or corpus page number")
    p_trg.add_argument("--falsify", action="store_true", help="Run A8+ free structural falsifiers and A6 isomorph scan")

    # period subcommand
    p_prd = subparsers.add_parser("period", parents=[global_parent], help="Key length consensus & periodogram comb estimation")
    p_prd.add_argument("text", type=str, help="Ciphertext, filepath, or corpus page number")
    p_prd.add_argument("max_period", nargs="?", type=_positive_int, default=30, help="Maximum period to scan (default: 30)")

    # crib subcommand
    p_crb = subparsers.add_parser("crib", parents=[global_parent], help="Slide crib word for implied key analysis")
    p_crb.add_argument("text", type=str, help="Ciphertext, filepath, or corpus page number")
    p_crb.add_argument("crib", type=str, help="Crib word or runes")
    p_crb.add_argument("--fuzzy", action="store_true", help="Enable skip-tolerant fuzzy crib dragging")
    p_crb.add_argument("--max-skips", type=_non_negative_int, default=0, help="Maximum pointer skips inside crib window (0..4, default: 0)")

    # opsec subcommand
    p_ops = subparsers.add_parser("opsec", parents=[global_parent], help="Inspect PGP 7A35090F signature and Shannon entropy")
    p_ops.add_argument("target", type=str, help="Filepath or text string")

    # layout subcommand
    p_lay = subparsers.add_parser("layout", parents=[global_parent], help="Layout side-channel mutual information analysis")
    p_lay.add_argument("target", nargs="?", default="all", help="Target page number, filepath, or 'calibrate' (default: all)")

    # corpus subcommand (unified namespace)
    p_corp = subparsers.add_parser("corpus", parents=[global_parent], help="Unified corpus management (page, organize, split, normalize)")
    corp_sub = p_corp.add_subparsers(dest="corpus_action", required=True, help="Corpus action")
    p_corp_page = corp_sub.add_parser("page", parents=[global_parent], help="Inspect specific Liber Primus page from corpus")
    p_corp_page.add_argument("page_num", type=str, help="Page number (e.g. 56, 00, 73)")
    p_corp_org = corp_sub.add_parser("organize", parents=[global_parent], help="Deduplicate and classify corpus via Porta")
    p_corp_org.add_argument("--dedup", action="store_true", help="Only run duplicate detection and removal")
    p_corp_split = corp_sub.add_parser("split", parents=[global_parent], help="Partition master transcript into page_XX_runes.md files")
    p_corp_split.add_argument("--dry-run", action="store_true", help="Scan master transcript without writing files")
    p_corp_split.add_argument("--force", action="store_true", help="Overwrite existing page_XX_runes.md files (never overwrites solved)")
    p_corp_norm = corp_sub.add_parser("normalize", parents=[global_parent], help="Normalize Futhorc runes and punctuation in a text file")
    p_corp_norm.add_argument("input_file", type=str, help="Path to input text file")
    p_corp_norm.add_argument("-o", "--output", type=str, default=None, help="Optional path to output file (default: stdout)")

    # organize subcommand
    p_org = subparsers.add_parser("organize", parents=[global_parent], help="Deduplicate and classify corpus via Porta")
    p_org.add_argument("--dedup", action="store_true", help="Only run duplicate detection and removal")

    # page subcommand
    p_pg = subparsers.add_parser("page", parents=[global_parent], help="Inspect specific Liber Primus page from corpus")
    p_pg.add_argument("page_num", type=str, help="Page number (e.g. 56, 00, 73)")

    # bench subcommand
    p_bench = subparsers.add_parser("bench", parents=[global_parent], help="Run microsecond latency benchmark, profiling, or power calibration")
    p_bench.add_argument("--profile", action="store_true", help="Run cProfile hotspot profiling")
    p_bench.add_argument("--save-baseline", type=str, default=None, help="Save run as tagged baseline")
    p_bench.add_argument("--compare", type=str, default=None, help="Compare results against a saved baseline")
    bench_sub = p_bench.add_subparsers(dest="bench_action", required=False, help="Optional benchmark sub-action")
    p_bench_cal = bench_sub.add_parser("calibrate", parents=[global_parent], help="Calibrate empirical cipher detector power (Plant-and-Recover)")
    p_bench_cal.add_argument("--families", type=str, default="vigenere_periodic,affine_z29", help="Comma-separated cipher families (default: vigenere_periodic,affine_z29)")
    p_bench_cal.add_argument("--lengths", type=str, default="200,400", help="Comma-separated sample lengths in runes (default: 200,400)")
    p_bench_cal.add_argument("--trials", type=_positive_int, default=50, help="Synthetic trials per cell (default: 50)")
    p_bench_cal.add_argument("--seed", type=int, default=3301, help="Deterministic PRNG seed (default: 3301)")
    p_bench_cal.add_argument("--db-path", type=str, default=None, help="Optional override SQLite ledger path")

    # export subcommand
    p_exp = subparsers.add_parser("export", parents=[global_parent], help="Export SQLite experiment runs to Obsidian vault Markdown notes")
    p_exp.add_argument("--db-path", default=None, help="Path to SQLite ledger DB")
    p_exp.add_argument("--vault-dir", default=None, help="Path to Obsidian vault directory")
    p_exp.add_argument("--run-id", action="append", dest="run_ids", default=None, help="Specific run_id to export (repeatable)")
    p_exp.add_argument("--method", default=None, help="Filter by method name")
    p_exp.add_argument("--outcome", default=None, help="Filter by outcome (running, completed, failed, interrupted)")
    p_exp.add_argument("--since", default=None, help="Filter runs with started_at >= ISO timestamp")
    p_exp.add_argument("--include-sweeps", action="store_true", help="Also export sweep_summaries rows")

    # status subcommand
    subparsers.add_parser("status", parents=[global_parent], help="Display system telemetry and corpus health")

    # running-key subcommand
    p_rk = subparsers.add_parser("running-key", parents=[global_parent], help="GF(29) running-key decryption against reference text")
    p_rk.add_argument("pos_page", nargs="?", default=None, help="Ciphertext page or number (positional)")
    p_rk.add_argument("pos_text", nargs="?", default=None, help="Path to reference text file (positional)")
    p_rk.add_argument("--page", "-p", type=str, default=None, help="Ciphertext page or number")
    p_rk.add_argument("--text", "-t", type=str, default=None, help="Path to reference text file")
    p_rk.add_argument("--mode", "-m", choices=["sub", "add", "beaufort"], default="sub", help="Decryption mode (default: sub)")
    p_rk.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause")
    p_rk.add_argument("--offset", "-o", type=_non_negative_int, default=0, help="Keystream offset (default: 0)")

    # running-key-scan subcommand
    p_rks = subparsers.add_parser("running-key-scan", parents=[global_parent], help="Scan canonical reference texts against target page")
    p_rks.add_argument("pos_page", nargs="?", default=None, help="Ciphertext page or number (positional)")
    p_rks.add_argument("--page", "-p", type=str, default=None, help="Ciphertext page or number")
    p_rks.add_argument("--ref-dir", type=str, default=None, help="Reference texts directory (default: corpus/reference_texts)")
    p_rks.add_argument("--step", type=_positive_int, default=1, help="Sliding window step size (default: 1)")
    p_rks.add_argument("--top-k", type=_positive_int, default=5, help="Number of top candidates to display (default: 5)")
    p_rks.add_argument("--limit", "-l", type=_positive_int, default=None, help="Alias for --top-k")
    p_rks.add_argument("--force", action="store_true", help="Bypass O(1) batch_digest dedup cache and re-scan")
    p_rks.add_argument("--f-skip", action="store_true", help="Also test cleartext Fehu (F) keystream pause mode during scan")
    p_rks.add_argument("--depth", action="store_true", help="Run skip-tolerant cross-page depth alignment")
    p_rks.add_argument("--max-drift", type=_positive_int, default=8, help="Maximum monotonic skip drift band for --depth (default: 8)")

    # key-sweep subcommand
    p_ks = subparsers.add_parser("key-sweep", aliases=["keysweep"], parents=[global_parent], help="Batch-test large key lists with Metal GPU and compressed TestedKeySet dedup")
    p_ks.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page number")
    p_ks.add_argument("--wordlist", "--keys-file", dest="wordlist", type=str, default=None, help="Path to newline-delimited key/wordlist file (default: master dictionary)")
    p_ks.add_argument("--mode", "-m", choices=["sub", "add", "beaufort"], default="sub", help="Decryption mode (default: sub)")
    p_ks.add_argument("--period", "-p", type=_positive_int, default=None, help="Fixed key period (default: top-3 consensus periods)")
    p_ks.add_argument("--f-skip", action="store_true", help="Decode top survivors with cleartext Fehu (F) keystream pause")
    p_ks.add_argument("--rotations", action="store_true", help="Expand each key with all cyclic phase rotations")
    p_ks.add_argument("--variants", action="store_true", help="Expand each key with Reversed, Atbash, and Prime-mod-29 variants")
    p_ks.add_argument("--top-k", "-k", type=_positive_int, default=10, help="Number of top candidates to display (default: 10)")
    p_ks.add_argument("--force", action="store_true", help="Bypass TestedKeySet deduplication and re-test all keys")

    # lexicon subcommand
    p_lex = subparsers.add_parser("lexicon", parents=[global_parent], help="Master vocabulary and philosophical phrase inspector")
    p_lex.add_argument("action", nargs="?", choices=["phrases", "words", "extended", "all"], default="phrases", help="Action (default: phrases)")
    p_lex.add_argument("--limit", type=_positive_int, default=50, help="Maximum items to display (default: 50)")

    # hardware subcommand
    subparsers.add_parser("hardware", parents=[global_parent], help="Query and benchmark Apple Silicon hardware")
    subparsers.add_parser("gpu", parents=[global_parent], help="Alias for 'hardware'")
    subparsers.add_parser("metal", parents=[global_parent], help="Alias for 'hardware'")
    subparsers.add_parser("ane", parents=[global_parent], help="Alias for 'hardware'")

    # ledger subcommand
    p_led = subparsers.add_parser("ledger", parents=[global_parent], help="Display cryptanalytic ledger")
    p_led.add_argument("target", nargs="?", default=None, help="Target page")

    # profile subcommand
    p_prf = subparsers.add_parser("profile", parents=[global_parent], help="Toggle hardware profile")
    p_prf.add_argument("mode", nargs="?", default=None, choices=["standard", "low-spec"])

    # explain subcommand
    subparsers.add_parser("explain", parents=[global_parent], help="Inspect mathematical calculation trace from last operation")
    subparsers.add_parser("trace", parents=[global_parent], help="Alias for 'explain'")

    # hill subcommand
    p_hill = subparsers.add_parser("hill", parents=[global_parent], help="Ciphertext-only projective GL_d(F_29) Hill / Affine Hill solver")
    p_hill.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page")
    p_hill.add_argument("--dim", type=_positive_int, default=2, help="Block dimension d in {2,3,4} (default: 2)")
    p_hill.add_argument("--no-affine", action="store_true", help="Restrict to linear Hill matrices (v = 0)")
    p_hill.add_argument("--phase-all", action="store_true", help="Evaluate all dim start phase offsets")
    p_hill.add_argument("--top-k", type=_positive_int, default=5, help="Top candidates to retain (default: 5)")

    # sbox subcommand
    p_sbox = subparsers.add_parser("sbox", parents=[global_parent], help="Disjoint non-linear F_29 S-Box sweep (inverse, power, Mobius)")
    p_sbox.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page")
    p_sbox.add_argument("--top-k", type=_positive_int, default=10, help="Top candidates to retain (default: 10)")

    # stego-dct subcommand
    p_stego = subparsers.add_parser("stego-dct", parents=[global_parent], help="Fridrich OutGuess 0.2 JPEG DCT & text whitespace steganalysis")
    p_stego.add_argument("filepath", type=str, help="Path to JPEG or text file")
    p_stego.add_argument("--no-native", action="store_true", help="Force pure-Python SOF0 codec without libjpeg bridge")
    p_stego.add_argument("--incompat", action="store_true", help="Detect Fridrich incompatible 8x8 JPEG DCT blocks")

    # nist-f29 subcommand
    p_nf29 = subparsers.add_parser("nist-f29", parents=[global_parent], help="Calibrated GF(29) matrix-rank binomial & AR(1) blue-noise FFT suite")
    p_nf29.add_argument("text", type=str, help="Runes, filepath, or corpus page")
    p_nf29.add_argument("--dim", type=_positive_int, default=4, help="Matrix block size d (default: 4)")
    p_nf29.add_argument("--perm", type=_positive_int, default=200, help="Permutation count (default: 200)")

    # oracle subcommand
    p_ora = subparsers.add_parser("oracle", parents=[global_parent], help="5-register runic statistical oracle (EN/Latin/Vowel-Dropped/Greek)")
    p_ora.add_argument("text", type=str, help="Runes, Latin, filepath, or corpus page")
    p_ora.add_argument("--surrogates", type=_positive_int, default=100, help="Surrogate shuffle count (default: 100)")
    p_ora.add_argument("--calibrated-controls", action="store_true", help="Include calibrated control gap and split-half generalization gap")

    return parser


_CRYPTANALYSIS_COMMANDS = frozenset({
    "gematria",
    "atbash",
    "vigenere",
    "totient-stream",
    "totient",
    "solve",
    "crack",
    "algebraic",
    "rsa-audit",
    "ecc-stream",
    "exact-cpsat",
    "triage",
    "period",
    "crib",
    "opsec",
    "layout",
    "running-key",
    "running-key-scan",
    "key-sweep",
    "keysweep",
    "hill",
    "sbox",
    "stego-dct",
    "nist-f29",
    "oracle",
})


def _cli_target_and_params(parsed_args: argparse.Namespace) -> tuple[Optional[str], dict]:
    """Extract target string and sanitized parameter dict for experiment logging."""
    subcmd = parsed_args.subcommand
    if subcmd in ("running-key", "running-key-scan"):
        target = getattr(parsed_args, "page", None) or getattr(parsed_args, "pos_page", None)
    else:
        target = (
            getattr(parsed_args, "target", None)
            or getattr(parsed_args, "text", None)
            or getattr(parsed_args, "filepath", None)
        )
    params = {
        k: v
        for k, v in vars(parsed_args).items()
        if k not in ("subcommand", "tui", "json") and v is not None
    }
    return target, params


def _dispatch_cli_subcommand(
    parsed_args: argparse.Namespace,
    ws: "TerminalWorkstation",
    parser: Optional[argparse.ArgumentParser] = None,
):
    """Execute the parsed CLI subcommand and return any structured result."""
    tui_mode = getattr(parsed_args, "tui", None)
    if parsed_args.subcommand is None:
        if getattr(parsed_args, "json", False):
            ws.ui.print_json({"status": "ready"})
            return 0
        # Launch interactive REPL / TUI
        ws.repl(ui_mode=tui_mode)
    elif parsed_args.subcommand == "help":
        ws.print_help(parsed_args.command)
    elif parsed_args.subcommand == "bench":
        if getattr(parsed_args, "bench_action", None) == "calibrate":
            families = [f.strip() for f in parsed_args.families.split(",") if f.strip()]
            try:
                lengths = [int(x.strip()) for x in parsed_args.lengths.split(",") if x.strip()]
            except ValueError:
                msg = f"invalid --lengths value: {parsed_args.lengths!r} (expected comma-separated integers)"
                if parser is not None:
                    parser.error(msg)
                raise ValueError(msg)
            res = ws.run_calibrate(
                families=families,
                lengths=lengths,
                trials=parsed_args.trials,
                seed=parsed_args.seed,
                db_path=parsed_args.db_path,
            )
            if getattr(parsed_args, "json", False):
                ws.ui.print_json(res)
            return res
        res = ws.run_bench(
            profile=parsed_args.profile,
            compare=parsed_args.compare,
            save_baseline=parsed_args.save_baseline,
        )
        if getattr(parsed_args, "json", False):
            ws.ui.print_json(res)
    elif parsed_args.subcommand == "export":
        res = ws.run_export(
            db_path=parsed_args.db_path,
            vault_dir=parsed_args.vault_dir,
            run_ids=parsed_args.run_ids,
            method=parsed_args.method,
            outcome=parsed_args.outcome,
            since=parsed_args.since,
            include_sweeps=parsed_args.include_sweeps,
        )
        if getattr(parsed_args, "json", False):
            ws.ui.print_json(res)
        return res
    elif parsed_args.subcommand == "corpus":
        action = parsed_args.corpus_action
        is_json = bool(getattr(parsed_args, "json", False))
        if action == "page":
            res = ws.run_page(parsed_args.page_num)
            if is_json:
                ws.ui.print_json(res)
            return res
        if action == "organize":
            res = ws.run_organize(dedup_only=parsed_args.dedup)
            if is_json:
                ws.ui.print_json(res)
            return res
        if action == "split":
            res = ws.run_corpus_split(dry_run=parsed_args.dry_run, force=parsed_args.force)
            if is_json:
                ws.ui.print_json(res)
            return res
        if action == "normalize":
            try:
                res = ws.run_corpus_normalize(parsed_args.input_file, output_file=parsed_args.output)
            except FileNotFoundError as exc:
                if parser is not None:
                    parser.error(str(exc))
                raise
            if is_json:
                ws.ui.print_json(res)
            else:
                stats = res["stats"]
                sys.stderr.write(
                    f"\n[Statistics: {stats['rune_count']} runes, Gematria Sum: {stats['gematria_prime_sum']}]\n"
                )
            return res
    elif parsed_args.subcommand == "gematria":
        res = ws.run_gematria(parsed_args.text)
        ws.print_gematria(res)
        return res
    elif parsed_args.subcommand == "atbash":
        res = ws.run_atbash(parsed_args.text, shift=parsed_args.shift)
        ws.print_atbash(res)
        return res
    elif parsed_args.subcommand == "vigenere":
        skips = _parse_skip_indices(parsed_args.skip_indices, parser=parser)
        res = ws.run_vigenere(
            parsed_args.mode, parsed_args.text, parsed_args.key,
            f_skip=parsed_args.f_skip, skip_indices=skips
        )
        ws.print_vigenere(res)
        return res
    elif parsed_args.subcommand in ("totient-stream", "totient"):
        import json as _json

        skips = _parse_skip_indices(parsed_args.skip_indices, parser=parser)
        res = ws.run_totient_stream(
            parsed_args.mode,
            parsed_args.text,
            offset=parsed_args.offset,
            f_skip=parsed_args.f_skip,
            skip_indices=skips,
            preserve_separators=not getattr(parsed_args, "no_separators", False),
        )
        out_path = getattr(parsed_args, "output", None)
        is_json = bool(getattr(parsed_args, "json", False))
        if out_path:
            with open(out_path, "w", encoding="utf-8") as f:
                if is_json:
                    _json.dump(dict(res), f, indent=2)
                else:
                    f.write(str(res.get("decoded_latin", "")) + "\n")
        if getattr(parsed_args, "quiet", False) and not is_json:
            print(res.get("decoded_latin", ""))
        else:
            ws.print_totient_stream(res)
        return res
    elif parsed_args.subcommand == "solve":
        res = ws.run_solve(parsed_args.target, verbose=getattr(parsed_args, "verbose", False))
        ws.print_solve(res)
        return res
    elif parsed_args.subcommand == "crack":
        from workstation.commands import (
            parse_ecc_curve_spec,
            resolve_crack_preset_and_stages,
            validate_crack_p3_options,
        )
        from workstation.settings import current as current_settings

        settings = current_settings()
        use_metal_eff = False if getattr(parsed_args, "no_metal", False) else settings.use_metal
        use_ane_eff = False if getattr(parsed_args, "no_ane", False) else settings.use_ane

        legacy_flags_used = [
            flag
            for attr, flag in (
                ("deep", "--deep"),
                ("compound", "--compound"),
                ("randomize", "--randomize"),
                ("rotations", "--rotations"),
                ("f_skip", "--f-skip"),
                ("extended_dict", "--extended-dict"),
                ("anti_repeat", "--anti-repeat"),
                ("sbox", "--sbox"),
                ("route_2d", "--route-2d"),
                ("auto", "--auto"),
                ("algebraic", "--algebraic"),
                ("rsa_audit", "--rsa-audit"),
                ("ecc_stream", "--ecc-stream"),
            )
            if getattr(parsed_args, attr, False)
        ]
        if getattr(parsed_args, "hill_dim", 0):
            legacy_flags_used.append("--hill-dim")

        if legacy_flags_used:
            p3_hints = []
            if parsed_args.algebraic:
                p3_hints.append("'trithemius algebraic'")
            if parsed_args.rsa_audit:
                p3_hints.append("'trithemius rsa-audit'")
            if parsed_args.ecc_stream:
                p3_hints.append("'trithemius ecc-stream'")
            if p3_hints:
                sys.stderr.write(
                    f"[!] Deprecated crack flag(s) ({', '.join(legacy_flags_used)}): prefer {', '.join(p3_hints)}.\n"
                )
            else:
                sys.stderr.write(
                    f"[!] Deprecated crack flag(s) ({', '.join(legacy_flags_used)}): prefer --preset or --stage.\n"
                )

        legacy_overrides = {}
        if parsed_args.deep:
            legacy_overrides["deep"] = True
        if parsed_args.compound:
            legacy_overrides["compound"] = True
        if parsed_args.randomize:
            legacy_overrides["randomize"] = True
        if parsed_args.rotations:
            legacy_overrides["include_rotations"] = True
        if parsed_args.f_skip:
            legacy_overrides["f_skip"] = True
        if parsed_args.extended_dict:
            legacy_overrides["extended_dict"] = True
        if parsed_args.anti_repeat:
            legacy_overrides["anti_repeat"] = True
        if parsed_args.sbox:
            legacy_overrides["sbox"] = True
        if parsed_args.route_2d:
            legacy_overrides["route_2d"] = True
        if parsed_args.hill_dim:
            legacy_overrides["hill_dim"] = parsed_args.hill_dim
        if parsed_args.auto:
            legacy_overrides["auto"] = True

        has_p3_flag = bool(parsed_args.algebraic or parsed_args.rsa_audit or parsed_args.ecc_stream)
        eff_preset = parsed_args.preset
        if (
            eff_preset is None
            and not parsed_args.stage
            and not legacy_overrides
            and not has_p3_flag
            and settings.default_preset != "standard"
        ):
            eff_preset = settings.default_preset

        resolved, resolve_err = resolve_crack_preset_and_stages(
            eff_preset,
            parsed_args.stage,
            overrides=legacy_overrides,
        )
        if resolve_err:
            if parser is not None:
                parser.error(resolve_err)
            raise ValueError(resolve_err)

        eff_top_k = parsed_args.top_k if parsed_args.top_k is not None else settings.default_top_k
        eff_timeout = parsed_args.timeout if parsed_args.timeout is not None else (
            None if has_p3_flag else settings.default_timeout
        )

        crack_kwargs = dict(
            deep=bool(resolved.get("deep", False)),
            compound=bool(resolved.get("compound", False)),
            randomize=bool(resolved.get("randomize", False)),
            include_rotations=bool(resolved.get("include_rotations", False)),
            f_skip=bool(resolved.get("f_skip", False)),
            extended_dict=bool(resolved.get("extended_dict", False)),
            force_retest_cribs=parsed_args.force_retest_cribs,
            aligned_cribs=not parsed_args.unaligned_cribs,
            anti_repeat=bool(resolved.get("anti_repeat", False)),
            hill_dim=int(resolved.get("hill_dim", 0)),
            sbox=bool(resolved.get("sbox", False)),
            route_2d=bool(resolved.get("route_2d", False)),
            quagmire=bool(resolved.get("quagmire", False)),
            gromark=bool(resolved.get("gromark", False)),
            prng=bool(resolved.get("prng", False)),
            prng_budget=int(getattr(parsed_args, "prng_budget", 0) or 0),
            homophonic=bool(resolved.get("homophonic", False)),
            crib_limit=parsed_args.crib_limit if parsed_args.crib_limit is not None else resolved.get("crib_limit"),
            top_k=eff_top_k,
            seed=parsed_args.seed,
            use_metal=use_metal_eff,
            use_ane=use_ane_eff,
            zlead=parsed_args.zlead,
            mc_mode="betting" if parsed_args.betting_mc else "besag_clifford",
            use_glm=bool(parsed_args.glm or resolved.get("use_glm", False)),
            use_donation_fdr=bool(parsed_args.fdr or resolved.get("use_donation_fdr", False)),
            interrupter_mode=parsed_args.interrupter_mode,
            algebraic=parsed_args.algebraic,
            rsa_audit=parsed_args.rsa_audit,
            ecc_stream=parsed_args.ecc_stream,
        )

        val_opts = dict(crack_kwargs)
        val_opts["auto"] = bool(resolved.get("auto", False))
        val_opts["timeout"] = eff_timeout
        val_opts["max_degree"] = parsed_args.max_degree
        val_opts["max_monomials"] = parsed_args.max_monomials
        val_opts["max_steps"] = parsed_args.max_steps
        val_opts["ecc_prime"] = parsed_args.ecc_prime
        val_opts["ecc_curve"] = parsed_args.ecc_curve

        p3_err = validate_crack_p3_options(val_opts)
        if p3_err:
            if parser is not None:
                parser.error(p3_err)
            raise ValueError(p3_err)
        from workstation.commands import validate_prng_budget

        pb_err = validate_prng_budget(getattr(parsed_args, "prng_budget", 0))
        if pb_err:
            if parser is not None:
                parser.error(pb_err)
            raise ValueError(pb_err)

        crack_kwargs["max_degree"] = parsed_args.max_degree if parsed_args.max_degree is not None else 2
        crack_kwargs["max_monomials"] = parsed_args.max_monomials if parsed_args.max_monomials is not None else 256
        crack_kwargs["max_steps"] = parsed_args.max_steps
        crack_kwargs["ecc_prime"] = parsed_args.ecc_prime if parsed_args.ecc_prime is not None else 3301
        crack_kwargs["ecc_curve"] = (
            parse_ecc_curve_spec(parsed_args.ecc_curve) if parsed_args.ecc_curve is not None else None
        )
        is_auto = bool(resolved.get("auto", False))
        if is_auto or eff_timeout is not None or has_p3_flag:
            crack_kwargs["auto"] = is_auto
            crack_kwargs["timeout"] = eff_timeout
        res = ws.run_crack(parsed_args.text, **crack_kwargs)
        ws.print_crack(res)
        return res
    elif parsed_args.subcommand == "algebraic":
        from workstation.commands import validate_algebraic_options

        err = validate_algebraic_options({
            "max_degree": parsed_args.max_degree,
            "max_monomials": parsed_args.max_monomials,
            "timeout": parsed_args.timeout,
        })
        if err:
            if parser is not None:
                parser.error(err)
            raise ValueError(err)
        res = ws.run_algebraic(
            parsed_args.target,
            max_degree=parsed_args.max_degree,
            max_monomials=parsed_args.max_monomials,
            timeout=parsed_args.timeout,
            seed=parsed_args.seed,
        )
        ws.print_crack(res)
        return res
    elif parsed_args.subcommand == "rsa-audit":
        from workstation.commands import validate_rsa_audit_options

        err = validate_rsa_audit_options({
            "max_steps": parsed_args.max_steps,
            "timeout": parsed_args.timeout,
        })
        if err:
            if parser is not None:
                parser.error(err)
            raise ValueError(err)
        res = ws.run_rsa_audit(
            parsed_args.target,
            max_steps=parsed_args.max_steps,
            timeout=parsed_args.timeout,
            seed=parsed_args.seed,
        )
        ws.print_crack(res)
        return res
    elif parsed_args.subcommand == "ecc-stream":
        from workstation.commands import parse_ecc_curve_spec, validate_ecc_stream_options

        err = validate_ecc_stream_options({
            "ecc_prime": parsed_args.ecc_prime,
            "ecc_curve": parsed_args.ecc_curve,
            "max_steps": parsed_args.max_steps,
            "timeout": parsed_args.timeout,
        })
        if err:
            if parser is not None:
                parser.error(err)
            raise ValueError(err)
        curve_tup = parse_ecc_curve_spec(parsed_args.ecc_curve) if parsed_args.ecc_curve is not None else None
        res = ws.run_ecc_stream(
            parsed_args.target,
            ecc_prime=parsed_args.ecc_prime,
            ecc_curve=curve_tup,
            max_steps=parsed_args.max_steps,
            timeout=parsed_args.timeout,
            seed=parsed_args.seed,
        )
        ws.print_crack(res)
        return res
    elif parsed_args.subcommand == "exact-cpsat":
        from workstation.commands import validate_exact_cpsat_options

        err = validate_exact_cpsat_options({
            "mode": parsed_args.mode,
            "k_plain": parsed_args.k_plain,
            "timeout": parsed_args.timeout,
        })
        if err:
            if parser is not None:
                parser.error(err)
            raise ValueError(err)
        res = ws.run_exact_cpsat(
            parsed_args.target,
            mode=parsed_args.mode,
            k_plain=parsed_args.k_plain,
            crib=parsed_args.crib,
            enforce_word_patterns=not parsed_args.no_word_patterns,
            timeout=parsed_args.timeout,
            seed=parsed_args.seed,
        )
        ws.print_exact_cpsat(res)
        return res
    elif parsed_args.subcommand == "crack-batch":
        from workstation.settings import current as current_settings

        settings = current_settings()
        use_metal_eff = False if getattr(parsed_args, "no_metal", False) else settings.use_metal
        use_ane_eff = False if getattr(parsed_args, "no_ane", False) else settings.use_ane
        res = ws.run_crack_batch(
            timeout=parsed_args.timeout,
            pages=parsed_args.pages,
            dry_run=parsed_args.dry_run,
            max_pages=parsed_args.max_pages,
            resume=parsed_args.resume or parsed_args.retry_timed_out,
            batch_id=parsed_args.batch_id,
            retry_timed_out=parsed_args.retry_timed_out,
            export_report=parsed_args.export_report,
            seed=parsed_args.seed,
            use_metal=use_metal_eff,
            use_ane=use_ane_eff,
        )
        if getattr(parsed_args, "json", False):
            JsonRenderer().print_json(res)
        return res
    elif parsed_args.subcommand == "triage":
        res = ws.run_triage(parsed_args.text, falsify=getattr(parsed_args, "falsify", False))
        ws.print_triage(res)
        return res
    elif parsed_args.subcommand == "period":
        res = ws.run_period(parsed_args.text, max_period=parsed_args.max_period)
        ws.print_period(res)
        return res
    elif parsed_args.subcommand == "crib":
        res = ws.run_crib(
            parsed_args.text,
            parsed_args.crib,
            fuzzy=getattr(parsed_args, "fuzzy", False),
            max_skips=getattr(parsed_args, "max_skips", 0),
        )
        ws.print_crib(res)
        return res
    elif parsed_args.subcommand == "opsec":
        res = ws.run_opsec(parsed_args.target)
        ws.print_opsec(res)
        return res
    elif parsed_args.subcommand == "layout":
        return ws.run_layout(parsed_args.target)
    elif parsed_args.subcommand == "organize":
        res = ws.run_organize(dedup_only=getattr(parsed_args, "dedup", False))
        if getattr(parsed_args, "json", False):
            ws.ui.print_json(res)
    elif parsed_args.subcommand == "page":
        res = ws.run_page(parsed_args.page_num)
        if getattr(parsed_args, "json", False):
            ws.ui.print_json(res)
    elif parsed_args.subcommand == "status":
        ws.run_status()
    elif parsed_args.subcommand == "running-key":
        page_val = parsed_args.page or parsed_args.pos_page
        text_val = parsed_args.text or parsed_args.pos_text
        if not page_val or not text_val:
            msg = "running-key requires --page and --text (or positional arguments: page text)"
            if parser is not None:
                parser.error(msg)
            raise ValueError(msg)
        res = ws.run_running_key(
            page_target=page_val,
            text_path=text_val,
            mode=parsed_args.mode,
            f_skip=parsed_args.f_skip,
            offset=parsed_args.offset,
        )
        ws.print_running_key(res)
        return res
    elif parsed_args.subcommand == "running-key-scan":
        page_val = parsed_args.page or parsed_args.pos_page
        if not page_val:
            msg = "running-key-scan requires --page (or positional page argument)"
            if parser is not None:
                parser.error(msg)
            raise ValueError(msg)
        effective_top_k = parsed_args.limit if parsed_args.limit is not None else parsed_args.top_k
        res = ws.run_running_key_scan(
            page_target=page_val,
            ref_dir=parsed_args.ref_dir,
            step=parsed_args.step,
            top_k=effective_top_k,
            force=parsed_args.force,
            f_skip=parsed_args.f_skip,
            depth=getattr(parsed_args, "depth", False),
            max_drift=getattr(parsed_args, "max_drift", 8),
        )
        ws.print_running_key_scan(res)
        return res
    elif parsed_args.subcommand in ("key-sweep", "keysweep"):
        from workstation.settings import current as current_settings

        settings = current_settings()
        use_metal_eff = False if getattr(parsed_args, "no_metal", False) else settings.use_metal
        res = ws.run_key_sweep(
            page_target=parsed_args.text,
            wordlist_path=parsed_args.wordlist,
            mode=parsed_args.mode,
            period=parsed_args.period,
            f_skip=parsed_args.f_skip,
            include_rotations=parsed_args.rotations,
            include_variants=parsed_args.variants,
            top_k=parsed_args.top_k,
            force=parsed_args.force,
            use_metal=use_metal_eff,
        )
        ws.print_key_sweep(res)
        return res
    elif parsed_args.subcommand == "lexicon":
        res = ws.run_lexicon(
            action=parsed_args.action,
            limit=parsed_args.limit,
        )
        ws.print_lexicon(res)
    elif parsed_args.subcommand in ("hardware", "gpu", "metal", "ane"):
        res = ws.run_hardware()
        ws.print_hardware(res)
    elif parsed_args.subcommand == "ledger":
        res = ws.run_ledger(parsed_args.target)
        ws.print_ledger(res)
    elif parsed_args.subcommand == "profile":
        ws.run_profile(parsed_args.mode)
        if getattr(parsed_args, "json", False):
            ws.ui.print_json({"low_spec": ws.low_spec})
    elif parsed_args.subcommand in ("explain", "trace"):
        steps = ws.run_explain()
        if getattr(parsed_args, "json", False):
            ws.ui.print_json({"calc_steps": steps})
        else:
            ws.print_explain(steps)
    elif parsed_args.subcommand == "hill":
        res = ws.run_hill(
            parsed_args.text,
            dim=parsed_args.dim,
            allow_affine=not parsed_args.no_affine,
            phase_all=parsed_args.phase_all,
            top_k=parsed_args.top_k,
        )
        ws.print_hill(res)
        return res
    elif parsed_args.subcommand == "sbox":
        res = ws.run_sbox(parsed_args.text, top_k=parsed_args.top_k)
        ws.print_sbox(res)
        return res
    elif parsed_args.subcommand == "stego-dct":
        res = ws.run_stego_dct(
            parsed_args.filepath,
            prefer_native=not parsed_args.no_native,
            include_incompat=parsed_args.incompat,
        )
        ws.print_stego_dct(res)
        return res
    elif parsed_args.subcommand == "nist-f29":
        res = ws.run_nist_f29(parsed_args.text, dim=parsed_args.dim, n_perm=parsed_args.perm)
        ws.print_nist_f29(res)
        return res
    elif parsed_args.subcommand == "oracle":
        res = ws.run_oracle(
            parsed_args.text,
            n_surrogates=parsed_args.surrogates,
            calibrated_controls=parsed_args.calibrated_controls,
        )
        ws.print_oracle(res)
        return res
    return None


def cli_dispatch(
    parsed_args: argparse.Namespace,
    ws: "TerminalWorkstation",
    parser: Optional[argparse.ArgumentParser] = None,
    cli_argv: Optional[Sequence[str]] = None,
):
    tui_mode = getattr(parsed_args, "tui", None)
    if parsed_args.subcommand is not None and tui_mode is True:
        sys.stderr.write("[!] Warning: --tui ignored for direct CLI subcommand. Executing headless.\n")
    if getattr(parsed_args, "json", False) and tui_mode is True:
        sys.stderr.write("[!] Warning: --tui ignored when --json is specified. Executing headless.\n")

    if parsed_args.subcommand in _CRYPTANALYSIS_COMMANDS:
        from agents.experiment_journal import record_experiment_run, sanitize_command

        target, params = _cli_target_and_params(parsed_args)
        if cli_argv is not None:
            argv = ["trithemius.py", *[str(a) for a in cli_argv]]
        else:
            argv = sys.argv if sys.argv else ["trithemius.py", str(parsed_args.subcommand)]
        with record_experiment_run(
            entry_point="cli",
            method=parsed_args.subcommand,
            command=sanitize_command(argv),
            parameters=params,
            target=target,
            enabled=not getattr(parsed_args, "no_log", False),
        ) as recorder:
            res = _dispatch_cli_subcommand(parsed_args, ws, parser=parser)
            recorder.finalize_from_result(res)
        return None

    return _dispatch_cli_subcommand(parsed_args, ws, parser=parser)


def main(args=None):
    parser = build_parser()
    parsed_args = parser.parse_args(args)

    from workstation.settings import Settings, set_current
    from workstation.core.workstation import TerminalWorkstation

    eff_settings = Settings.from_env_and_args(
        low_spec=getattr(parsed_args, "low_spec", None),
        use_metal=False if getattr(parsed_args, "no_metal", False) else None,
        use_ane=False if getattr(parsed_args, "no_ane", False) else None,
    )
    set_current(eff_settings)

    renderer = JsonRenderer() if getattr(parsed_args, "json", False) else None
    ws = TerminalWorkstation(
        low_spec=eff_settings.low_spec,
        renderer=renderer,
    )
    return cli_dispatch(parsed_args, ws, parser=parser, cli_argv=args)


if __name__ == "__main__":
    main()
