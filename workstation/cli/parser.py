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
    parser = argparse.ArgumentParser(description="Trithemius Liber Primus Cryptanalytic Workstation")
    parser.add_argument("--low-spec", action="store_true", default=None, help="Enable low-RAM/CPU profile")
    parser.add_argument("--json", action="store_true", help="Format CLI output as machine-readable JSON")
    parser.add_argument(
        "--tui",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable interactive Textual TUI dashboard",
    )

    subparsers = parser.add_subparsers(dest="subcommand", help="Direct CLI subcommand")

    # help subcommand
    p_hlp = subparsers.add_parser("help", help="Display command reference manual or command details")
    p_hlp.add_argument("command", nargs="?", default=None, help="Command to look up (e.g. gematria, vigenere)")

    # gematria subcommand
    p_gem = subparsers.add_parser("gematria", help="Gematria Primus prime sum, totient, and Atbash")
    p_gem.add_argument("text", type=str, help="Runes, Latin text, filepath, or corpus page number")

    # atbash subcommand
    p_atb = subparsers.add_parser("atbash", help="Modulo-29 Atbash and Caesar-shifted Atbash reflection cipher")
    p_atb.add_argument("text", type=str, help="Ciphertext, plaintext, filepath, or corpus page number")
    p_atb.add_argument("--shift", "-s", type=int, default=0, help="Caesar shift applied after Atbash in F_29 (default: 0; Koan 1 uses 3)")

    # vigenere subcommand
    p_vig = subparsers.add_parser("vigenere", help="Modulo-29 or Modulo-26 Vigenère cryptanalysis")
    p_vig.add_argument("mode", choices=["enc", "dec", "encode", "decode"], help="Cipher mode")
    p_vig.add_argument("text", type=str, help="Plaintext, ciphertext, filepath, or corpus page number")
    p_vig.add_argument("key", type=str, help="Key string or runes")
    p_vig.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause")
    p_vig.add_argument("--skip-indices", type=_validate_skip_indices, default=None, help="Comma-separated explicit skip indices")

    # totient-stream subcommand
    p_tot = subparsers.add_parser("totient-stream", aliases=["totient"], help="Liber Primus Prime Totient Stream Cipher (phi(p) = p - 1)")
    p_tot.add_argument("mode", choices=["enc", "dec", "encode", "decode"], help="Cipher mode")
    p_tot.add_argument("text", type=str, help="Plaintext, ciphertext, filepath, or corpus page number")
    p_tot.add_argument("--offset", type=_non_negative_int, default=0, help="Prime sequence offset (default: 0)")
    p_tot.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause (skip index 56)")
    p_tot.add_argument("--skip-indices", type=_validate_skip_indices, default=None, help="Comma-separated explicit skip indices")

    # solve subcommand
    p_slv = subparsers.add_parser("solve", help="Solve and verify canonical Liber Primus solved pages")
    p_slv.add_argument("target", nargs="?", default="all", help="Target page identifier (e.g. 0, welcome, koan1, 56, all)")

    # crack subcommand
    p_crk = subparsers.add_parser("crack", help="Liber Primus GF(29) Cryptanalytic Cascade Solver")
    p_crk.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page number")
    p_crk.add_argument("--deep", action="store_true", help="Enable slow exhaustive stages: 812 affine transforms, autokey, cross-page running keys, and Metal compound sweeps")
    p_crk.add_argument("--compound", action="store_true", help="Sweep all W^2 two-word compound keys (w1+w2) on Metal GPU without enabling the full --deep suite")
    p_crk.add_argument("--randomize", "--random", dest="randomize", action="store_true", help="Shuffle and sample from the full corpus lexicon instead of only top-ranked curated words")
    p_crk.add_argument("--rotations", action="store_true", help="Test every cyclic phase rotation of each dictionary keyword (for mid-key / shifted alignments)")
    p_crk.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu (F) keystream pause sweeps in Vigenère and stream stages")
    p_crk.add_argument("--extended-dict", action="store_true", help="Score the 1.25M-word extended dictionary in Phases 5-6 T-table sweeps")
    p_crk.add_argument("--force-retest-cribs", action="store_true", help="Ignore prior ledger exclusions and re-test Phase 9 cribs")
    p_crk.add_argument("--unaligned-cribs", action="store_true", help="Disable word-boundary alignment in Phase 9 crib dragging")
    p_crk.add_argument("--anti-repeat", action="store_true", help="Enable skip-aware anti-repeat beam and FST sweeps")
    p_crk.add_argument("--hill-dim", type=_non_negative_int, default=0, help="Enable ciphertext-only Hill/Affine Hill F_29 sweep for dim d in {2,3,4}")
    p_crk.add_argument("--sbox", action="store_true", help="Enable disjoint non-linear F_29 S-Box sweep (31,668 maps)")
    p_crk.add_argument("--route-2d", action="store_true", help="Enable 2D and Largo split route transposition sweeps")
    p_crk.add_argument("--crib-limit", type=_non_negative_int, default=None, help="Cap the number of crib words dragged across the ciphertext in Stage 7 (0 skips Stage 7; lower = faster triage)")
    p_crk.add_argument("--top-k", type=_positive_int, default=5, help="Number of highest-scoring candidate decryptions to validate and display (default: 5)")
    p_crk.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo surrogate tests")
    p_crk.add_argument("--no-metal", action="store_true", help="Force CPU execution instead of Apple Silicon Metal GPU shaders")
    p_crk.add_argument("--no-ane", action="store_true", help="Skip Apple Neural Engine (CoreML) semantic reranking; use pure statistical rune scoring")
    p_crk.add_argument("--zlead", "--z-lead", dest="zlead", action="store_true", help="Sort leaderboard by Z-score descending (highest first)")
    p_crk.add_argument("--betting-mc", action="store_true", help="Use binomial-mixture betting sequential Monte Carlo for early stopping")
    p_crk.add_argument("--glm", action="store_true", help="Score shortlist candidates with 4-gram GLM Z_29 language model")
    p_crk.add_argument("--fdr", action="store_true", help="Apply Donation e-LOND sequential FDR gating on significance")
    p_crk.add_argument("--auto", action="store_true", help="Adaptively select and escalate solver tiers (0-3) from triage signals")
    p_crk.add_argument(
        "--interrupter-mode",
        type=str,
        choices=["none", "plaintext-pause", "ciphertext-passthrough"],
        default=None,
        help="Explicit Fehu trigger domain: none, plaintext-pause, or ciphertext-passthrough",
    )
    p_crk.add_argument("--algebraic", action="store_true", help="Opt-in bounded Macaulay/XL algebraic solver over GF(29)")
    p_crk.add_argument("--rsa-audit", action="store_true", help="Opt-in bounded RSA/OpenPGP audit (Wiener, Fermat, Pollard, Batch GCD)")
    p_crk.add_argument("--ecc-stream", action="store_true", help="Opt-in bounded E(F_p) coordinate keystream sweep")
    p_crk.add_argument("--max-degree", type=_positive_int, default=None, help="Macaulay degree cap for --algebraic (default: 2, max: 4)")
    p_crk.add_argument("--max-monomials", type=_positive_int, default=None, help="Macaulay monomial cap for --algebraic (default: 256, max: 1024)")
    p_crk.add_argument("--max-steps", type=_positive_int, default=None, help="Iteration cap for --rsa-audit (max: 500000) or --ecc-stream (max: 100000)")
    p_crk.add_argument("--ecc-prime", type=_positive_int, default=None, help="Prime modulus for --ecc-stream (default: 3301, <= 64 bits)")
    p_crk.add_argument("--ecc-curve", type=str, default=None, help="Specific curve coefficients a,b for --ecc-stream")
    p_crk.add_argument("--timeout", type=_positive_float, default=None, help="Hard per-page wall-clock timeout in seconds (spawns isolated worker with --auto; max 60s for P3)")
    p_crk.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Format CLI output as machine-readable JSON")

    # crack-batch subcommand
    p_crkb = subparsers.add_parser("crack-batch", help="Unattended sequential batch sweep across unsolved corpus pages")
    p_crkb.add_argument("--timeout", type=_positive_float, default=180.0, help="Hard per-page wall-clock timeout in seconds (default: 180)")
    p_crkb.add_argument("--pages", type=str, default=None, help="Filter target pages (e.g. 56,57 or 10-20)")
    p_crkb.add_argument("--dry-run", action="store_true", help="Discover and plan unsolved pages without executing solvers")
    p_crkb.add_argument("--max-pages", type=_positive_int, default=None, help="Maximum number of newly executed pages in this run")
    p_crkb.add_argument("--resume", action="store_true", help="Resume the latest incomplete batch (or --batch-id)")
    p_crkb.add_argument("--batch-id", type=str, default=None, help="Explicit batch ID to create, resume, or export")
    p_crkb.add_argument("--retry-timed-out", action="store_true", help="Implies --resume and re-queues timed_out/interrupted pages")
    p_crkb.add_argument("--export-report", action="store_true", help="Re-render .json and .md reports for --batch-id without running solvers")
    p_crkb.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo tests")
    p_crkb.add_argument("--no-metal", action="store_true", help="Force CPU execution instead of Apple Silicon Metal GPU shaders")
    p_crkb.add_argument("--no-ane", action="store_true", help="Skip Apple Neural Engine (CoreML) semantic reranking")
    p_crkb.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Format CLI output as machine-readable JSON")

    # triage subcommand
    p_trg = subparsers.add_parser("triage", help="Statistical triage & cipher classification")
    p_trg.add_argument("text", type=str, help="Ciphertext, filepath, or corpus page number")

    # period subcommand
    p_prd = subparsers.add_parser("period", help="Key length consensus & periodogram comb estimation")
    p_prd.add_argument("text", type=str, help="Ciphertext, filepath, or corpus page number")
    p_prd.add_argument("max_period", nargs="?", type=_positive_int, default=30, help="Maximum period to scan (default: 30)")

    # crib subcommand
    p_crb = subparsers.add_parser("crib", help="Slide crib word for implied key analysis")
    p_crb.add_argument("text", type=str, help="Ciphertext, filepath, or corpus page number")
    p_crb.add_argument("crib", type=str, help="Crib word or runes")

    # opsec subcommand
    p_ops = subparsers.add_parser("opsec", help="Inspect PGP 7A35090F signature and Shannon entropy")
    p_ops.add_argument("target", type=str, help="Filepath or text string")

    # layout subcommand
    p_lay = subparsers.add_parser("layout", help="Layout side-channel mutual information analysis")
    p_lay.add_argument("target", nargs="?", default="all", help="Target page number, filepath, or 'calibrate' (default: all)")

    # organize subcommand
    subparsers.add_parser("organize", help="Deduplicate and classify corpus via Porta")

    # page subcommand
    p_pg = subparsers.add_parser("page", help="Inspect specific Liber Primus page from corpus")
    p_pg.add_argument("page_num", type=str, help="Page number (e.g. 56, 00, 73)")

    # bench subcommand
    p_bench = subparsers.add_parser("bench", help="Run microsecond latency benchmark and profiling")
    p_bench.add_argument("--profile", action="store_true", help="Run cProfile hotspot profiling")
    p_bench.add_argument("--save-baseline", type=str, default=None, help="Save run as tagged baseline")
    p_bench.add_argument("--compare", type=str, default=None, help="Compare results against a saved baseline")

    # status subcommand
    p_status = subparsers.add_parser("status", help="Display system telemetry and corpus health")
    p_status.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Format CLI output as machine-readable JSON")

    # running-key subcommand
    p_rk = subparsers.add_parser("running-key", help="GF(29) running-key decryption against reference text")
    p_rk.add_argument("pos_page", nargs="?", default=None, help="Ciphertext page or number (positional)")
    p_rk.add_argument("pos_text", nargs="?", default=None, help="Path to reference text file (positional)")
    p_rk.add_argument("--page", "-p", type=str, default=None, help="Ciphertext page or number")
    p_rk.add_argument("--text", "-t", type=str, default=None, help="Path to reference text file")
    p_rk.add_argument("--mode", "-m", choices=["sub", "add", "beaufort"], default="sub", help="Decryption mode (default: sub)")
    p_rk.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause")
    p_rk.add_argument("--offset", "-o", type=_non_negative_int, default=0, help="Keystream offset (default: 0)")

    # running-key-scan subcommand
    p_rks = subparsers.add_parser("running-key-scan", help="Scan canonical reference texts against target page")
    p_rks.add_argument("pos_page", nargs="?", default=None, help="Ciphertext page or number (positional)")
    p_rks.add_argument("--page", "-p", type=str, default=None, help="Ciphertext page or number")
    p_rks.add_argument("--ref-dir", type=str, default=None, help="Reference texts directory (default: corpus/reference_texts)")
    p_rks.add_argument("--step", type=_positive_int, default=1, help="Sliding window step size (default: 1)")
    p_rks.add_argument("--top-k", type=_positive_int, default=5, help="Number of top candidates to display (default: 5)")
    p_rks.add_argument("--limit", "-l", type=_positive_int, default=None, help="Alias for --top-k")
    p_rks.add_argument("--force", action="store_true", help="Bypass O(1) batch_digest dedup cache and re-scan")
    p_rks.add_argument("--f-skip", action="store_true", help="Also test cleartext Fehu (F) keystream pause mode during scan")

    # key-sweep subcommand
    p_ks = subparsers.add_parser("key-sweep", aliases=["keysweep"], help="Batch-test large key lists with Metal GPU and compressed TestedKeySet dedup")
    p_ks.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page number")
    p_ks.add_argument("--wordlist", "--keys-file", dest="wordlist", type=str, default=None, help="Path to newline-delimited key/wordlist file (default: master dictionary)")
    p_ks.add_argument("--mode", "-m", choices=["sub", "add", "beaufort"], default="sub", help="Decryption mode (default: sub)")
    p_ks.add_argument("--period", "-p", type=_positive_int, default=None, help="Fixed key period (default: top-3 consensus periods)")
    p_ks.add_argument("--f-skip", action="store_true", help="Decode top survivors with cleartext Fehu (F) keystream pause")
    p_ks.add_argument("--rotations", action="store_true", help="Expand each key with all cyclic phase rotations")
    p_ks.add_argument("--variants", action="store_true", help="Expand each key with Reversed, Atbash, and Prime-mod-29 variants")
    p_ks.add_argument("--top-k", "-k", type=_positive_int, default=10, help="Number of top candidates to display (default: 10)")
    p_ks.add_argument("--force", action="store_true", help="Bypass TestedKeySet deduplication and re-test all keys")
    p_ks.add_argument("--no-metal", action="store_true", help="Disable Apple Silicon Metal GPU batch scoring")

    # lexicon subcommand
    p_lex = subparsers.add_parser("lexicon", help="Master vocabulary and philosophical phrase inspector")
    p_lex.add_argument("action", nargs="?", choices=["phrases", "words", "extended", "all"], default="phrases", help="Action (default: phrases)")
    p_lex.add_argument("--limit", type=_positive_int, default=50, help="Maximum items to display (default: 50)")

    # hardware subcommand
    subparsers.add_parser("hardware", help="Query and benchmark Apple Silicon hardware")
    subparsers.add_parser("gpu", help="Alias for 'hardware'")
    subparsers.add_parser("metal", help="Alias for 'hardware'")
    subparsers.add_parser("ane", help="Alias for 'hardware'")

    # ledger subcommand
    p_led = subparsers.add_parser("ledger", help="Display cryptanalytic ledger")
    p_led.add_argument("target", nargs="?", default=None, help="Target page")

    # profile subcommand
    p_prf = subparsers.add_parser("profile", help="Toggle hardware profile")
    p_prf.add_argument("mode", nargs="?", default=None, choices=["standard", "low-spec"])

    # explain subcommand
    subparsers.add_parser("explain", help="Inspect mathematical calculation trace from last operation")
    subparsers.add_parser("trace", help="Alias for 'explain'")

    # hill subcommand
    p_hill = subparsers.add_parser("hill", help="Ciphertext-only projective GL_d(F_29) Hill / Affine Hill solver")
    p_hill.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page")
    p_hill.add_argument("--dim", type=_positive_int, default=2, help="Block dimension d in {2,3,4} (default: 2)")
    p_hill.add_argument("--no-affine", action="store_true", help="Restrict to linear Hill matrices (v = 0)")
    p_hill.add_argument("--phase-all", action="store_true", help="Evaluate all dim start phase offsets")
    p_hill.add_argument("--top-k", type=_positive_int, default=5, help="Top candidates to retain (default: 5)")

    # sbox subcommand
    p_sbox = subparsers.add_parser("sbox", help="Disjoint non-linear F_29 S-Box sweep (inverse, power, Mobius)")
    p_sbox.add_argument("text", type=str, help="Ciphertext runes, filepath, or corpus page")
    p_sbox.add_argument("--top-k", type=_positive_int, default=10, help="Top candidates to retain (default: 10)")

    # stego-dct subcommand
    p_stego = subparsers.add_parser("stego-dct", help="Fridrich OutGuess 0.2 JPEG DCT & text whitespace steganalysis")
    p_stego.add_argument("filepath", type=str, help="Path to JPEG or text file")
    p_stego.add_argument("--no-native", action="store_true", help="Force pure-Python SOF0 codec without libjpeg bridge")
    p_stego.add_argument("--incompat", action="store_true", help="Detect Fridrich incompatible 8x8 JPEG DCT blocks")

    # nist-f29 subcommand
    p_nf29 = subparsers.add_parser("nist-f29", help="Calibrated GF(29) matrix-rank binomial & AR(1) blue-noise FFT suite")
    p_nf29.add_argument("text", type=str, help="Runes, filepath, or corpus page")
    p_nf29.add_argument("--dim", type=_positive_int, default=4, help="Matrix block size d (default: 4)")
    p_nf29.add_argument("--perm", type=_positive_int, default=200, help="Permutation count (default: 200)")

    # oracle subcommand
    p_ora = subparsers.add_parser("oracle", help="5-register runic statistical oracle (EN/Latin/Vowel-Dropped/Greek)")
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
        res = ws.run_bench(
            profile=parsed_args.profile,
            compare=parsed_args.compare,
            save_baseline=parsed_args.save_baseline,
        )
        if getattr(parsed_args, "json", False):
            ws.ui.print_json(res)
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
        skips = _parse_skip_indices(parsed_args.skip_indices, parser=parser)
        res = ws.run_totient_stream(
            parsed_args.mode, parsed_args.text,
            offset=parsed_args.offset,
            f_skip=parsed_args.f_skip,
            skip_indices=skips
        )
        ws.print_totient_stream(res)
        return res
    elif parsed_args.subcommand == "solve":
        res = ws.run_solve(parsed_args.target)
        ws.print_solve(res)
        return res
    elif parsed_args.subcommand == "crack":
        crack_kwargs = dict(
            deep=parsed_args.deep,
            compound=parsed_args.compound,
            randomize=parsed_args.randomize,
            include_rotations=parsed_args.rotations,
            f_skip=parsed_args.f_skip,
            extended_dict=parsed_args.extended_dict,
            force_retest_cribs=parsed_args.force_retest_cribs,
            aligned_cribs=not parsed_args.unaligned_cribs,
            anti_repeat=parsed_args.anti_repeat,
            hill_dim=parsed_args.hill_dim,
            sbox=parsed_args.sbox,
            route_2d=parsed_args.route_2d,
            crib_limit=parsed_args.crib_limit,
            top_k=parsed_args.top_k,
            seed=parsed_args.seed,
            use_metal=not parsed_args.no_metal,
            use_ane=not parsed_args.no_ane,
            zlead=parsed_args.zlead,
            mc_mode="betting" if parsed_args.betting_mc else "besag_clifford",
            use_glm=parsed_args.glm,
            use_donation_fdr=parsed_args.fdr,
            interrupter_mode=parsed_args.interrupter_mode,
            algebraic=parsed_args.algebraic,
            rsa_audit=parsed_args.rsa_audit,
            ecc_stream=parsed_args.ecc_stream,
        )
        from workstation.commands import (
            parse_ecc_curve_spec,
            validate_crack_auto_conflicts,
            validate_crack_p3_options,
        )

        val_opts = dict(crack_kwargs)
        val_opts["auto"] = parsed_args.auto
        val_opts["timeout"] = parsed_args.timeout
        val_opts["max_degree"] = parsed_args.max_degree
        val_opts["max_monomials"] = parsed_args.max_monomials
        val_opts["max_steps"] = parsed_args.max_steps
        val_opts["ecc_prime"] = parsed_args.ecc_prime
        val_opts["ecc_curve"] = parsed_args.ecc_curve

        conflict_err = validate_crack_auto_conflicts(parsed_args.auto, val_opts) or validate_crack_p3_options(val_opts)
        if conflict_err:
            if parser is not None:
                parser.error(conflict_err)
            raise ValueError(conflict_err)

        crack_kwargs["max_degree"] = parsed_args.max_degree if parsed_args.max_degree is not None else 2
        crack_kwargs["max_monomials"] = parsed_args.max_monomials if parsed_args.max_monomials is not None else 256
        crack_kwargs["max_steps"] = parsed_args.max_steps
        crack_kwargs["ecc_prime"] = parsed_args.ecc_prime if parsed_args.ecc_prime is not None else 3301
        crack_kwargs["ecc_curve"] = (
            parse_ecc_curve_spec(parsed_args.ecc_curve) if parsed_args.ecc_curve is not None else None
        )
        if parsed_args.auto or parsed_args.timeout is not None or parsed_args.algebraic or parsed_args.rsa_audit or parsed_args.ecc_stream:
            crack_kwargs["auto"] = parsed_args.auto
            crack_kwargs["timeout"] = parsed_args.timeout
        res = ws.run_crack(parsed_args.text, **crack_kwargs)
        ws.print_crack(res)
        return res
    elif parsed_args.subcommand == "crack-batch":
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
            use_metal=not parsed_args.no_metal,
            use_ane=not parsed_args.no_ane,
        )
        if getattr(parsed_args, "json", False):
            JsonRenderer().print_json(res)
        return res
    elif parsed_args.subcommand == "triage":
        res = ws.run_triage(parsed_args.text)
        ws.print_triage(res)
        return res
    elif parsed_args.subcommand == "period":
        res = ws.run_period(parsed_args.text, max_period=parsed_args.max_period)
        ws.print_period(res)
        return res
    elif parsed_args.subcommand == "crib":
        res = ws.run_crib(parsed_args.text, parsed_args.crib)
        ws.print_crib(res)
        return res
    elif parsed_args.subcommand == "opsec":
        res = ws.run_opsec(parsed_args.target)
        ws.print_opsec(res)
        return res
    elif parsed_args.subcommand == "layout":
        return ws.run_layout(parsed_args.target)
    elif parsed_args.subcommand == "organize":
        res = ws.run_organize()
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
        )
        ws.print_running_key_scan(res)
        return res
    elif parsed_args.subcommand in ("key-sweep", "keysweep"):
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
            use_metal=not parsed_args.no_metal,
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
        ) as recorder:
            res = _dispatch_cli_subcommand(parsed_args, ws, parser=parser)
            recorder.finalize_from_result(res)
        return None

    return _dispatch_cli_subcommand(parsed_args, ws, parser=parser)


def main(args=None):
    parser = build_parser()
    parsed_args = parser.parse_args(args)

    from workstation.core.workstation import TerminalWorkstation
    renderer = JsonRenderer() if getattr(parsed_args, "json", False) else None
    ws = TerminalWorkstation(
        low_spec=parsed_args.low_spec,
        renderer=renderer,
    )
    return cli_dispatch(parsed_args, ws, parser=parser, cli_argv=args)


if __name__ == "__main__":
    main()
