"""
Command-Line Interface argument parser and dispatcher for Trithemius.
"""

import os
import sys
import argparse
from typing import Optional, List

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
    p_tot = subparsers.add_parser("totient-stream", help="Liber Primus Prime Totient Stream Cipher (phi(p) = p - 1)")
    p_tot.add_argument("mode", choices=["enc", "dec", "encode", "decode"], help="Cipher mode")
    p_tot.add_argument("text", type=str, help="Plaintext, ciphertext, filepath, or corpus page number")
    p_tot.add_argument("--offset", type=_non_negative_int, default=0, help="Prime sequence offset (default: 0)")
    p_tot.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause (skip index 56)")
    p_tot.add_argument("--skip-indices", type=_validate_skip_indices, default=None, help="Comma-separated explicit skip indices")

    # totient subcommand (alias for totient-stream)
    p_tot2 = subparsers.add_parser("totient", help="Liber Primus Prime Totient Stream Cipher (phi(p) = p - 1)")
    p_tot2.add_argument("mode", choices=["enc", "dec", "encode", "decode"], help="Cipher mode")
    p_tot2.add_argument("text", type=str, help="Plaintext, ciphertext, filepath, or corpus page number")
    p_tot2.add_argument("--offset", type=_non_negative_int, default=0, help="Prime sequence offset (default: 0)")
    p_tot2.add_argument("--f-skip", action="store_true", help="Enable cleartext Fehu keystream pause (skip index 56)")
    p_tot2.add_argument("--skip-indices", type=_validate_skip_indices, default=None, help="Comma-separated explicit skip indices")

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
    p_crk.add_argument("--crib-limit", type=_non_negative_int, default=None, help="Cap the number of crib words dragged across the ciphertext in Stage 7 (0 skips Stage 7; lower = faster triage)")
    p_crk.add_argument("--top-k", type=_positive_int, default=5, help="Number of highest-scoring candidate decryptions to validate and display (default: 5)")
    p_crk.add_argument("--seed", type=int, default=None, help="Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo surrogate tests")
    p_crk.add_argument("--no-metal", action="store_true", help="Force CPU execution instead of Apple Silicon Metal GPU shaders")
    p_crk.add_argument("--no-ane", action="store_true", help="Skip Apple Neural Engine (CoreML) semantic reranking; use pure statistical rune scoring")
    p_crk.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Format CLI output as machine-readable JSON")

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

    return parser


def cli_dispatch(parsed_args: argparse.Namespace, ws: "TerminalWorkstation", parser: Optional[argparse.ArgumentParser] = None):
    tui_mode = getattr(parsed_args, "tui", None)
    if parsed_args.subcommand is not None and tui_mode is True:
        sys.stderr.write("[!] Warning: --tui ignored for direct CLI subcommand. Executing headless.\n")
    if getattr(parsed_args, "json", False) and tui_mode is True:
        sys.stderr.write("[!] Warning: --tui ignored when --json is specified. Executing headless.\n")

    if parsed_args.subcommand is None:
        if getattr(parsed_args, "json", False):
            ws.ui.print_json({"status": "ready"})
            return 0
        # Launch interactive REPL / TUI
        ws.repl(ui_mode=tui_mode)
    elif parsed_args.subcommand == "help":
        ws.print_help(parsed_args.command)
    elif parsed_args.subcommand == "bench":
        ws.run_bench(
            profile=parsed_args.profile,
            compare=parsed_args.compare,
            save_baseline=parsed_args.save_baseline,
        )
    elif parsed_args.subcommand == "gematria":
        res = ws.run_gematria(parsed_args.text)
        ws.print_gematria(res)
    elif parsed_args.subcommand == "atbash":
        res = ws.run_atbash(parsed_args.text, shift=parsed_args.shift)
        ws.print_atbash(res)
    elif parsed_args.subcommand == "vigenere":
        skips = _parse_skip_indices(parsed_args.skip_indices, parser=parser)
        res = ws.run_vigenere(
            parsed_args.mode, parsed_args.text, parsed_args.key,
            f_skip=parsed_args.f_skip, skip_indices=skips
        )
        ws.print_vigenere(res)
    elif parsed_args.subcommand in ("totient-stream", "totient"):
        skips = _parse_skip_indices(parsed_args.skip_indices, parser=parser)
        res = ws.run_totient_stream(
            parsed_args.mode, parsed_args.text,
            offset=parsed_args.offset,
            f_skip=parsed_args.f_skip,
            skip_indices=skips
        )
        ws.print_totient_stream(res)
    elif parsed_args.subcommand == "solve":
        res = ws.run_solve(parsed_args.target)
        ws.print_solve(res)
    elif parsed_args.subcommand == "crack":
        res = ws.run_crack(
            parsed_args.text,
            deep=parsed_args.deep,
            compound=parsed_args.compound,
            randomize=parsed_args.randomize,
            include_rotations=parsed_args.rotations,
            f_skip=parsed_args.f_skip,
            extended_dict=parsed_args.extended_dict,
            force_retest_cribs=parsed_args.force_retest_cribs,
            aligned_cribs=not parsed_args.unaligned_cribs,
            crib_limit=parsed_args.crib_limit,
            top_k=parsed_args.top_k,
            seed=parsed_args.seed,
            use_metal=not parsed_args.no_metal,
            use_ane=not parsed_args.no_ane,
        )
        ws.print_crack(res)
    elif parsed_args.subcommand == "triage":
        res = ws.run_triage(parsed_args.text)
        ws.print_triage(res)
    elif parsed_args.subcommand == "period":
        res = ws.run_period(parsed_args.text, max_period=parsed_args.max_period)
        ws.print_period(res)
    elif parsed_args.subcommand == "crib":
        res = ws.run_crib(parsed_args.text, parsed_args.crib)
        ws.print_crib(res)
    elif parsed_args.subcommand == "opsec":
        res = ws.run_opsec(parsed_args.target)
        ws.print_opsec(res)
    elif parsed_args.subcommand == "layout":
        ws.run_layout(parsed_args.target)
    elif parsed_args.subcommand == "organize":
        ws.run_organize()
    elif parsed_args.subcommand == "page":
        ws.run_page(parsed_args.page_num)
    elif parsed_args.subcommand == "status":
        ws.run_status()
    elif parsed_args.subcommand == "running-key":
        page_val = parsed_args.page or parsed_args.pos_page
        text_val = parsed_args.text or parsed_args.pos_text
        if not page_val or not text_val:
            parser.error("running-key requires --page and --text (or positional arguments: page text)")
        res = ws.run_running_key(
            page_target=page_val,
            text_path=text_val,
            mode=parsed_args.mode,
            f_skip=parsed_args.f_skip,
            offset=parsed_args.offset,
        )
        ws.print_running_key(res)
    elif parsed_args.subcommand == "running-key-scan":
        page_val = parsed_args.page or parsed_args.pos_page
        if not page_val:
            parser.error("running-key-scan requires --page (or positional page argument)")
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
        low = ws.run_profile(parsed_args.mode)
        if getattr(parsed_args, "json", False):
            ws.ui.print_json({"low_spec": ws.low_spec})
    elif parsed_args.subcommand in ("explain", "trace"):
        steps = ws.run_explain()
        if getattr(parsed_args, "json", False):
            ws.ui.print_json({"calc_steps": steps})
        else:
            ws.print_explain(steps)


def main(args=None):
    parser = build_parser()
    parsed_args = parser.parse_args(args)

    from workstation.core.workstation import TerminalWorkstation
    renderer = JsonRenderer() if getattr(parsed_args, "json", False) else None
    ws = TerminalWorkstation(
        low_spec=parsed_args.low_spec,
        renderer=renderer,
    )
    return cli_dispatch(parsed_args, ws, parser=parser)


if __name__ == "__main__":
    main()
