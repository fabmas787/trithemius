"""
Interactive REPL loop for Trithemius Workstation.
"""

import importlib.util
import math
import os
import sys
import shlex
from typing import Any, Dict, List, Optional

from workstation.core.workstation import CORPUS_DIR

def run_repl(self, ui_mode: Optional[bool] = None):
        # Determine whether to launch Textual TUI
        launch_tui = False
        if ui_mode is True:
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                sys.stderr.write("[!] Warning: --tui requires an interactive TTY. Falling back to text REPL.\n")
            else:
                launch_tui = True
        elif ui_mode is False:
            launch_tui = False
        else:
            # Auto-detect: interactive TTY and not a dumb terminal
            is_tty = sys.stdin.isatty() and sys.stdout.isatty()
            not_dumb = os.environ.get("TERM", "").lower() != "dumb"
            if is_tty and not_dumb:
                launch_tui = importlib.util.find_spec("textual") is not None

        if launch_tui:
            try:
                from workstation.ui.tui_dashboard import TrithemiusApp
                app = TrithemiusApp(workstation=self)
                return app.run()
            except ImportError as e:
                sys.stderr.write(f"[!] Warning: Textual TUI failed to load ({e}). Falling back to text REPL.\n")

        files_count = len(os.listdir(CORPUS_DIR)) if os.path.exists(CORPUS_DIR) else 0

        print("=" * 78)
        print("TRITHEMIUS — LIBER PRIMUS CRYPTANALYTIC WORKSTATION [TERMINAL CORE]")
        print(f"Corpus: {files_count} files | Profile: {'LOW-SPEC' if self.low_spec else 'STANDARD'}")
        print("=" * 78)
        print("Tip: Type '/help' for full command manual or '/help <cmd>' for focused guide.\n")

        try:
            import readline
            from workstation.commands import COMMAND_REGISTRY
            def _completer(text, state):
                options = [f"/{c}" for c in COMMAND_REGISTRY.keys() if f"/{c}".startswith(text)]
                if state < len(options):
                    return options[state]
                return None
            readline.set_completer(_completer)
            readline.parse_and_bind("tab: complete")
        except Exception:
            pass

        while True:
            try:
                raw = input("trithemius> ").strip()
            except (KeyboardInterrupt, EOFError):
                print("\n[*] Exiting Trithemius Terminal Workstation.")
                break

            if not raw:
                continue

            if raw.lower() in ("/exit", "/quit", "exit", "quit"):
                print("[*] Workstation session terminated.")
                break

            if raw.lower() in ("/clear", "clear"):
                os.system("clear" if os.name != "nt" else "cls")
                continue

            dispatch_repl_command(self, raw)


def _parse_int_option(
    args: List[str],
    i: int,
    norm_flag: str,
    has_inline: bool,
    inline_val: str,
    *,
    min_val: Optional[int] = None,
    desc: str = "an integer",
) -> tuple[Optional[int], int, Optional[str]]:
    """Parse an integer option token (inline =VAL or next arg), validating bounds cleanly."""
    if has_inline:
        raw_val = inline_val
    elif i < len(args):
        raw_val = args[i]
        i += 1
    else:
        return None, i, f"--{norm_flag} requires {desc} value"
    try:
        ivalue = int(raw_val)
    except ValueError:
        return None, i, f"--{norm_flag} expects {desc}, got {raw_val!r}"
    if min_val is not None and ivalue < min_val:
        return None, i, f"--{norm_flag} expects {desc} (>= {min_val}), got {raw_val!r}"
    return ivalue, i, None


def _parse_float_option(
    args: List[str],
    i: int,
    norm_flag: str,
    has_inline: bool,
    inline_val: str,
    *,
    min_val: Optional[float] = None,
    exclusive_min: bool = False,
    desc: str = "a number",
) -> tuple[Optional[float], int, Optional[str]]:
    """Parse a finite float option token (inline =VAL or next arg), validating bounds cleanly."""
    if has_inline:
        raw_val = inline_val
    elif i < len(args):
        raw_val = args[i]
        i += 1
    else:
        return None, i, f"--{norm_flag} requires {desc} value"
    try:
        fvalue = float(raw_val)
    except ValueError:
        return None, i, f"--{norm_flag} expects {desc}, got {raw_val!r}"
    if not math.isfinite(fvalue):
        return None, i, f"--{norm_flag} expects {desc}, got {raw_val!r}"
    if min_val is not None:
        if exclusive_min and fvalue <= min_val:
            return None, i, f"--{norm_flag} expects {desc} (> {min_val}), got {raw_val!r}"
        if not exclusive_min and fvalue < min_val:
            return None, i, f"--{norm_flag} expects {desc} (>= {min_val}), got {raw_val!r}"
    return fvalue, i, None


def _parse_value_option(
    args: List[str],
    i: int,
    norm_flag: str,
    has_inline: bool,
    inline_val: str,
) -> tuple[Optional[str], int, Optional[str]]:
    if has_inline:
        raw_val = inline_val
    elif i < len(args):
        raw_val = args[i]
        i += 1
    else:
        return None, i, f"--{norm_flag} requires a value"
    if not raw_val:
        return None, i, f"--{norm_flag} requires a non-empty value"
    return raw_val, i, None


def _parse_skip_csv(raw_val: str) -> tuple[Optional[set], Optional[str]]:
    tokens = [tok.strip() for tok in raw_val.split(",")]
    if not tokens or any(tok == "" for tok in tokens):
        return None, f"invalid --skip-indices value: {raw_val!r} (expected comma-separated integers)"
    parsed = set()
    for tok in tokens:
        try:
            parsed.add(int(tok))
        except ValueError:
            return None, f"invalid integer {tok!r} in --skip-indices"
    return parsed, None


def _parse_crack_args(args: List[str]) -> tuple[Optional[dict], Optional[str]]:
    deep = False
    compound = False
    randomize = False
    rotations = False
    f_skip = False
    extended_dict = False
    force_retest_cribs = False
    aligned_cribs = True
    anti_repeat = False
    hill_dim = 0
    sbox = False
    route_2d = False
    crib_limit = None
    top_k = 5
    seed = None
    use_metal = True
    use_ane = True
    zlead = False
    mc_mode = "besag_clifford"
    use_glm = False
    use_donation_fdr = False
    auto = False
    timeout = None
    interrupter_mode = None
    algebraic = False
    rsa_audit = False
    ecc_stream = False
    max_degree = None
    max_monomials = None
    max_steps = None
    ecc_prime = None
    ecc_curve_raw = None
    clean_args: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("-"):
            norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
            if norm_flag in ("crib-limit", "criblimit"):
                crib_limit, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=0, desc="a non-negative integer"
                )
                if err:
                    return None, err
            elif norm_flag in ("top-k", "topk", "k", "limit"):
                top_k, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag == "seed":
                seed, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=None, desc="an integer"
                )
                if err:
                    return None, err
            elif norm_flag in ("hill-dim", "hilldim"):
                hill_dim, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=0, desc="a non-negative integer"
                )
                if err:
                    return None, err
            elif norm_flag == "timeout":
                timeout, i, err = _parse_float_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=0.0, exclusive_min=True, desc="a positive number"
                )
                if err:
                    return None, err
            elif norm_flag in ("interrupter-mode",):
                interrupter_mode, i, err = _parse_value_option(args, i, norm_flag, has_inline, inline_val)
                if err:
                    return None, err
            elif norm_flag in ("max-degree",):
                max_degree, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag in ("max-monomials",):
                max_monomials, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag in ("max-steps",):
                max_steps, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag in ("ecc-prime",):
                ecc_prime, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=3, desc="an odd prime > 2"
                )
                if err:
                    return None, err
            elif norm_flag in ("ecc-curve",):
                ecc_curve_raw, i, err = _parse_value_option(args, i, norm_flag, has_inline, inline_val)
                if err:
                    return None, err
            elif has_inline:
                return None, f"--{norm_flag} does not take a value"
            elif norm_flag in ("algebraic",):
                algebraic = True
            elif norm_flag in ("rsa-audit",):
                rsa_audit = True
            elif norm_flag in ("ecc-stream",):
                ecc_stream = True
            elif norm_flag in ("anti-repeat", "antirepeat"):
                anti_repeat = True
            elif norm_flag in ("sbox",):
                sbox = True
            elif norm_flag in ("route-2d", "route2d"):
                route_2d = True
            elif norm_flag in ("deep", "d"):
                deep = True
            elif norm_flag in ("compound", "comp", "c"):
                compound = True
            elif norm_flag in ("randomize", "random", "rand", "rnd", "r"):
                randomize = True
            elif norm_flag in ("rotations", "rotation", "rot", "rots"):
                rotations = True
            elif norm_flag in ("f-skip", "fskip"):
                f_skip = True
            elif norm_flag in ("extended-dict", "ext-dict"):
                extended_dict = True
            elif norm_flag in ("force-retest-cribs", "force-cribs"):
                force_retest_cribs = True
            elif norm_flag in ("unaligned-cribs",):
                aligned_cribs = False
            elif norm_flag in ("no-metal", "nometal"):
                use_metal = False
            elif norm_flag in ("no-ane", "noane"):
                use_ane = False
            elif norm_flag in ("metal", "gpu"):
                use_metal = True
            elif norm_flag in ("ane",):
                use_ane = True
            elif norm_flag in ("zlead", "z-lead"):
                zlead = True
            elif norm_flag in ("betting-mc",):
                mc_mode = "betting"
            elif norm_flag in ("glm",):
                use_glm = True
            elif norm_flag in ("fdr",):
                use_donation_fdr = True
            elif norm_flag == "auto":
                auto = True
            else:
                return None, f"unknown option '--{norm_flag}'"
        else:
            clean_args.append(a)
    if not clean_args:
        return None, "missing target ciphertext, filepath, or page number"
    result = {
        "target": " ".join(clean_args),
        "deep": deep,
        "compound": compound,
        "randomize": randomize,
        "include_rotations": rotations,
        "f_skip": f_skip,
        "extended_dict": extended_dict,
        "force_retest_cribs": force_retest_cribs,
        "aligned_cribs": aligned_cribs,
        "anti_repeat": anti_repeat,
        "hill_dim": hill_dim,
        "sbox": sbox,
        "route_2d": route_2d,
        "crib_limit": crib_limit,
        "top_k": top_k,
        "seed": seed,
        "use_metal": use_metal,
        "use_ane": use_ane,
        "zlead": zlead,
        "mc_mode": mc_mode,
        "use_glm": use_glm,
        "use_donation_fdr": use_donation_fdr,
        "auto": auto,
        "timeout": timeout,
        "interrupter_mode": interrupter_mode,
        "algebraic": algebraic,
        "rsa_audit": rsa_audit,
        "ecc_stream": ecc_stream,
        "max_degree": max_degree,
        "max_monomials": max_monomials,
        "max_steps": max_steps,
        "ecc_prime": ecc_prime,
        "ecc_curve": ecc_curve_raw,
    }
    from workstation.commands import (
        parse_ecc_curve_spec,
        validate_crack_auto_conflicts,
        validate_crack_p3_options,
    )

    conflict_err = validate_crack_auto_conflicts(auto, result) or validate_crack_p3_options(result)
    if conflict_err:
        return None, conflict_err
    result["max_degree"] = max_degree if max_degree is not None else 2
    result["max_monomials"] = max_monomials if max_monomials is not None else 256
    result["ecc_prime"] = ecc_prime if ecc_prime is not None else 3301
    result["ecc_curve"] = parse_ecc_curve_spec(ecc_curve_raw) if ecc_curve_raw is not None else None
    return result, None


def _parse_running_key_scan_args(args: List[str]) -> tuple[Optional[dict], Optional[str]]:
    if not args:
        return None, "missing target page number"
    ref_dir = None
    step = 1
    top_k = 5
    force = False
    f_skip = False
    pos_page = None
    flag_page = None
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("-"):
            norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
            if norm_flag == "ref-dir":
                ref_dir, i, err = _parse_value_option(args, i, norm_flag, has_inline, inline_val)
                if err:
                    return None, err
            elif norm_flag in ("page", "p"):
                flag_page, i, err = _parse_value_option(args, i, norm_flag, has_inline, inline_val)
                if err:
                    return None, err
            elif norm_flag in ("step", "s"):
                step, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag in ("top-k", "topk", "k", "limit", "l"):
                top_k, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif has_inline:
                return None, f"--{norm_flag} does not take a value"
            elif norm_flag == "force":
                force = True
            elif norm_flag in ("f-skip", "fskip"):
                f_skip = True
            else:
                return None, f"unknown option '--{norm_flag}'"
        elif pos_page is None:
            pos_page = a
        else:
            return None, f"unexpected positional argument {a!r}"
    if flag_page is not None and pos_page is not None and flag_page != pos_page:
        return None, f"conflicting page arguments: {pos_page!r} and --page {flag_page!r}"
    page = flag_page or pos_page
    if not page:
        return None, "missing target page number"
    return {
        "page": page,
        "ref_dir": ref_dir,
        "step": step,
        "top_k": top_k,
        "force": force,
        "f_skip": f_skip,
    }, None


def _parse_key_sweep_args(args: List[str]) -> tuple[Optional[dict], Optional[str]]:
    if not args:
        return None, "missing target page, filepath, or runes"
    wordlist = None
    mode = "sub"
    period = None
    f_skip = False
    rotations = False
    variants = False
    top_k = 10
    force = False
    use_metal = True
    clean_args: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("-"):
            norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
            if norm_flag in ("wordlist", "keys-file"):
                wordlist, i, err = _parse_value_option(args, i, norm_flag, has_inline, inline_val)
                if err:
                    return None, err
            elif norm_flag in ("mode", "m"):
                mode_val, i, err = _parse_value_option(args, i, norm_flag, has_inline, inline_val)
                if err:
                    return None, err
                if mode_val.lower() not in ("sub", "add", "beaufort"):
                    return None, f"--mode must be sub, add, or beaufort (got {mode_val!r})"
                mode = mode_val.lower()
            elif norm_flag in ("period", "p"):
                period, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag in ("top-k", "topk", "k", "limit", "l"):
                top_k, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif has_inline:
                return None, f"--{norm_flag} does not take a value"
            elif norm_flag in ("f-skip", "fskip"):
                f_skip = True
            elif norm_flag in ("rotations", "rot"):
                rotations = True
            elif norm_flag in ("variants", "var"):
                variants = True
            elif norm_flag == "force":
                force = True
            elif norm_flag in ("no-metal", "nometal"):
                use_metal = False
            else:
                return None, f"unknown option '--{norm_flag}'"
        else:
            clean_args.append(a)
    if not clean_args:
        return None, "missing target page, filepath, or runes"
    return {
        "target": " ".join(clean_args),
        "wordlist_path": wordlist,
        "mode": mode,
        "period": period,
        "f_skip": f_skip,
        "include_rotations": rotations,
        "include_variants": variants,
        "top_k": top_k,
        "force": force,
        "use_metal": use_metal,
    }, None


def _parse_hill_args(args: List[str]) -> tuple[Optional[dict], Optional[str]]:
    if not args:
        return None, "missing input text or page"
    dim = 2
    allow_affine = True
    phase_all = False
    top_k = 5
    clean: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("-"):
            norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
            if norm_flag == "dim":
                dim, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag == "top-k":
                top_k, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag == "no-affine" and not has_inline:
                allow_affine = False
            elif norm_flag == "phase-all" and not has_inline:
                phase_all = True
            else:
                return None, f"unknown option '{a}'"
        else:
            clean.append(a)
    if not clean:
        return None, "missing input text or page"
    return {
        "text": " ".join(clean),
        "dim": dim,
        "allow_affine": allow_affine,
        "phase_all": phase_all,
        "top_k": top_k,
    }, None


def _parse_sbox_args(args: List[str]) -> tuple[Optional[dict], Optional[str]]:
    if not args:
        return None, "missing input text or page"
    top_k = 10
    clean: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("-"):
            norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
            if norm_flag == "top-k":
                top_k, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            else:
                return None, f"unknown option '{a}'"
        else:
            clean.append(a)
    if not clean:
        return None, "missing input text or page"
    return {"text": " ".join(clean), "top_k": top_k}, None


def _parse_nist_f29_args(args: List[str]) -> tuple[Optional[dict], Optional[str]]:
    if not args:
        return None, "missing input text or page"
    dim = 4
    n_perm = 200
    clean: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a.startswith("-"):
            norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
            if norm_flag == "dim":
                dim, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            elif norm_flag == "perm":
                n_perm, i, err = _parse_int_option(
                    args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                )
                if err:
                    return None, err
            else:
                return None, f"unknown option '{a}'"
        else:
            clean.append(a)
    if not clean:
        return None, "missing input text or page"
    return {"text": " ".join(clean), "dim": dim, "n_perm": n_perm}, None


def validate_solver_command(command: str) -> Optional[str]:
    """Validate syntax/flags of solver commands before switching TUI tabs. Returns None if valid."""
    try:
        parts = shlex.split(command)
    except ValueError:
        parts = command.split()
    if not parts:
        return "Empty command"
    cmd = parts[0].lower()
    args = parts[1:]
    if cmd == "/crack":
        _, err = _parse_crack_args(args)
        return err
    if cmd == "/running-key-scan":
        _, err = _parse_running_key_scan_args(args)
        return err
    if cmd in ("/key-sweep", "/keysweep"):
        _, err = _parse_key_sweep_args(args)
        return err
    if cmd == "/hill":
        _, err = _parse_hill_args(args)
        return err
    if cmd == "/sbox":
        _, err = _parse_sbox_args(args)
        return err
    if cmd == "/nist-f29":
        _, err = _parse_nist_f29_args(args)
        return err
    return None


def _run_recorded_repl(
    cmd: str,
    method: str,
    raw: str,
    run_fn,
    print_fn=None,
    *,
    target: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
):
    """Execute a validated REPL cryptanalysis command inside an experiment journal run."""
    from agents.experiment_journal import record_experiment_run

    with record_experiment_run(
        entry_point=f"repl:{cmd}",
        method=method,
        command=raw.strip(),
        parameters=parameters,
        target=target,
    ) as recorder:
        res = run_fn()
        if print_fn is not None:
            print_fn(res)
        recorder.finalize_from_result(res)
        return res


def dispatch_repl_command(
    self,
    raw: str,
    progress_callback=None,
    cancel_event=None,
):
    """Execute a single REPL command or natural-language query against the workstation."""
    # Handle slash commands
    if raw.startswith("/"):
        try:
            parts = shlex.split(raw)
        except ValueError:
            parts = raw.split()
        cmd = parts[0].lower()
        args = parts[1:]

        if cmd == "/help":
            target_cmd = args[0] if args else None
            self.print_help(target_cmd)

        elif cmd in ("/explain", "/trace"):
            steps = getattr(self, "last_calc_steps", [])
            if not steps:
                print("[!] No calculation trace available from recent operations. Run /crack first.\n")
            else:
                print("\n+--- [MATHEMATICAL CALCULATION TRACE] -------------------------------------")
                for s in steps:
                    print(f"| {s.get('stage')} ({s.get('module')}):")
                    print(f"|   Formula: {s.get('formula')}")
                    print(f"|   Result:  {s.get('result')} [{s.get('verdict')}]")
                print("+--------------------------------------------------------------------------\n")

        elif cmd in ("/clear",):
            os.system("clear" if os.name != "nt" else "cls")

        elif cmd == "/bench":
            usage = "Usage: /bench [--profile] [--compare BASELINE] [--save-baseline NAME]\n"
            profile = False
            compare = None
            save_baseline = None
            parse_err = None
            i = 0
            while i < len(args):
                a = args[i]
                i += 1
                if a.startswith("-"):
                    nf, has_in, in_val = a.lstrip("-").lower().partition("=")
                    if nf == "profile":
                        if has_in:
                            parse_err = "--profile does not take a value"
                            break
                        profile = True
                    elif nf == "compare":
                        compare, i, parse_err = _parse_value_option(args, i, nf, has_in, in_val)
                        if parse_err:
                            break
                    elif nf == "save-baseline":
                        save_baseline, i, parse_err = _parse_value_option(args, i, nf, has_in, in_val)
                        if parse_err:
                            break
                    else:
                        parse_err = f"unknown option '--{nf}'"
                        break
                else:
                    parse_err = f"unexpected argument {a!r}"
                    break
            if parse_err:
                print(f"[!] {parse_err}\n{usage}")
                return None
            self.run_bench(
                profile=profile,
                compare=compare,
                save_baseline=save_baseline,
            )

        elif cmd == "/page":
            if not args:
                print("Usage: /page <page_number>")
            else:
                self.run_page(args[0])

        elif cmd == "/gematria":
            if not args:
                print("Usage: /gematria <runes_or_latin_text>")
            else:
                target = " ".join(args)
                _run_recorded_repl(
                    cmd,
                    "gematria",
                    raw,
                    lambda: self.run_gematria(target),
                    self.print_gematria,
                    target=target,
                )

        elif cmd == "/atbash":
            usage = "Usage: /atbash <text_or_page> [--shift N]\n"
            if not args:
                print(usage)
            else:
                shift = 0
                explicit_shift = False
                clean_args = []
                parse_err = None
                i = 0
                while i < len(args):
                    a = args[i]
                    i += 1
                    if a.startswith("-"):
                        nf, has_in, in_val = a.lstrip("-").lower().partition("=")
                        if nf in ("shift", "s"):
                            shift, i, parse_err = _parse_int_option(args, i, nf, has_in, in_val, desc="an integer")
                            if parse_err:
                                break
                            explicit_shift = True
                        else:
                            parse_err = f"unknown option '--{nf}'"
                            break
                    else:
                        clean_args.append(a)
                if parse_err or not clean_args:
                    print(f"[!] {parse_err or 'missing target'}\n{usage}")
                    return None
                if not explicit_shift and len(clean_args) == 2 and clean_args[0].isdigit() and clean_args[1].isdigit():
                    shift = int(clean_args.pop())
                target = " ".join(clean_args)
                _run_recorded_repl(
                    cmd,
                    "atbash",
                    raw,
                    lambda: self.run_atbash(target, shift=shift),
                    self.print_atbash,
                    target=target,
                    parameters={"shift": shift},
                )

        elif cmd == "/vigenere":
            usage = "Usage: /vigenere <enc|dec> <text> <key> [--f-skip] [--skip-indices ...]\n"
            if len(args) < 3:
                print(usage)
                return None
            else:
                mode = args[0]
                if mode.lower() not in ("enc", "dec", "encode", "decode", "encrypt", "decrypt"):
                    print(f"[!] invalid mode {mode!r} (expected enc or dec)\n{usage}")
                    return None
                text = args[1]
                key = args[2]
                f_skip = False
                skips = None
                parse_err = None
                i = 3
                while i < len(args):
                    a = args[i]
                    i += 1
                    if a.startswith("-"):
                        nf, has_in, in_val = a.lstrip("-").lower().partition("=")
                        if nf in ("f-skip", "fskip"):
                            if has_in:
                                parse_err = f"--{nf} does not take a value"
                                break
                            f_skip = True
                        elif nf == "skip-indices":
                            raw_sk, i, parse_err = _parse_value_option(args, i, nf, has_in, in_val)
                            if parse_err:
                                break
                            skips, parse_err = _parse_skip_csv(raw_sk)
                            if parse_err:
                                break
                        else:
                            parse_err = f"unknown option '--{nf}'"
                            break
                    else:
                        parse_err = f"unexpected argument {a!r}"
                        break
                if parse_err:
                    print(f"[!] {parse_err}\n{usage}")
                    return None
                _run_recorded_repl(
                    cmd,
                    "vigenere",
                    raw,
                    lambda: self.run_vigenere(mode, text, key, f_skip=f_skip, skip_indices=skips),
                    self.print_vigenere,
                    target=text,
                    parameters={
                        "mode": mode,
                        "key": key,
                        "f_skip": f_skip,
                        "skip_indices": sorted(skips) if skips else None,
                    },
                )

        elif cmd in ("/totient-stream", "/totient"):
            usage = "Usage: /totient-stream <enc|dec> <text_or_page> [--offset N] [--f-skip] [--skip-indices ...]\n"
            if len(args) < 2:
                print(usage)
                return None
            else:
                mode = args[0]
                if mode.lower() not in ("enc", "dec", "encode", "decode", "encrypt", "decrypt"):
                    print(f"[!] invalid mode {mode!r} (expected enc or dec)\n{usage}")
                    return None
                offset = 0
                explicit_offset = False
                f_skip = False
                skips = None
                clean_args = []
                parse_err = None
                i = 1
                while i < len(args):
                    a = args[i]
                    i += 1
                    if a.startswith("-"):
                        nf, has_in, in_val = a.lstrip("-").lower().partition("=")
                        if nf in ("offset", "o"):
                            offset, i, parse_err = _parse_int_option(
                                args, i, nf, has_in, in_val, min_val=0, desc="a non-negative integer"
                            )
                            if parse_err:
                                break
                            explicit_offset = True
                        elif nf in ("f-skip", "fskip"):
                            if has_in:
                                parse_err = f"--{nf} does not take a value"
                                break
                            f_skip = True
                        elif nf == "no-f-skip":
                            if has_in:
                                parse_err = f"--{nf} does not take a value"
                                break
                            f_skip = False
                        elif nf == "skip-indices":
                            raw_sk, i, parse_err = _parse_value_option(args, i, nf, has_in, in_val)
                            if parse_err:
                                break
                            skips, parse_err = _parse_skip_csv(raw_sk)
                            if parse_err:
                                break
                        else:
                            parse_err = f"unknown option '--{nf}'"
                            break
                    else:
                        clean_args.append(a)
                if parse_err or not clean_args:
                    print(f"[!] {parse_err or 'missing target'}\n{usage}")
                    return None
                if not explicit_offset and len(clean_args) == 2 and clean_args[0].isdigit() and clean_args[1].isdigit():
                    offset = int(clean_args.pop())
                target = " ".join(clean_args)
                _run_recorded_repl(
                    cmd,
                    cmd.lstrip("/"),
                    raw,
                    lambda: self.run_totient_stream(mode, target, offset=offset, f_skip=f_skip, skip_indices=skips),
                    self.print_totient_stream,
                    target=target,
                    parameters={
                        "mode": mode,
                        "offset": offset,
                        "f_skip": f_skip,
                        "skip_indices": sorted(skips) if skips else None,
                    },
                )

        elif cmd == "/solve":
            target = args[0] if args else "all"
            _run_recorded_repl(
                cmd,
                "solve",
                raw,
                lambda: self.run_solve(target),
                self.print_solve,
                target=target,
            )

        elif cmd == "/crack":
            usage = "Usage: /crack <text_or_page> [--auto] [--timeout SEC] [--deep] [--compound] [--randomize] [--rotations] [--f-skip] [--extended-dict] [--force-retest-cribs] [--unaligned-cribs] [--crib-limit N] [--top-k N] [--seed N] [--no-metal] [--no-ane] [--zlead]\n"
            if not args:
                print(usage)
                return None
            else:
                parsed, parse_err = _parse_crack_args(args)
                if parse_err:
                    print(f"[!] {parse_err}\n{usage}")
                    return None
                def _invoke_crack():
                    crack_kwargs = dict(
                        deep=parsed["deep"],
                        compound=parsed["compound"],
                        randomize=parsed["randomize"],
                        include_rotations=parsed["include_rotations"],
                        f_skip=parsed["f_skip"],
                        extended_dict=parsed["extended_dict"],
                        force_retest_cribs=parsed["force_retest_cribs"],
                        aligned_cribs=parsed["aligned_cribs"],
                        anti_repeat=parsed["anti_repeat"],
                        hill_dim=parsed["hill_dim"],
                        sbox=parsed["sbox"],
                        route_2d=parsed["route_2d"],
                        crib_limit=parsed["crib_limit"],
                        top_k=parsed["top_k"],
                        seed=parsed["seed"],
                        use_metal=parsed["use_metal"],
                        use_ane=parsed["use_ane"],
                        zlead=parsed["zlead"],
                        mc_mode=parsed["mc_mode"],
                        use_glm=parsed["use_glm"],
                        use_donation_fdr=parsed["use_donation_fdr"],
                        interrupter_mode=parsed["interrupter_mode"],
                        algebraic=parsed["algebraic"],
                        rsa_audit=parsed["rsa_audit"],
                        ecc_stream=parsed["ecc_stream"],
                        max_degree=parsed["max_degree"],
                        max_monomials=parsed["max_monomials"],
                        max_steps=parsed["max_steps"],
                        ecc_prime=parsed["ecc_prime"],
                        ecc_curve=parsed["ecc_curve"],
                        progress_callback=progress_callback,
                        cancel_event=cancel_event,
                    )
                    if parsed["auto"] or parsed["timeout"] is not None or parsed["algebraic"] or parsed["rsa_audit"] or parsed["ecc_stream"]:
                        crack_kwargs["auto"] = parsed["auto"]
                        crack_kwargs["timeout"] = parsed["timeout"]
                    return self.run_crack(parsed["target"], **crack_kwargs)

                return _run_recorded_repl(
                    cmd,
                    "crack",
                    raw,
                    _invoke_crack,
                    self.print_crack,
                    target=parsed["target"],
                    parameters={k: v for k, v in parsed.items() if k != "target"},
                )

        elif cmd == "/crack-batch":
            print(
                "[!] /crack-batch is a CLI-only command. Run it from your shell:\n"
                "    ./venv/bin/python -m workstation.cli crack-batch [options]\n"
            )
            return None

        elif cmd in ("/hardware", "/gpu", "/metal", "/ane"):
            res = self.run_hardware()
            self.print_hardware(res)

        elif cmd in ("/ledger", "/attempts"):
            target = args[0] if args else None
            res = self.run_ledger(target)
            self.print_ledger(res)

        elif cmd == "/triage":
            if not args:
                print("Usage: /triage <text_or_page>\n")
            else:
                target = " ".join(args)
                _run_recorded_repl(
                    cmd,
                    "triage",
                    raw,
                    lambda: self.run_triage(target),
                    self.print_triage,
                    target=target,
                )

        elif cmd == "/period":
            usage = "Usage: /period <text_or_page> [max_period]\n"
            if not args or len(args) > 2:
                print(usage)
                return None
            max_p = 30
            target = args[0]
            if len(args) == 2:
                try:
                    max_p = int(args[1])
                    if max_p < 1:
                        raise ValueError
                except ValueError:
                    print(f"[!] max_period must be a positive integer (got {args[1]!r})\n{usage}")
                    return None
            _run_recorded_repl(
                cmd,
                "period",
                raw,
                lambda: self.run_period(target, max_period=max_p),
                self.print_period,
                target=target,
                parameters={"max_period": max_p},
            )

        elif cmd == "/crib":
            if len(args) < 2:
                print("Usage: /crib <text_or_page> <crib_word>\n")
                return None
            else:
                _run_recorded_repl(
                    cmd,
                    "crib",
                    raw,
                    lambda: self.run_crib(args[0], args[1]),
                    self.print_crib,
                    target=args[0],
                    parameters={"crib": args[1]},
                )

        elif cmd == "/opsec":
            if not args:
                print("Usage: /opsec <text_or_filepath>")
                return None
            else:
                target = " ".join(args)
                _run_recorded_repl(
                    cmd,
                    "opsec",
                    raw,
                    lambda: self.run_opsec(target),
                    self.print_opsec,
                    target=target,
                )

        elif cmd == "/layout":
            target = args[0] if args else "all"
            _run_recorded_repl(
                cmd,
                "layout",
                raw,
                lambda: self.run_layout(target),
                target=target,
            )

        elif cmd == "/organize":
            self.run_organize()

        elif cmd == "/running-key":
            usage = "Usage: /running-key <page> <text_file> [--mode sub|add|beaufort] [--f-skip] [--offset N]\n"
            if len(args) < 2:
                print(usage)
                return None
            page = args[0]
            text_file = args[1]
            mode = "sub"
            f_skip = False
            offset = 0
            parse_err = None
            i = 2
            while i < len(args):
                a = args[i]
                i += 1
                if a.startswith("-"):
                    nf, has_in, in_val = a.lstrip("-").lower().partition("=")
                    if nf in ("mode", "m"):
                        val, i, parse_err = _parse_value_option(args, i, nf, has_in, in_val)
                        if parse_err:
                            break
                        if val.lower() not in ("sub", "add", "beaufort"):
                            parse_err = f"--mode must be sub, add, or beaufort (got {val!r})"
                            break
                        mode = val.lower()
                    elif nf in ("offset", "o"):
                        offset, i, parse_err = _parse_int_option(
                            args, i, nf, has_in, in_val, min_val=0, desc="a non-negative integer"
                        )
                        if parse_err:
                            break
                    elif has_in:
                        parse_err = f"--{nf} does not take a value"
                        break
                    elif nf in ("f-skip", "fskip"):
                        f_skip = True
                    else:
                        parse_err = f"unknown option '--{nf}'"
                        break
                else:
                    parse_err = f"unexpected argument {a!r}"
                    break
            if parse_err:
                print(f"[!] {parse_err}\n{usage}")
                return None
            _run_recorded_repl(
                cmd,
                "running-key",
                raw,
                lambda: self.run_running_key(page, text_file, mode=mode, f_skip=f_skip, offset=offset),
                self.print_running_key,
                target=page,
                parameters={"text_file": text_file, "mode": mode, "f_skip": f_skip, "offset": offset},
            )

        elif cmd == "/running-key-scan":
            usage = "Usage: /running-key-scan <page> [--ref-dir DIR] [--step N] [--top-k N] [--force] [--f-skip]\n"
            if not args:
                print(usage)
                return None
            parsed, parse_err = _parse_running_key_scan_args(args)
            if parse_err:
                print(f"[!] {parse_err}\n{usage}")
                return None
            return _run_recorded_repl(
                cmd,
                "running-key-scan",
                raw,
                lambda: self.run_running_key_scan(
                    parsed["page"],
                    ref_dir=parsed["ref_dir"],
                    step=parsed["step"],
                    top_k=parsed["top_k"],
                    force=parsed["force"],
                    f_skip=parsed["f_skip"],
                    progress_callback=progress_callback,
                    cancel_event=cancel_event,
                ),
                self.print_running_key_scan,
                target=parsed["page"],
                parameters={k: v for k, v in parsed.items() if k != "page"},
            )

        elif cmd in ("/key-sweep", "/keysweep"):
            usage = "Usage: /key-sweep <page_or_file> [--wordlist FILE] [--mode sub|add|beaufort] [--period N] [--f-skip] [--rotations] [--variants] [--top-k N] [--force] [--no-metal]\n"
            if not args:
                print(usage)
                return None
            parsed, parse_err = _parse_key_sweep_args(args)
            if parse_err:
                print(f"[!] {parse_err}\n{usage}")
                return None
            return _run_recorded_repl(
                cmd,
                cmd.lstrip("/"),
                raw,
                lambda: self.run_key_sweep(
                    parsed["target"],
                    wordlist_path=parsed["wordlist_path"],
                    mode=parsed["mode"],
                    period=parsed["period"],
                    f_skip=parsed["f_skip"],
                    include_rotations=parsed["include_rotations"],
                    include_variants=parsed["include_variants"],
                    top_k=parsed["top_k"],
                    force=parsed["force"],
                    use_metal=parsed["use_metal"],
                ),
                self.print_key_sweep,
                target=parsed["target"],
                parameters={k: v for k, v in parsed.items() if k != "target"},
            )

        elif cmd == "/lexicon":
            usage = "Usage: /lexicon [phrases|words|extended|all] [--limit N]\n"
            action = "phrases"
            limit = 50
            pos_tokens = []
            parse_err = None
            i = 0
            while i < len(args):
                a = args[i]
                i += 1
                if a.startswith("-"):
                    nf, has_in, in_val = a.lstrip("-").lower().partition("=")
                    if nf in ("limit", "l"):
                        limit, i, parse_err = _parse_int_option(
                            args, i, nf, has_in, in_val, min_val=1, desc="a positive integer"
                        )
                        if parse_err:
                            break
                    else:
                        parse_err = f"unknown option '--{nf}'"
                        break
                else:
                    pos_tokens.append(a)
            if not parse_err and pos_tokens:
                if pos_tokens[0].lower() in ("phrases", "words", "extended", "all"):
                    action = pos_tokens[0].lower()
                    if len(pos_tokens) == 2:
                        try:
                            limit = int(pos_tokens[1])
                            if limit < 1:
                                raise ValueError
                        except ValueError:
                            parse_err = f"limit must be a positive integer (got {pos_tokens[1]!r})"
                    elif len(pos_tokens) > 2:
                        parse_err = f"unexpected argument {pos_tokens[2]!r}"
                else:
                    parse_err = f"invalid lexicon mode {pos_tokens[0]!r} (choose phrases, words, extended, or all)"
            if parse_err:
                print(f"[!] {parse_err}\n{usage}")
                return None
            res = self.run_lexicon(action=action, limit=limit)
            self.print_lexicon(res)

        elif cmd == "/status":
            self.run_status()

        elif cmd in ("/menu", "/commands"):
            self.print_command_list()

        elif cmd == "/profile":
            self.run_profile(args[0] if args else None)

        elif cmd == "/hill":
            usage = "Usage: /hill <text_or_page> [--dim N] [--no-affine] [--phase-all] [--top-k N]\n"
            parsed_hill, err = _parse_hill_args(args)
            if err:
                print(f"[!] {err}\n{usage}")
                return None
            _run_recorded_repl(
                cmd,
                "hill",
                raw,
                lambda: self.run_hill(
                    parsed_hill["text"],
                    dim=parsed_hill["dim"],
                    allow_affine=parsed_hill["allow_affine"],
                    phase_all=parsed_hill["phase_all"],
                    top_k=parsed_hill["top_k"],
                ),
                self.print_hill,
                target=parsed_hill["text"],
                parameters={k: v for k, v in parsed_hill.items() if k != "text"},
            )

        elif cmd == "/sbox":
            usage = "Usage: /sbox <text_or_page> [--top-k N]\n"
            parsed_sbox, err = _parse_sbox_args(args)
            if err:
                print(f"[!] {err}\n{usage}")
                return None
            _run_recorded_repl(
                cmd,
                "sbox",
                raw,
                lambda: self.run_sbox(parsed_sbox["text"], top_k=parsed_sbox["top_k"]),
                self.print_sbox,
                target=parsed_sbox["text"],
                parameters={"top_k": parsed_sbox["top_k"]},
            )

        elif cmd == "/stego-dct":
            usage = "Usage: /stego-dct <filepath> [--no-native] [--incompat]\n"
            if not args:
                print(usage)
                return None
            prefer_native = True
            include_incompat = False
            clean_stego = []
            for a in args:
                if a.startswith("-"):
                    nf, has_in, _ = a.lstrip("-").lower().partition("=")
                    if has_in:
                        print(f"[!] --{nf} does not take a value\n{usage}")
                        return None
                    if nf == "no-native":
                        prefer_native = False
                    elif nf == "incompat":
                        include_incompat = True
                    else:
                        print(f"[!] unknown option '{a}'\n{usage}")
                        return None
                else:
                    clean_stego.append(a)
            if not clean_stego:
                print(f"[!] missing filepath\n{usage}")
                return None
            if len(clean_stego) > 1:
                print(f"[!] unexpected argument {clean_stego[1]!r}\n{usage}")
                return None
            target_p = clean_stego[0]
            _run_recorded_repl(
                cmd,
                "stego-dct",
                raw,
                lambda: self.run_stego_dct(target_p, prefer_native=prefer_native, include_incompat=include_incompat),
                self.print_stego_dct,
                target=target_p,
                parameters={"prefer_native": prefer_native, "include_incompat": include_incompat},
            )

        elif cmd == "/nist-f29":
            usage = "Usage: /nist-f29 <text_or_page> [--dim N] [--perm N]\n"
            parsed_nist, err = _parse_nist_f29_args(args)
            if err:
                print(f"[!] {err}\n{usage}")
                return None
            _run_recorded_repl(
                cmd,
                "nist-f29",
                raw,
                lambda: self.run_nist_f29(
                    parsed_nist["text"],
                    dim=parsed_nist["dim"],
                    n_perm=parsed_nist["n_perm"],
                ),
                self.print_nist_f29,
                target=parsed_nist["text"],
                parameters={"dim": parsed_nist["dim"], "n_perm": parsed_nist["n_perm"]},
            )

        elif cmd == "/oracle":
            usage = "Usage: /oracle <text_or_page> [--surrogates N] [--calibrated-controls]\n"
            if not args:
                print(usage)
                return None
            n_surrogates = 100
            calibrated_controls = False
            clean_ora = []
            i = 0
            while i < len(args):
                a = args[i]
                i += 1
                if a.startswith("-"):
                    norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
                    if norm_flag == "surrogates":
                        n_surrogates, i, err = _parse_int_option(
                            args, i, norm_flag, has_inline, inline_val, min_val=1, desc="a positive integer"
                        )
                        if err:
                            print(f"[!] {err}\n{usage}")
                            return None
                    elif has_inline:
                        print(f"[!] --{norm_flag} does not take a value\n{usage}")
                        return None
                    elif norm_flag == "calibrated-controls":
                        calibrated_controls = True
                    else:
                        print(f"[!] unknown option '{a}'\n{usage}")
                        return None
                else:
                    clean_ora.append(a)
            if not clean_ora:
                print(usage)
                return None
            target = " ".join(clean_ora)
            _run_recorded_repl(
                cmd,
                "oracle",
                raw,
                lambda: self.run_oracle(target, n_surrogates=n_surrogates, calibrated_controls=calibrated_controls),
                self.print_oracle,
                target=target,
                parameters={"n_surrogates": n_surrogates, "calibrated_controls": calibrated_controls},
            )

        else:
            print(f"[!] Unknown command '{cmd}'. Type '/help' for command list.")
    else:
        print("[!] Commands must start with '/'. Type '/help' for available commands.")

