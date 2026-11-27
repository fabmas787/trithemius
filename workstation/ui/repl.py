"""
Interactive REPL loop for Trithemius Workstation.
"""

import os
import sys
import shlex
from typing import List, Optional

import config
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
                try:
                    import textual
                    launch_tui = True
                except ImportError:
                    launch_tui = False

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
    crib_limit = None
    top_k = 5
    seed = None
    use_metal = True
    use_ane = True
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
            elif has_inline:
                return None, f"--{norm_flag} does not take a value"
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
            else:
                return None, f"unknown option '--{norm_flag}'"
        else:
            clean_args.append(a)
    if not clean_args:
        return None, "missing target ciphertext, filepath, or page number"
    return {
        "target": " ".join(clean_args),
        "deep": deep,
        "compound": compound,
        "randomize": randomize,
        "include_rotations": rotations,
        "f_skip": f_skip,
        "extended_dict": extended_dict,
        "force_retest_cribs": force_retest_cribs,
        "aligned_cribs": aligned_cribs,
        "crib_limit": crib_limit,
        "top_k": top_k,
        "seed": seed,
        "use_metal": use_metal,
        "use_ane": use_ane,
    }, None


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
    return None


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
            profile = "--profile" in args
            compare = None
            save_baseline = None
            for i, a in enumerate(args):
                if a == "--compare" and i + 1 < len(args):
                    compare = args[i + 1]
                if a == "--save-baseline" and i + 1 < len(args):
                    save_baseline = args[i + 1]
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
                res = self.run_gematria(" ".join(args))
                self.print_gematria(res)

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
                res = self.run_atbash(target, shift=shift)
                self.print_atbash(res)

        elif cmd == "/vigenere":
            usage = "Usage: /vigenere <enc|dec> <text> <key> [--f-skip] [--skip-indices ...]\n"
            if len(args) < 3:
                print(usage)
                return None
            else:
                mode = args[0]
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
                res = self.run_vigenere(mode, text, key, f_skip=f_skip, skip_indices=skips)
                self.print_vigenere(res)

        elif cmd in ("/totient-stream", "/totient"):
            usage = "Usage: /totient-stream <enc|dec> <text_or_page> [--offset N] [--f-skip] [--skip-indices ...]\n"
            if len(args) < 2:
                print(usage)
                return None
            else:
                mode = args[0]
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
                res = self.run_totient_stream(mode, target, offset=offset, f_skip=f_skip, skip_indices=skips)
                self.print_totient_stream(res)

        elif cmd == "/solve":
            target = args[0] if args else "all"
            res = self.run_solve(target)
            self.print_solve(res)

        elif cmd == "/crack":
            usage = "Usage: /crack <text_or_page> [--deep] [--compound] [--randomize] [--rotations] [--f-skip] [--extended-dict] [--force-retest-cribs] [--unaligned-cribs] [--crib-limit N] [--top-k N] [--seed N] [--no-metal] [--no-ane]\n"
            if not args:
                print(usage)
                return None
            else:
                parsed, parse_err = _parse_crack_args(args)
                if parse_err:
                    print(f"[!] {parse_err}\n{usage}")
                    return None
                res = self.run_crack(
                    parsed["target"],
                    deep=parsed["deep"],
                    compound=parsed["compound"],
                    randomize=parsed["randomize"],
                    include_rotations=parsed["include_rotations"],
                    f_skip=parsed["f_skip"],
                    extended_dict=parsed["extended_dict"],
                    force_retest_cribs=parsed["force_retest_cribs"],
                    aligned_cribs=parsed["aligned_cribs"],
                    crib_limit=parsed["crib_limit"],
                    top_k=parsed["top_k"],
                    seed=parsed["seed"],
                    use_metal=parsed["use_metal"],
                    use_ane=parsed["use_ane"],
                    progress_callback=progress_callback,
                    cancel_event=cancel_event,
                )
                self.print_crack(res)
                return res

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
                res = self.run_triage(" ".join(args))
                self.print_triage(res)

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
            res = self.run_period(target, max_period=max_p)
            self.print_period(res)

        elif cmd == "/crib":
            if len(args) < 2:
                print("Usage: /crib <text_or_page> <crib_word>\n")
                return None
            else:
                res = self.run_crib(args[0], args[1])
                self.print_crib(res)

        elif cmd == "/opsec":
            if not args:
                print("Usage: /opsec <text_or_filepath>")
                return None
            else:
                res = self.run_opsec(" ".join(args))
                self.print_opsec(res)

        elif cmd == "/layout":
            target = args[0] if args else "all"
            self.run_layout(target)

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
            res = self.run_running_key(page, text_file, mode=mode, f_skip=f_skip, offset=offset)
            self.print_running_key(res)

        elif cmd == "/running-key-scan":
            usage = "Usage: /running-key-scan <page> [--ref-dir DIR] [--step N] [--top-k N] [--force] [--f-skip]\n"
            if not args:
                print(usage)
                return None
            parsed, parse_err = _parse_running_key_scan_args(args)
            if parse_err:
                print(f"[!] {parse_err}\n{usage}")
                return None
            res = self.run_running_key_scan(
                parsed["page"],
                ref_dir=parsed["ref_dir"],
                step=parsed["step"],
                top_k=parsed["top_k"],
                force=parsed["force"],
                f_skip=parsed["f_skip"],
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )
            self.print_running_key_scan(res)
            return res

        elif cmd in ("/key-sweep", "/keysweep"):
            usage = "Usage: /key-sweep <page_or_file> [--wordlist FILE] [--mode sub|add|beaufort] [--period N] [--f-skip] [--rotations] [--variants] [--top-k N] [--force] [--no-metal]\n"
            if not args:
                print(usage)
                return None
            parsed, parse_err = _parse_key_sweep_args(args)
            if parse_err:
                print(f"[!] {parse_err}\n{usage}")
                return None
            res = self.run_key_sweep(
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
            )
            self.print_key_sweep(res)
            return res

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
            if not args:
                prof = "LOW-SPEC" if self.low_spec else "STANDARD"
                print(f"[*] Current Profile: {prof}")
                print("Usage: /profile <standard|low-spec>")
            else:
                choice = args[0].lower()
                if choice in ("low", "low-spec", "lowspec"):
                    self.low_spec = True
                    config.LOW_SPEC_MODE = True
                    print("[+] Hardware Profile: LOW-SPEC enabled (reduced memory footprint).\n")
                elif choice in ("standard", "std", "high"):
                    self.low_spec = False
                    config.LOW_SPEC_MODE = False
                    print("[+] Hardware Profile: STANDARD enabled.\n")
                else:
                    print("[!] Valid options: /profile standard | /profile low-spec")

        else:
            print(f"[!] Unknown command '{cmd}'. Type '/help' for command list.")
    else:
        print("[!] Commands must start with '/'. Type '/help' for available commands.")

