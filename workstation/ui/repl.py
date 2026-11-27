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
            if not args:
                print("Usage: /atbash <text_or_page> [--shift N]\n")
            else:
                shift = 0
                explicit_shift = False
                clean_args = []
                i = 0
                while i < len(args):
                    if args[i] in ("--shift", "-s") and i + 1 < len(args):
                        try:
                            shift = int(args[i + 1])
                            explicit_shift = True
                        except ValueError:
                            pass
                        i += 2
                    else:
                        clean_args.append(args[i])
                        i += 1
                if not explicit_shift and len(clean_args) == 2 and clean_args[0].isdigit() and clean_args[1].isdigit():
                    shift = int(clean_args.pop())
                target = " ".join(clean_args)
                res = self.run_atbash(target, shift=shift)
                self.print_atbash(res)

        elif cmd == "/vigenere":
            if len(args) < 3:
                print("Usage: /vigenere <enc|dec> <text> <key> [--f-skip] [--skip-indices ...]\n")
            else:
                mode = args[0]
                text = args[1]
                key = args[2]
                f_skip = "--f-skip" in args
                skips = None
                for i, a in enumerate(args):
                    if a == "--skip-indices" and i + 1 < len(args):
                        skips = set()
                        for x in args[i + 1].split(","):
                            try:
                                skips.add(int(x.strip()))
                            except ValueError:
                                pass
                res = self.run_vigenere(mode, text, key, f_skip=f_skip, skip_indices=skips)
                self.print_vigenere(res)

        elif cmd in ("/totient-stream", "/totient"):
            if len(args) < 2:
                print("Usage: /totient-stream <enc|dec> <text_or_page> [--offset N] [--f-skip] [--skip-indices ...]\n")
            else:
                mode = args[0]
                offset = 0
                explicit_offset = False
                f_skip = False
                skips = None
                clean_args = []
                i = 1
                while i < len(args):
                    if args[i] in ("--offset", "-o") and i + 1 < len(args):
                        try:
                            offset = int(args[i + 1])
                            explicit_offset = True
                        except ValueError:
                            pass
                        i += 2
                    elif args[i] == "--f-skip":
                        f_skip = True
                        i += 1
                    elif args[i] == "--no-f-skip":
                        f_skip = False
                        i += 1
                    elif args[i] == "--skip-indices" and i + 1 < len(args):
                        skips = set()
                        for x in args[i + 1].split(","):
                            try:
                                skips.add(int(x.strip()))
                            except ValueError:
                                pass
                        i += 2
                    else:
                        clean_args.append(args[i])
                        i += 1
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
            usage = "Usage: /crack <text_or_page> [--deep] [--compound] [--randomize] [--rotations] [--f-skip] [--crib-limit N] [--top-k N] [--seed N] [--no-metal] [--no-ane]\n"
            if not args:
                print(usage)
            else:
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
                clean_args = []
                parse_error = None
                i = 0
                while i < len(args):
                    a = args[i]
                    i += 1
                    if a.startswith("-"):
                        norm_flag, has_inline, inline_val = a.lstrip("-").lower().partition("=")
                        if norm_flag in ("crib-limit", "criblimit", "top-k", "topk", "k", "limit"):
                            if has_inline:
                                raw_val = inline_val
                            elif i < len(args):
                                raw_val = args[i]
                                i += 1
                            else:
                                parse_error = f"--{norm_flag} requires a positive integer value"
                                break
                            try:
                                ivalue = int(raw_val)
                            except ValueError:
                                ivalue = 0
                            if ivalue <= 0:
                                parse_error = f"--{norm_flag} expects a positive integer (> 0), got {raw_val!r}"
                                break
                            if norm_flag in ("crib-limit", "criblimit"):
                                crib_limit = ivalue
                            else:
                                top_k = ivalue
                        elif norm_flag == "seed":
                            if has_inline:
                                raw_val = inline_val
                            elif i < len(args):
                                raw_val = args[i]
                                i += 1
                            else:
                                parse_error = "--seed requires an integer value"
                                break
                            try:
                                seed = int(raw_val)
                            except ValueError:
                                parse_error = f"--seed expects an integer, got {raw_val!r}"
                                break
                        elif has_inline:
                            parse_error = f"--{norm_flag} does not take a value"
                            break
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
                        clean_args.append(a)

                if parse_error:
                    print(f"[!] {parse_error}\n{usage}")
                elif not clean_args:
                    print(usage)
                else:
                    target = " ".join(clean_args)
                    res = self.run_crack(
                        target,
                        deep=deep,
                        compound=compound,
                        randomize=randomize,
                        include_rotations=rotations,
                        f_skip=f_skip,
                        extended_dict=extended_dict,
                        force_retest_cribs=force_retest_cribs,
                        aligned_cribs=aligned_cribs,
                        crib_limit=crib_limit,
                        top_k=top_k,
                        seed=seed,
                        use_metal=use_metal,
                        use_ane=use_ane,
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
            if not args:
                print("Usage: /period <text_or_page> [max_period]\n")
            else:
                max_p = 30
                target = args[0]
                if len(args) > 1 and args[1].isdigit():
                    max_p = int(args[1])
                res = self.run_period(target, max_period=max_p)
                self.print_period(res)

        elif cmd == "/crib":
            if len(args) < 2:
                print("Usage: /crib <text_or_page> <crib_word>\n")
            else:
                res = self.run_crib(args[0], args[1])
                self.print_crib(res)

        elif cmd == "/opsec":
            if not args:
                print("Usage: /opsec <text_or_filepath>")
            else:
                res = self.run_opsec(" ".join(args))
                self.print_opsec(res)

        elif cmd == "/layout":
            target = args[0] if args else "all"
            self.run_layout(target)

        elif cmd == "/organize":
            self.run_organize()

        elif cmd == "/running-key":
            if len(args) < 2:
                print("Usage: /running-key <page> <text_file> [--mode sub|add|beaufort] [--f-skip] [--offset N]\n")
            else:
                page = args[0]
                text_file = args[1]
                mode = "sub"
                f_skip = "--f-skip" in args
                offset = 0
                i = 2
                while i < len(args):
                    if args[i] in ("--mode", "-m") and i + 1 < len(args):
                        mode = args[i + 1]
                        i += 2
                    elif args[i] in ("--offset", "-o") and i + 1 < len(args):
                        try:
                            offset = int(args[i + 1])
                        except ValueError:
                            pass
                        i += 2
                    else:
                        i += 1
                res = self.run_running_key(page, text_file, mode=mode, f_skip=f_skip, offset=offset)
                self.print_running_key(res)

        elif cmd == "/running-key-scan":
            if not args:
                print("Usage: /running-key-scan <page> [--ref-dir DIR] [--step N] [--top-k N] [--force] [--f-skip]\n")
            else:
                page = args[0]
                ref_dir = None
                step = 1
                top_k = 5
                force = False
                f_skip = False
                i = 1
                while i < len(args):
                    if args[i] == "--ref-dir" and i + 1 < len(args):
                        ref_dir = args[i + 1]
                        i += 2
                    elif args[i] in ("--step", "-s") and i + 1 < len(args):
                        try:
                            step = int(args[i + 1])
                        except ValueError:
                            pass
                        i += 2
                    elif args[i] in ("--top-k", "-k", "--limit", "-l") and i + 1 < len(args):
                        try:
                            top_k = int(args[i + 1])
                        except ValueError:
                            pass
                        i += 2
                    elif args[i] == "--force":
                        force = True
                        i += 1
                    elif args[i] in ("--f-skip", "--fskip"):
                        f_skip = True
                        i += 1
                    else:
                        i += 1
                res = self.run_running_key_scan(
                    page,
                    ref_dir=ref_dir,
                    step=step,
                    top_k=top_k,
                    force=force,
                    f_skip=f_skip,
                    progress_callback=progress_callback,
                    cancel_event=cancel_event,
                )
                self.print_running_key_scan(res)
                return res

        elif cmd in ("/key-sweep", "/keysweep"):
            if not args:
                print("Usage: /key-sweep <page_or_file> [--wordlist FILE] [--mode sub|add|beaufort] [--period N] [--f-skip] [--rotations] [--top-k N] [--force] [--no-metal]\n")
            else:
                target = args[0]
                wordlist = None
                mode = "sub"
                period = None
                f_skip = False
                rotations = False
                variants = False
                top_k = 10
                force = False
                use_metal = True
                i = 1
                while i < len(args):
                    if args[i] in ("--wordlist", "--keys-file") and i + 1 < len(args):
                        wordlist = args[i + 1]
                        i += 2
                    elif args[i] in ("--mode", "-m") and i + 1 < len(args):
                        mode = args[i + 1]
                        i += 2
                    elif args[i] in ("--period", "-p") and i + 1 < len(args):
                        try:
                            period = int(args[i + 1])
                        except ValueError:
                            pass
                        i += 2
                    elif args[i] in ("--top-k", "-k", "--limit", "-l") and i + 1 < len(args):
                        try:
                            top_k = int(args[i + 1])
                        except ValueError:
                            pass
                        i += 2
                    elif args[i] == "--f-skip":
                        f_skip = True
                        i += 1
                    elif args[i] in ("--rotations", "--rot"):
                        rotations = True
                        i += 1
                    elif args[i] in ("--variants", "--var"):
                        variants = True
                        i += 1
                    elif args[i] == "--force":
                        force = True
                        i += 1
                    elif args[i] == "--no-metal":
                        use_metal = False
                        i += 1
                    else:
                        i += 1
                res = self.run_key_sweep(
                    target,
                    wordlist_path=wordlist,
                    mode=mode,
                    period=period,
                    f_skip=f_skip,
                    include_rotations=rotations,
                    include_variants=variants,
                    top_k=top_k,
                    force=force,
                    use_metal=use_metal,
                )
                self.print_key_sweep(res)
                return res

        elif cmd == "/lexicon":
            action = args[0] if args else "phrases"
            limit = 50
            if len(args) > 1 and args[1].isdigit():
                limit = int(args[1])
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

