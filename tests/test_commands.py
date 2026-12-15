import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from workstation.commands import COMMAND_SPECS, get_command
from workstation.core.workstation import TerminalWorkstation
from workstation.cli.parser import build_parser
from workstation.ui.formatters import ConsoleRenderer

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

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


class TestCommandSpecParity(unittest.TestCase):
    """Enforce complete parity between CommandSpec table, CLI parser, and TerminalWorkstation."""

    def setUp(self):
        self.ws = TerminalWorkstation()
        self.parser = build_parser()

    def test_all_command_specs_have_valid_handlers(self):
        for spec in COMMAND_SPECS:
            with self.subTest(command=spec.name):
                # Handler must exist on either TerminalWorkstation or its UI renderer or be a built-in shell action
                has_handler = hasattr(self.ws, spec.handler) or hasattr(self.ws.ui, spec.handler) or spec.name in ("clear", "exit", "quit")
                self.assertTrue(
                    has_handler,
                    f"Command '{spec.name}' handler '{spec.handler}' not found on TerminalWorkstation"
                )

    def test_cli_subparsers_cover_all_command_specs(self):
        # Retrieve all registered subparser names from the main ArgumentParser
        subparsers_action = next(
            (action for action in self.parser._actions if action.dest == "subcommand"),
            None
        )
        self.assertIsNotNone(subparsers_action, "Subparsers action not found in CLI parser")
        cli_subcommands = set(subparsers_action.choices.keys())

        for spec in COMMAND_SPECS:
            if spec.name in ("clear", "exit", "quit"):
                continue  # REPL-only session commands
            with self.subTest(command=spec.name):
                self.assertIn(
                    spec.name,
                    cli_subcommands,
                    f"Command '{spec.name}' from CommandSpec table is missing from CLI parser subparsers"
                )

    def test_alias_resolution(self):
        self.assertEqual(get_command("/gpu").name, "hardware")
        self.assertEqual(get_command("metal").name, "hardware")
        self.assertEqual(get_command("/trace").name, "explain")
        self.assertEqual(get_command("quit").name, "exit")

    def test_command_metadata_and_generated_help(self) -> None:
        renderer = ConsoleRenderer()
        for render in (renderer.print_help, renderer.print_command_list):
            output = io.StringIO()
            with redirect_stdout(output):
                render()
            for spec in COMMAND_SPECS:
                with self.subTest(render=render.__name__, command=spec.name):
                    self.assertTrue(all((spec.syntax, spec.summary, spec.description, spec.examples)))
                    self.assertTrue(all(item.help for item in (*spec.args, *spec.options)))
                    self.assertIn(spec.category, output.getvalue())
                    for name in (spec.name, *spec.aliases):
                        self.assertRegex(output.getvalue(), rf"/{re.escape(name)}(?=[\s,)]|$)")

    def test_help_aliases_and_totient_cli_parser(self) -> None:
        renderer = ConsoleRenderer()
        for alias, canonical in (("totient", "totient-stream"), ("gpu", "hardware"),
                                 ("trace", "explain"), ("quit", "exit")):
            with self.subTest(alias=alias):
                self.assertIs(get_command(alias), get_command(canonical))
                output = io.StringIO()
                with redirect_stdout(output):
                    renderer.print_help(alias)
                self.assertIn(f"[HELP: /{canonical}]", output.getvalue())

        subparsers = next(action for action in self.parser._actions if action.dest == "subcommand")
        self.assertIs(subparsers.choices["totient"], subparsers.choices["totient-stream"])
        parsed = self.parser.parse_args(["totient", "dec", "71", "--offset", "2", "--skip-indices", "56"])
        canonical_args = self.parser.parse_args(["totient-stream", "dec", "71", "--offset", "2", "--skip-indices", "56"])
        self.assertEqual(vars(parsed), {**vars(canonical_args), "subcommand": "totient"})

    def test_documented_flags_match_cli(self) -> None:
        import argparse

        global_flags = {"-h", "--help", "--json", "--low-spec", "--no-metal", "--no-ane"}
        subparsers = next(action for action in self.parser._actions if action.dest == "subcommand")
        for spec in COMMAND_SPECS:
            if spec.name in subparsers.choices:
                with self.subTest(command=spec.name):
                    cli_flags = {
                        flag
                        for action in subparsers.choices[spec.name]._actions
                        if action.help is not argparse.SUPPRESS
                        for flag in action.option_strings
                    } - global_flags
                    self.assertEqual({flag for option in spec.options for flag in option.flags}, cli_flags)

    def test_status_json_dual_flag_positions(self):
        for argv in (["--json", "status"], ["status", "--json"]):
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    [sys.executable, os.path.join(BASE_DIR, "trithemius.py"), *argv],
                    cwd=BASE_DIR,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertIsInstance(payload, dict)
                self.assertIn("profile_desc", payload)

    def test_crack_flags_and_invalid_cli_args_rejected(self):
        args = self.parser.parse_args(
            ["crack", "56", "--compound", "--f-skip", "--no-metal", "--no-ane", "--top-k", "3"]
        )
        self.assertEqual(args.subcommand, "crack")
        self.assertEqual(args.text, "56")
        self.assertTrue(args.compound)
        self.assertTrue(args.f_skip)
        self.assertTrue(args.no_metal)
        self.assertTrue(args.no_ane)
        self.assertEqual(args.top_k, 3)
        self.assertFalse(self.parser.parse_args(["crack", "56"]).f_skip)
        self.assertFalse(self.parser.parse_args(["running-key-scan", "56"]).f_skip)
        self.assertTrue(self.parser.parse_args(["running-key-scan", "56", "--f-skip"]).f_skip)

        for bad_argv in (
            ["crack", "56", "--top-k", "0"],
            ["vigenere", "dec", "ᚹᛖᛚ", "DIVINITY", "--skip-indices", "1,bad"],
            ["totient-stream", "dec", "ᚹᛖᛚ", "--skip-indices", "abc"],
        ):
            with self.subTest(bad_argv=bad_argv), self.assertRaises(SystemExit) as ctx:
                with patch("sys.stderr"):
                    self.parser.parse_args(bad_argv)
            self.assertNotEqual(ctx.exception.code, 0)

    def test_repl_crack_parses_valued_flags_like_cli(self):
        from workstation.ui.repl import dispatch_repl_command

        with patch.object(self.ws, "run_crack", return_value={}) as run_crack, \
                patch.object(self.ws, "print_crack"):
            dispatch_repl_command(self.ws, "/crack 56 --crib-limit 200 --top-k=3 --randomize --rotations")
        run_crack.assert_called_once()
        call = run_crack.call_args
        self.assertEqual(call.args[0], "56")
        self.assertEqual(call.kwargs["crib_limit"], 200)
        self.assertEqual(call.kwargs["top_k"], 3)
        self.assertTrue(call.kwargs["randomize"])
        self.assertTrue(call.kwargs["include_rotations"])
        self.assertFalse(call.kwargs["zlead"])

        with patch.object(self.ws, "run_crack", return_value={}) as run_crack, \
                patch.object(self.ws, "print_crack"):
            dispatch_repl_command(self.ws, "/crack 56 --zlead")
        self.assertTrue(run_crack.call_args.kwargs["zlead"])
        self.assertTrue(self.parser.parse_args(["crack", "56", "--zlead"]).zlead)

        for bad in ("/crack 56 --top-k 0", "/crack 56 --crib-limit abc", "/crack 56 --top-k",
                    "/crack 56 --crib-limit= 200", "/crack 56 --randomize=false"):
            with self.subTest(bad=bad), patch.object(self.ws, "run_crack") as run_crack, \
                    patch("builtins.print"):
                dispatch_repl_command(self.ws, bad)
            run_crack.assert_not_called()

    def test_key_sweep_cli_and_dedup_cycle(self):
        import tempfile
        args = self.parser.parse_args(
            ["key-sweep", "56", "--wordlist", "keys.txt", "--mode", "beaufort", "--period", "8", "--rotations", "--top-k", "5", "--force", "--no-metal"]
        )
        self.assertEqual(args.subcommand, "key-sweep")
        self.assertEqual(args.wordlist, "keys.txt")
        self.assertEqual(args.mode, "beaufort")
        self.assertEqual(args.period, 8)
        self.assertTrue(args.rotations)
        self.assertEqual(args.top_k, 5)
        self.assertTrue(args.force)
        self.assertTrue(args.no_metal)

        with tempfile.TemporaryDirectory() as tmpdir:
            wl_path = os.path.join(tmpdir, "keys.txt")
            db_path = os.path.join(tmpdir, "ledger.sqlite3")
            with open(wl_path, "w", encoding="utf-8") as f:
                f.write("# sample keys\nDIVINITY\nCIRCUMFERENCE\nWISDOM\n")

            res1 = self.ws.run_key_sweep(
                "56", wordlist_path=wl_path, period=8, use_metal=False, dedup_db_path=db_path
            )
            self.assertEqual(res1["total_keys"], 3)
            self.assertEqual(res1["skipped_dedup"], 0)
            self.assertEqual(res1["tested_count"], 3)
            self.assertGreater(len(res1["candidates"]), 0)

            res2 = self.ws.run_key_sweep(
                "56", wordlist_path=wl_path, period=8, use_metal=False, dedup_db_path=db_path
            )
            self.assertEqual(res2["skipped_dedup"], 3)
            self.assertEqual(res2["tested_count"], 0)

            res3 = self.ws.run_key_sweep(
                "56", wordlist_path=wl_path, period=8, use_metal=False, force=True, dedup_db_path=db_path
            )
            self.assertEqual(res3["skipped_dedup"], 0)
            self.assertEqual(res3["tested_count"], 3)

    def test_key_sweep_rotations_variants_fskip_and_period_parity(self):
        import tempfile
        from ciphers.agrippa import INDEX_BY_RUNE, decode_runes, latin_to_rune, index_to_rune
        from ciphers.interrupter import rune_vigenere_encode_f_skip
        from ciphers.lexicon import word_to_rune_indices
        from ciphers.taxonomy import compute_t_table

        # 1. Digraph rotation safety: rotating "THING" (runes TH, I, NG) must preserve digraphs, not slice Latin -> HINGT
        plain = "WELCOME PILGRIMS"
        ct_digraph_runes = []
        thing_rot1 = word_to_rune_indices("THING")  # [TH, I, NG]
        rot_shifts = thing_rot1[1:] + thing_rot1[:1]
        p_idx = [INDEX_BY_RUNE[c] for c in latin_to_rune(plain) if c in INDEX_BY_RUNE]
        ct_digraph_indices = [(p_idx[i] + rot_shifts[i % len(rot_shifts)]) % 29 for i in range(len(p_idx))]
        ct_digraph = "".join(index_to_rune(x) for x in ct_digraph_indices)

        with tempfile.TemporaryDirectory() as tmpdir:
            wl_path = os.path.join(tmpdir, "digraph.txt")
            db_path = os.path.join(tmpdir, "ledger.sqlite3")
            with open(wl_path, "w", encoding="utf-8") as f:
                f.write("THING\n")

            res_rot = self.ws.run_key_sweep(
                ct_digraph, wordlist_path=wl_path, mode="sub", period=len(rot_shifts),
                include_rotations=True, include_variants=False, use_metal=False, dedup_db_path=db_path
            )
            top_plains = [c["plaintext"] for c in res_rot["candidates"]]
            self.assertTrue(any("WELCOME" in p for p in top_plains), f"Expected rune-level rotation match, got {res_rot['candidates']}")

            # 2. Variants + f_skip must pass numeric shifts (e.g. ATBASH of F-FREE key) and not key label string
            plain_f = "FINDPATH"
            div_atbash_shifts = [(28 - s) % 29 for s in word_to_rune_indices("DIVINITY")]
            ct_f_sub, _ = rune_vigenere_encode_f_skip(plain_f, div_atbash_shifts, preserve_separators=False)
            with open(wl_path, "w", encoding="utf-8") as f:
                f.write("DIVINITY\n")
            res_var_fskip = self.ws.run_key_sweep(
                ct_f_sub, wordlist_path=wl_path, mode="sub", period=8,
                f_skip=True, include_variants=True, use_metal=False, force=True, dedup_db_path=db_path
            )
            atbash_cands = [c for c in res_var_fskip["candidates"] if c["key"] == "DIVINITY_ATBASH"]
            self.assertEqual(len(atbash_cands), 1)
            self.assertEqual(atbash_cands[0]["plaintext"], decode_runes(latin_to_rune(plain_f), preserve_punctuation=False))

            # 3. f_skip must be honored in add and beaufort modes
            base_shifts = word_to_rune_indices("TRVTH")
            p_f_idx = [INDEX_BY_RUNE[c] for c in latin_to_rune(plain_f) if c in INDEX_BY_RUNE]
            for enc_mode in ("add", "beaufort"):
                ct_m = []
                kp = 0
                for pv in p_f_idx:
                    if pv == 0:
                        ct_m.append(0)
                    else:
                        kv = base_shifts[kp % len(base_shifts)]
                        # For decode(add) = (c + k), encode is (p - k); for decode(beaufort) = (k - c), encode is (k - p)
                        cv = (pv - kv) % 29 if enc_mode == "add" else (kv - pv) % 29
                        ct_m.append(cv)
                        kp += 1
                ct_m_str = "".join(index_to_rune(x) for x in ct_m)
                with open(wl_path, "w", encoding="utf-8") as f:
                    f.write("TRVTH\n")
                res_m = self.ws.run_key_sweep(
                    ct_m_str, wordlist_path=wl_path, mode=enc_mode, period=len(base_shifts),
                    f_skip=True, use_metal=False, force=True, dedup_db_path=db_path
                )
                self.assertEqual(
                    res_m["candidates"][0]["plaintext"],
                    decode_runes(latin_to_rune(plain_f), preserve_punctuation=False),
                    f"f_skip failed for mode={enc_mode}",
                )

            # 4. Differential T-table vs finalized decryption period alignment when len(orig_shifts) != p
            with open(wl_path, "w", encoding="utf-8") as f:
                f.write("WISDOM\n")  # 6 runes vs period=8
            res_p8 = self.ws.run_key_sweep(
                ct_digraph, wordlist_path=wl_path, mode="sub", period=8,
                use_metal=False, force=True, dedup_db_path=db_path
            )
            t_tab = compute_t_table(ct_digraph_indices, 8)
            w_shifts = word_to_rune_indices("WISDOM")
            expected_t = round(sum(t_tab[i][w_shifts[i % len(w_shifts)]] for i in range(8)) / 8, 4)
            self.assertAlmostEqual(res_p8["candidates"][0]["t_score"], expected_t, places=4)
            expected_dec = "".join(index_to_rune((ct_digraph_indices[i] - w_shifts[(i % 8) % len(w_shifts)]) % 29) for i in range(len(ct_digraph_indices)))
            self.assertEqual(res_p8["candidates"][0]["plaintext"], decode_runes(expected_dec, preserve_punctuation=False))

    def test_help_crack_explains_flags_and_key_sweep(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.ws.print_help("crack")
        out = buf.getvalue()
        self.assertIn("--preset", out)
        self.assertIn("--stage", out)
        self.assertIn("/key-sweep", out)
        self.assertIn("/running-key-scan", out)
        self.assertIn("/algebraic", out)

        buf_adv = io.StringIO()
        with redirect_stdout(buf_adv):
            self.ws.print_help("crack", include_advanced=True)
        out_adv = buf_adv.getvalue()
        self.assertIn("--crib-limit", out_adv)
        self.assertIn("--glm", out_adv)
        self.assertIn("--fdr", out_adv)

    def test_suggester_and_docs_match_command_specs(self):
        from workstation.ui.tui_dashboard import CommandSuggester

        expected_sug = {"/cancel"} | {f"/{s.name}" for s in COMMAND_SPECS}
        for s in COMMAND_SPECS:
            for alias in s.aliases:
                expected_sug.add(f"/{alias}")
        self.assertEqual(set(CommandSuggester.COMMANDS), expected_sug)

        spec_docs = {f"/{s.name}" for s in COMMAND_SPECS}
        self.assertEqual(set(ConsoleRenderer.COMMAND_DOCS.keys()), spec_docs)

        removed = {
            "/ask", "/web", "/ingest", "/key", "/keys",
            "/think", "/boost", "/provider", "/model", "/host", "/cache",
        }
        self.assertTrue(removed.isdisjoint(set(CommandSuggester.COMMANDS)))
        self.assertTrue(removed.isdisjoint(set(ConsoleRenderer.COMMAND_DOCS.keys())))

    def test_cli_and_repl_invalid_args_and_fresh_ledger_dir(self):
        import io
        import tempfile
        from contextlib import redirect_stderr, redirect_stdout
        import trithemius
        from workstation.ui.repl import dispatch_repl_command, validate_solver_command
        from agents.ledger import record_attempt

        invalid_cli_cases = [
            ["totient-stream", "dec", "71", "--offset", "-1"],
            ["period", "56", "0"],
            ["lexicon", "words", "--limit", "0"],
            ["running-key-scan", "56", "--step", "0"],
            ["crack", "56", "--bogus-flag"],
            ["key-sweep", "56", "--bogus-flag"],
        ]
        for argv in invalid_cli_cases:
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
                trithemius.main(argv)
            self.assertEqual(ctx.exception.code, 2, f"Expected argparse error for {argv}")

        invalid_repl_cmds = [
            "/totient-stream dec 71 --offset -1",
            "/period 56 0",
            "/lexicon words --limit 0",
            "/running-key-scan 56 --step 0",
            "/crack 56 --bogus-flag",
            "/key-sweep 56 --bogus-flag",
            "/hill 56 --dim 0",
            "/hill 56 --top-k 0",
            "/hill 56 --bogus-flag",
            "/sbox 56 --top-k 0",
            "/sbox 56 --bogus-flag",
            "/nist-f29 56 --dim 0",
            "/nist-f29 56 --perm 0",
            "/nist-f29 56 --bogus-flag",
        ]
        for cmd in invalid_repl_cmds:
            with redirect_stdout(io.StringIO()):
                self.assertIsNone(dispatch_repl_command(self.ws, cmd), f"Expected rejection for {cmd}")

        self.assertIsNotNone(validate_solver_command("/key-sweep 56 --bogus-flag"))
        self.assertIsNotNone(validate_solver_command("/crack 56 --bogus-flag"))
        self.assertIsNotNone(validate_solver_command("/hill 56 --dim 0"))
        self.assertIsNotNone(validate_solver_command("/sbox 56 --bogus-flag"))
        self.assertIsNotNone(validate_solver_command("/nist-f29 56 --perm 0"))
        self.assertIsNone(validate_solver_command("/key-sweep 56 --period 14"))
        self.assertIsNone(validate_solver_command("/hill 56 --dim 2 --top-k 3 --no-affine"))
        self.assertIsNone(validate_solver_command("/sbox 56 --top-k 3"))
        self.assertIsNone(validate_solver_command("/nist-f29 56 --dim 3 --perm 10"))

        with tempfile.TemporaryDirectory() as tmp:
            nested_db = os.path.join(tmp, "fresh_nested", "sub", "ledger.sqlite3")
            with patch.dict(os.environ, {"TRITHEMIUS_LEDGER_DB": nested_db}):
                ok = record_attempt(
                    page="56",
                    word="WISDOM",
                    method="UNIT_TEST",
                    score=-2.5,
                    passed=True,
                )
            self.assertTrue(ok)
            self.assertTrue(os.path.exists(nested_db))

    def test_repl_sbox_nist_defaults_and_stego_missing_filepath(self):
        from workstation.ui.repl import _parse_nist_f29_args, _parse_sbox_args, dispatch_repl_command

        sbox_parsed, sbox_err = _parse_sbox_args(["56"])
        self.assertIsNone(sbox_err)
        self.assertEqual(sbox_parsed["top_k"], 10)

        nist_parsed, nist_err = _parse_nist_f29_args(["56"])
        self.assertIsNone(nist_err)
        self.assertEqual(nist_parsed["n_perm"], 200)

        with patch.object(self.ws, "run_stego_dct") as mock_stego, \
                redirect_stdout(io.StringIO()) as buf:
            res = dispatch_repl_command(self.ws, "/stego-dct --incompat")
        self.assertIsNone(res)
        mock_stego.assert_not_called()
        self.assertIn("missing filepath", buf.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
