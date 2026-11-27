import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from workstation.commands import COMMAND_SPECS, COMMAND_REGISTRY, get_command
from workstation.core.workstation import TerminalWorkstation
from workstation.cli.parser import build_parser

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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

    def test_help_crack_explains_flags_and_key_sweep(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.ws.print_help("crack")
        out = buf.getvalue()
        self.assertIn("--deep", out)
        self.assertIn("--compound", out)
        self.assertIn("--crib-limit", out)
        self.assertIn("/key-sweep", out)
        self.assertIn("/running-key-scan", out)


if __name__ == "__main__":
    unittest.main()
