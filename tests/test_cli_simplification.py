"""Tests for simplified crack presets/stages, extracted P3 subcommands, global settings, and unified script CLIs."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from workstation.cli.parser import _dispatch_cli_subcommand, build_parser, main as cli_main
from workstation.commands import (
    CRACK_PRESETS,
    resolve_crack_preset_and_stages,
    validate_algebraic_options,
    validate_ecc_stream_options,
    validate_rsa_audit_options,
)
from workstation.core.workstation import TerminalWorkstation
from workstation.settings import Settings, current, set_current
from workstation.ui.json_renderer import JsonRenderer
from workstation.ui.repl import _parse_crack_args, dispatch_repl_command, validate_solver_command

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestCliSimplification(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="trithemius_simp_")
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "TRITHEMIUS_LEDGER_DB",
                "TRITHEMIUS_BENCH_DIR",
                "TRITHEMIUS_VAULT_DIR",
                "TRITHEMIUS_CONFIG",
                "TRITHEMIUS_LOW_SPEC",
                "TRITHEMIUS_NO_METAL",
                "TRITHEMIUS_NO_ANE",
                "TRITHEMIUS_DEFAULT_PRESET",
                "TRITHEMIUS_DEFAULT_TOP_K",
            )
        }
        os.environ["TRITHEMIUS_LEDGER_DB"] = os.path.join(self._tmpdir.name, "ledger.sqlite3")
        os.environ["TRITHEMIUS_BENCH_DIR"] = os.path.join(self._tmpdir.name, "bench")
        os.environ["TRITHEMIUS_VAULT_DIR"] = os.path.join(self._tmpdir.name, "vault")
        self._orig_settings = current()
        set_current(Settings())

        def _cleanup() -> None:
            set_current(self._orig_settings)
            for k, v in self._saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            self._tmpdir.cleanup()

        self.addCleanup(_cleanup)
        self.ws = TerminalWorkstation()
        self.parser = build_parser()

    def test_preset_and_stage_resolution_and_validation(self) -> None:
        resolved, err = resolve_crack_preset_and_stages("deep", ["compound", "hill:3"])
        self.assertIsNone(err)
        self.assertTrue(resolved["deep"])
        self.assertTrue(resolved["compound"])
        self.assertTrue(resolved["f_skip"])
        self.assertTrue(resolved["include_rotations"])
        self.assertTrue(resolved["use_glm"])
        self.assertEqual(resolved["hill_dim"], 3)

        # Reject invalid stage tokens, empty tokens, conflicting hill dims, and auto+stage
        for bad_preset, bad_stages in (
            ("nonexistent", None),
            ("standard", ["bogus-stage"]),
            ("standard", ["f-skip,"]),
            ("standard", ["hill:2,hill:3"]),
            ("auto", ["f-skip"]),
        ):
            res_bad, err_bad = resolve_crack_preset_and_stages(bad_preset, bad_stages)
            self.assertIsNone(res_bad)
            self.assertIsNotNone(err_bad)

        # REPL parity
        parsed, repl_err = _parse_crack_args(["56", "--preset", "exhaustive", "--stage", "sbox"])
        self.assertIsNone(repl_err)
        for k in ("deep", "compound", "f_skip", "include_rotations", "extended_dict", "anti_repeat", "route_2d"):
            self.assertTrue(parsed[k])
        self.assertTrue(parsed["sbox"])
        self.assertTrue(parsed["use_glm"])
        self.assertTrue(parsed["use_donation_fdr"])

        self.assertIsNotNone(validate_solver_command("/crack 56 --preset auto --stage f-skip"))
        self.assertIsNotNone(validate_solver_command("/crack 56 --stage unknown-stage"))
        self.assertIsNone(validate_solver_command("/crack 56 --preset fast --stage f-skip,rotations"))

        # CLI parity with --preset and --stage
        with patch.object(self.ws, "run_crack", return_value={"top_candidates": []}) as mock_crack, \
             patch.object(self.ws, "print_crack"):
            ns = self.parser.parse_args(["crack", "0", "--preset", "fast", "--stage", "f-skip,hill:2"])
            _dispatch_cli_subcommand(ns, self.ws, parser=self.parser)
        kw = mock_crack.call_args.kwargs
        self.assertEqual(kw["crib_limit"], CRACK_PRESETS["fast"]["crib_limit"])
        self.assertTrue(kw["f_skip"])
        self.assertEqual(kw["hill_dim"], 2)

    def test_extracted_p3_subcommands_cli_repl_and_tui_parity(self) -> None:
        # Validators
        self.assertIsNotNone(validate_algebraic_options({"max_degree": 5}))
        self.assertIsNotNone(validate_algebraic_options({"max_monomials": 2048}))
        self.assertIsNotNone(validate_rsa_audit_options({"max_steps": 500_001}))
        self.assertIsNotNone(validate_ecc_stream_options({"ecc_prime": 15}))
        self.assertIsNotNone(validate_ecc_stream_options({"ecc_curve": "bad"}))

        # REPL validation
        self.assertIsNotNone(validate_solver_command("/algebraic"))
        self.assertIsNotNone(validate_solver_command("/algebraic sys.json --max-degree 9"))
        self.assertIsNone(validate_solver_command("/algebraic sys.json --max-degree 3"))
        self.assertIsNotNone(validate_solver_command("/rsa-audit key.asc --max-steps 600000"))
        self.assertIsNone(validate_solver_command("/rsa-audit N=1000003036000999,e=65537 --max-steps 200"))
        self.assertIsNotNone(validate_solver_command("/ecc-stream 56 --ecc-prime 15"))
        self.assertIsNone(validate_solver_command("/ecc-stream 56 --ecc-prime 3301 --ecc-curve 1,1 --max-steps 50"))

        # CLI rsa-audit end-to-end JSON
        out_buf = io.StringIO()
        ws_json = TerminalWorkstation(renderer=JsonRenderer(stream=out_buf))
        ns_rsa = self.parser.parse_args(["rsa-audit", "N=1000003036000999,e=65537", "--max-steps", "200", "--json"])
        res_rsa = _dispatch_cli_subcommand(ns_rsa, ws_json, parser=self.parser)
        self.assertEqual(res_rsa.diagnostic_tool, "rsa_audit")
        self.assertEqual(res_rsa.diagnostic_status, "completed")
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["diagnostic_tool"], "rsa_audit")

        # REPL dispatch for /rsa-audit
        repl_buf = io.StringIO()
        with redirect_stdout(repl_buf):
            res_repl = dispatch_repl_command(self.ws, "/rsa-audit N=1000003036000999,e=65537 --max-steps 200")
        self.assertEqual(res_repl.diagnostic_tool, "rsa_audit")

        # CLI ecc-stream & algebraic dispatch (mocked/bounded)
        ns_ecc = self.parser.parse_args(["ecc-stream", "00", "--ecc-prime", "3301", "--ecc-curve", "1,1", "--max-steps", "5"])
        res_ecc = _dispatch_cli_subcommand(ns_ecc, TerminalWorkstation(renderer=JsonRenderer(stream=io.StringIO())), parser=self.parser)
        self.assertEqual(res_ecc.diagnostic_tool, "ecc_stream")

        sys_file = os.path.join(self._tmpdir.name, "sys.json")
        with open(sys_file, "w", encoding="utf-8") as f:
            json.dump({"num_vars": 2, "equations": [{"terms": {"x0": 1}, "const": 1}, {"terms": {"x1": 1}, "const": 2}]}, f)
        ns_alg = self.parser.parse_args(["algebraic", sys_file, "--max-degree", "2"])
        res_alg = _dispatch_cli_subcommand(ns_alg, TerminalWorkstation(renderer=JsonRenderer(stream=io.StringIO())), parser=self.parser)
        self.assertEqual(res_alg.diagnostic_tool, "algebraic")

    def test_deprecated_crack_flags_emit_stderr_hint_and_work(self) -> None:
        ns = self.parser.parse_args(["crack", "0", "--f-skip"])
        err_buf = io.StringIO()
        with patch.object(self.ws, "run_crack", return_value={"top_candidates": []}) as mock_crack, \
             patch.object(self.ws, "print_crack"), \
             redirect_stderr(err_buf):
            _dispatch_cli_subcommand(ns, self.ws, parser=self.parser)
        self.assertIn("Deprecated crack flag(s) (--f-skip)", err_buf.getvalue())
        self.assertTrue(mock_crack.call_args.kwargs["f_skip"])

    def test_global_flags_before_and_after_subcommand_and_settings_precedence(self) -> None:
        # Global flags before and after subcommand
        for argv in (
            ["--no-metal", "--no-ane", "--json", "crack", "0"],
            ["crack", "0", "--no-metal", "--no-ane", "--json"],
        ):
            ns = self.parser.parse_args(argv)
            self.assertTrue(ns.no_metal)
            self.assertTrue(ns.no_ane)
            self.assertTrue(ns.json)

        # Settings precedence: explicit arg > env > toml > default
        cfg_path = os.path.join(self._tmpdir.name, "trithemius.toml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write('low_spec = true\nno_metal = true\ndefault_top_k = 9\ndefault_preset = "deep"\n')

        s_cfg = Settings.from_env_and_args(config_path=cfg_path)
        self.assertTrue(s_cfg.low_spec)
        self.assertFalse(s_cfg.use_metal)
        self.assertEqual(s_cfg.default_top_k, 9)
        self.assertEqual(s_cfg.default_preset, "deep")

        os.environ["TRITHEMIUS_LOW_SPEC"] = "0"
        os.environ["TRITHEMIUS_NO_METAL"] = "0"
        s_env = Settings.from_env_and_args(config_path=cfg_path)
        self.assertFalse(s_env.low_spec)
        self.assertTrue(s_env.use_metal)

        s_arg = Settings.from_env_and_args(low_spec=True, use_metal=False, config_path=cfg_path)
        self.assertTrue(s_arg.low_spec)
        self.assertFalse(s_arg.use_metal)

    def test_unified_corpus_export_calibrate_and_totient_cli_and_shims(self) -> None:
        # corpus page
        buf_page = io.StringIO()
        ws_page = TerminalWorkstation(renderer=JsonRenderer(stream=buf_page))
        ns_page = self.parser.parse_args(["corpus", "page", "56", "--json"])
        res_page = _dispatch_cli_subcommand(ns_page, ws_page, parser=self.parser)
        self.assertEqual(res_page["page"], "56")
        self.assertEqual(json.loads(buf_page.getvalue())["page"], "56")

        # corpus normalize
        in_file = os.path.join(self._tmpdir.name, "raw.txt")
        out_file = os.path.join(self._tmpdir.name, "norm.txt")
        with open(in_file, "w", encoding="utf-8") as f:
            f.write("ᚹᛖᛚ·ᚳᚩᛗᛖ:")
        buf_norm = io.StringIO()
        ws_norm = TerminalWorkstation(renderer=JsonRenderer(stream=buf_norm))
        ns_norm = self.parser.parse_args(["corpus", "normalize", in_file, "-o", out_file, "--json"])
        _dispatch_cli_subcommand(ns_norm, ws_norm, parser=self.parser)
        with open(out_file, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "ᚹᛖᛚ᛫ᚳᚩᛗᛖ᛬")
        self.assertEqual(json.loads(buf_norm.getvalue())["stats"]["rune_count"], 7)

        # corpus split --dry-run (mocked master)
        with patch.object(self.ws, "run_corpus_split", return_value={"total_chunks": 1, "created_files": 0, "total_runes": 7}) as mock_split:
            ns_split = self.parser.parse_args(["corpus", "split", "--dry-run"])
            _dispatch_cli_subcommand(ns_split, self.ws, parser=self.parser)
        mock_split.assert_called_once_with(dry_run=True, force=False)

        # export --json
        buf_exp = io.StringIO()
        ws_exp = TerminalWorkstation(renderer=JsonRenderer(stream=buf_exp))
        ns_exp = self.parser.parse_args(["export", "--vault-dir", os.path.join(self._tmpdir.name, "vault"), "--json"])
        _dispatch_cli_subcommand(ns_exp, ws_exp, parser=self.parser)
        exp_json = json.loads(buf_exp.getvalue())
        self.assertIn("exported_runs", exp_json)

        # bench calibrate --trials 1 --json
        buf_cal = io.StringIO()
        ws_cal = TerminalWorkstation(renderer=JsonRenderer(stream=buf_cal))
        ns_cal = self.parser.parse_args(["bench", "calibrate", "--families", "vigenere_periodic", "--lengths", "100", "--trials", "1", "--json"])
        _dispatch_cli_subcommand(ns_cal, ws_cal, parser=self.parser)
        cal_json = json.loads(buf_cal.getvalue())
        self.assertEqual(len(cal_json["reports"]), 2)

        # totient-stream parity flags (-o, -q, --no-separators, --no-log)
        tot_out = os.path.join(self._tmpdir.name, "tot.txt")
        ns_tot = self.parser.parse_args(["totient-stream", "dec", "71", "--f-skip", "--no-separators", "-o", tot_out, "-q", "--no-log"])
        buf_tot = io.StringIO()
        with redirect_stdout(buf_tot):
            cli_dispatch_res = _dispatch_cli_subcommand(ns_tot, self.ws, parser=self.parser)
        self.assertTrue(os.path.exists(tot_out))
        self.assertIn("ANENDWITHIN", buf_tot.getvalue())
        self.assertIn("ANENDWITHIN", cli_dispatch_res["decoded_latin"])

        # REPL /corpus and /export and /bench calibrate smoke
        with patch.object(self.ws, "run_page") as m_pg:
            dispatch_repl_command(self.ws, "/corpus page 56")
        m_pg.assert_called_once_with("56")
        with patch.object(self.ws, "run_organize") as m_org:
            dispatch_repl_command(self.ws, "/corpus organize --dedup")
        m_org.assert_called_once_with(dedup_only=True)

        # Verify standalone script shim works via subprocess
        proc = subprocess.run(
            [sys.executable, os.path.join(BASE_DIR, "scripts", "export_experiments.py"), "--vault-dir", os.path.join(self._tmpdir.name, "vault"), "--json"],
            cwd=BASE_DIR,
            env={**os.environ},
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("exported_runs", json.loads(proc.stdout))


if __name__ == "__main__":
    unittest.main()
