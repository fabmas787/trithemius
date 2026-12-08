"""Integration tests for Waves 1-5 in taxonomy.py and workstation CLI/REPL parity."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from ciphers.taxonomy import crack_liber_primus
from workstation.cli.parser import main as cli_main
from workstation.core.workstation import TerminalWorkstation


class TestArxivIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old_db = os.environ.get("TRITHEMIUS_LEDGER_DB")
        self._old_bench = os.environ.get("TRITHEMIUS_BENCH_DIR")
        os.environ["TRITHEMIUS_LEDGER_DB"] = os.path.join(self._tmp.name, "ledger.sqlite3")
        os.environ["TRITHEMIUS_BENCH_DIR"] = os.path.join(self._tmp.name, "bench")

    def tearDown(self) -> None:
        if self._old_db is None:
            os.environ.pop("TRITHEMIUS_LEDGER_DB", None)
        else:
            os.environ["TRITHEMIUS_LEDGER_DB"] = self._old_db
        if self._old_bench is None:
            os.environ.pop("TRITHEMIUS_BENCH_DIR", None)
        else:
            os.environ["TRITHEMIUS_BENCH_DIR"] = self._old_bench
        self._tmp.cleanup()

    def test_crack_liber_primus_betting_glm_fdr(self) -> None:
        sample = "ᛠᛁᚪ᛫ᛋᚣᛗᛞᚣᛋ᛫ᛒᛞᛄᛞ᛫ᚹᚪᚱᚫ᛫ᚳᚢᛇᛠ᛫ᚦᛖᚩᚱᛁᚪ᛫ᛚᛁᛒᛖᚱ᛫ᛈᚱᛁᛗᚢᛋ"
        res = crack_liber_primus(
            sample,
            page_id="test_wave6",
            top_k=2,
            crib_limit=0,
            seed=3301,
            use_metal=False,
            use_ane=False,
            mc_mode="betting",
            use_glm=True,
            use_donation_fdr=True,
        )
        self.assertIn("top_candidates", res)
        self.assertTrue(len(res["top_candidates"]) > 0)
        cand = res["top_candidates"][0]
        self.assertIn("glm_score", cand)
        sig = cand["significance"]
        self.assertIn("e_value_betting", sig)
        self.assertIn("e_value_ulr", sig)
        self.assertIn("anytime_p_value", sig)
        self.assertIn("stop_reason", sig)
        self.assertIn("e_value_fdr", sig)
        self.assertIn("donation_fdr_rejected", sig)
        self.assertGreater(sig["e_value_fdr_threshold"], 0.0)

    def test_cli_json_new_flags(self) -> None:
        sample = "ᛠᛁᚪ᛫ᛋᚣᛗᛞᚣᛋ᛫ᛒᛞᛄᛞ᛫ᚹᚪᚱᚫ᛫ᚳᚢᛇᛠ"
        buf_crack = io.StringIO()
        with redirect_stdout(buf_crack):
            cli_main(["crack", sample, "--betting-mc", "--glm", "--fdr", "--crib-limit", "0", "--top-k", "1", "--no-metal", "--no-ane", "--json"])
        crack_data = json.loads(buf_crack.getvalue())
        self.assertIn("top_candidates", crack_data)

        txt_path = os.path.join(self._tmp.name, "sample.txt")
        with open(txt_path, "w", encoding="utf-8") as fh:
            fh.write("hello world\n")
        buf_stego = io.StringIO()
        with redirect_stdout(buf_stego):
            cli_main(["--json", "stego-dct", txt_path, "--incompat"])
        stego_data = json.loads(buf_stego.getvalue())
        self.assertIn("target", stego_data)

        buf_ora = io.StringIO()
        with redirect_stdout(buf_ora):
            cli_main(["--json", "oracle", sample, "--surrogates", "10", "--calibrated-controls"])
        ora_data = json.loads(buf_ora.getvalue())
        self.assertIn("calibrated_controls", ora_data)

    def test_repl_rejects_unknown_options(self) -> None:
        from workstation.ui.repl import dispatch_repl_command
        ws = TerminalWorkstation(low_spec=True)
        for cmd in (
            "/crack 56 --bogus-flag",
            "/stego-dct corpus/page_56_runes.md --bogus-flag",
            "/oracle 56 --bogus-flag",
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                dispatch_repl_command(ws, cmd)
            self.assertIn("unknown option", buf.getvalue().lower())

    def test_formatted_output_incompat_and_calibrated_controls(self) -> None:
        ws = TerminalWorkstation(low_spec=True)
        stego_res = {
            "target": "qf100.jpg",
            "is_jpeg": True,
            "outguess02": {"beta_hat": 0.0, "S": 0, "S_0": 0, "backend": "python"},
            "pov_jsteg": {"p_value": 1.0},
            "f5_shrinkage": {"excess_zero_shrinkage": 0.0},
            "incompat_blocks": {
                "applicable": True,
                "unsolved_blocks": 2,
                "blocks_tested": 10,
                "unsolved_ratio": 0.2,
                "llr_score": 1.5,
            },
        }
        buf_stego = io.StringIO()
        with redirect_stdout(buf_stego):
            ws.print_stego_dct(stego_res)
        stego_txt = buf_stego.getvalue()
        self.assertIn("Incompatible DCT blocks: 2/10", stego_txt)
        self.assertIn("LLR=1.500", stego_txt)

        ora_res = ws.run_oracle("56", n_surrogates=10, calibrated_controls=True)
        buf_ora = io.StringIO()
        with redirect_stdout(buf_ora):
            ws.print_oracle(ora_res)
        ora_txt = buf_ora.getvalue()
        self.assertIn("Calibrated Controls: gap=", ora_txt)
        self.assertIn("exceeds_ceiling=", ora_txt)

    def test_glm_reranking_top_k_1_tier2_winner_and_fdr_read_only(self) -> None:
        import sqlite3
        from ciphers.agrippa import INDEX_BY_RUNE, index_to_rune, latin_to_rune

        plain = (
            "WELCOME PILGRIMS WE MUST FIND THE DIVINITY WITHIN AND SEEK TRUTH IN LIGHT "
            "BEWARE FALSE PATHS ALWAYS TEST EVERY HYPOTHESIS WITH STRICT PROOF AND WISDOM "
            "BELIEVE NOTHING EXCEPT WHAT YOU KNOW TO BE TRUE FROM DIRECT EXPERIENCE"
        )
        p_idx = [INDEX_BY_RUNE[ch] for ch in latin_to_rune(plain) if ch in INDEX_BY_RUNE]
        non_dict_key = [3, 17, 11]
        ct_runes = "".join(
            index_to_rune((p_idx[i] + non_dict_key[i % len(non_dict_key)]) % 29)
            for i in range(len(p_idx))
        )

        res = crack_liber_primus(
            ct_runes,
            page_id="test_tier2_top1",
            top_k=1,
            crib_limit=0,
            seed=3301,
            use_metal=False,
            use_ane=False,
            use_glm=True,
            use_donation_fdr=False,
        )
        winner = res["winner"]
        self.assertIsNotNone(winner)
        self.assertEqual(len(res["top_candidates"]), 1)
        self.assertEqual(winner["tier"], 2)
        self.assertIn("glm_score", winner)
        self.assertIn("glm_coherent", winner)
        self.assertIn("blended_score", winner)
        self.assertTrue(winner["glm_coherent"])
        self.assertGreater(winner["score"], -2.75)

        # Ensure use_donation_fdr=False wrote zero rows to online_e_stream
        db_path = os.environ["TRITHEMIUS_LEDGER_DB"]
        if os.path.exists(db_path):
            conn = sqlite3.connect(db_path)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM online_e_stream").fetchone()[0]
                self.assertEqual(cnt, 0)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
