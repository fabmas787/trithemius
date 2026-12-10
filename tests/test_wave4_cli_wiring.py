"""Integration tests for Wave 4 CLI, CipherService, REPL, and crack_liber_primus opt-in wiring."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ciphers.agrippa import INDEX_BY_RUNE, RUNE_BY_INDEX, latin_to_rune
from ciphers.spectral_sbox import generate_affine_inverse_maps
from ciphers.stego_dct import encode_minimal_baseline_jpeg
from ciphers.taxonomy import crack_liber_primus
from workstation.core.workstation import TerminalWorkstation


def _to_indices(text: str) -> list[int]:
    return [INDEX_BY_RUNE[c] for c in latin_to_rune(text) if c in INDEX_BY_RUNE]


def _to_runes(indices: list[int]) -> str:
    return "".join(RUNE_BY_INDEX[i] for i in indices)


class TestWave4CliWiring(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="trithemius_w4_")
        self._old_db = os.environ.get("TRITHEMIUS_LEDGER_DB")
        os.environ["TRITHEMIUS_LEDGER_DB"] = os.path.join(self._tmpdir.name, "ledger.sqlite3")

        def _cleanup() -> None:
            if self._old_db is None:
                os.environ.pop("TRITHEMIUS_LEDGER_DB", None)
            else:
                os.environ["TRITHEMIUS_LEDGER_DB"] = self._old_db
            self._tmpdir.cleanup()

        self.addCleanup(_cleanup)

    def test_taxonomy_opt_in_sbox_and_hill_recovery_and_default_page0(self) -> None:
        # 1. Default crack 0 retains instant canonical Phase 3 match without running slow opt-ins
        ws = TerminalWorkstation()
        res0 = ws.run_crack("0", deep=False, use_metal=False, use_ane=False)
        self.assertTrue(res0["early_exit"])
        self.assertTrue(res0["winner"])
        self.assertEqual(res0["hypothesis_counts"]["nonlinear_sbox"], 0)
        self.assertEqual(res0["hypothesis_counts"]["hill29"], 0)

        # 2. Opt-in --sbox inside crack_liber_primus recovers affine-inverse ciphertext
        pt = _to_indices(
            "WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS "
            "IT IS NOT AN EASY TRIP BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE "
            "BELIEVE NOTHING FROM THIS BOOK EXCEPT WHAT YOU KNOW TO BE TRUE TEST THE KNOWLEDGE"
        )
        aff_inv, _ = generate_affine_inverse_maps()
        s_map = aff_inv[75]
        ct_runes = _to_runes([int(s_map[p]) for p in pt])
        res_sbox = crack_liber_primus(
            ct_runes,
            sbox=True,
            crib_limit=0,
            use_metal=False,
            use_ane=False,
        )
        self.assertGreater(res_sbox["hypothesis_counts"]["nonlinear_sbox"], 30000)
        self.assertEqual(res_sbox["winner"]["plaintext_runes"], _to_runes(pt))

    def test_service_methods_and_cli_json_subcommands(self) -> None:
        ws = TerminalWorkstation()
        sample_runes = "ᚹᛖᛚᚳᚩᛗᛖ•ᛈᛁᛚᚷᚱᛁᛗ•ᛏᚩ•ᚦᛖ•ᚷᚱᛠᛏ•ᛄᚩᚢᚱᚾᛖᚣ•ᛏᚩᚹᚪᚱᛞ•ᚦᛖ•ᛖᚾᛞ•ᚩᚠ•ᚪᛚᛚ•ᚦᛁᛝᛋ"

        ora = ws.run_oracle(sample_runes, n_surrogates=20)
        self.assertIn(ora.best_register, ("en_archaic", "en_modern"))

        nf29 = ws.run_nist_f29(sample_runes, dim=2, n_perm=30)
        self.assertEqual(nf29.matrix_rank["dim"], 2)

        with tempfile.TemporaryDirectory() as tmpdir:
            img_path = Path(tmpdir) / "sample.jpg"
            try:
                import numpy as np
            except ImportError:
                self.skipTest("requires numpy")

            rng = np.random.default_rng(1)
            arr = rng.integers(40, 210, size=(64, 64), dtype=np.uint8)
            img_path.write_bytes(encode_minimal_baseline_jpeg(arr, quality=75))

            repo_root = Path(__file__).resolve().parent.parent
            proc = subprocess.run(
                [sys.executable, str(repo_root / "trithemius.py"), "--json", "stego-dct", str(img_path)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["is_jpeg"])
            self.assertIn("beta_hat", payload["outguess02"])

            proc_ora = subprocess.run(
                [sys.executable, str(repo_root / "trithemius.py"), "--json", "oracle", sample_runes, "--surrogates", "20"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=True,
            )
            ora_json = json.loads(proc_ora.stdout)
            self.assertIn("best_register", ora_json)

            iso_env = os.environ.copy()
            iso_env["TRITHEMIUS_LEDGER_DB"] = str(Path(tmpdir) / "ledger.sqlite3")
            iso_env["TRITHEMIUS_BENCH_DIR"] = str(Path(tmpdir) / "bench")

            for sub_args, expected_key in (
                (["--json", "profile", "low-spec"], "low_spec"),
                (["--json", "bench"], "results"),
                (["--json", "page", "00"], "matches"),
            ):
                proc_j = subprocess.run(
                    [sys.executable, str(repo_root / "trithemius.py"), *sub_args],
                    cwd=str(repo_root),
                    env=iso_env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                parsed_j = json.loads(proc_j.stdout)
                self.assertIn(expected_key, parsed_j)

            # Page range 59-73 resolves corpus pages rather than literal text
            resolved_71, _ = ws.ciphers._resolve_cipher_input("71-71")
            self.assertGreater(len(resolved_71), 10)
            self.assertNotEqual(resolved_71, "71-71")


if __name__ == "__main__":
    unittest.main()
