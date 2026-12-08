import itertools
import math
import subprocess
import sys
import unittest
from pathlib import Path

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune


class TestGLMAndSegmentation(unittest.TestCase):
    def test_glm_simplex_sum_to_one(self) -> None:
        from ciphers.spectral_masc import GeneralizedSkipKneserNeyLM, build_high_order_z29_lm

        lm = build_high_order_z29_lm(order=4, cache_dir=None, lm_mode="glm")
        self.assertIsInstance(lm, GeneralizedSkipKneserNeyLM)
        for ctx in [(), (0,), (0, 5), (1, 12, 23), (28, 14, 7)]:
            total = sum(math.exp(lm.log_prob(ctx, w)) for w in range(29))
            self.assertAlmostEqual(total, 1.0, places=5, msg=f"Simplex failed for ctx={ctx}")

    def test_glm_lower_cross_entropy_with_gaps_vs_stupid_backoff(self) -> None:
        from ciphers.spectral_masc import build_high_order_z29_lm

        glm = build_high_order_z29_lm(order=4, cache_dir=None, lm_mode="glm")
        sb = build_high_order_z29_lm(order=4, cache_dir=None, lm_mode="stupid_backoff")

        # Held-out sentence with a 1-rune gap/corruption in context
        held_out = [INDEX_BY_RUNE[c] for c in latin_to_rune("AN INSTRUCTION COMMAND YOUR OWN SELF") if c in INDEX_BY_RUNE]
        # Introduce a rare/corrupted rune at every 4th position to test skip-gram resilience
        corrupted = list(held_out)
        for i in range(2, len(corrupted), 4):
            corrupted[i] = (corrupted[i] + 13) % 29

        ce_glm = 0.0
        ce_sb = 0.0
        n_eval = 0
        for i in range(3, len(held_out)):
            ctx = tuple(corrupted[i - 3 : i])
            w = held_out[i]
            ce_glm -= glm.log_prob(ctx, w)
            # Stupid backoff returns unnormalized log-scores; normalize over 29 runes for fair CE
            sb_scores = [sb.step_logp(ctx, cand) for cand in range(29)]
            m_sb = max(sb_scores)
            lse_sb = m_sb + math.log(sum(math.exp(s - m_sb) for s in sb_scores))
            ce_sb -= (sb_scores[w] - lse_sb)
            n_eval += 1

        self.assertGreater(n_eval, 5)
        self.assertLess(ce_glm / n_eval, ce_sb / n_eval)

    def test_viterbi_segmentation_latin_runes_and_oov(self) -> None:
        from ciphers.segmentation import segment_latin_viterbi, segment_runes_viterbi

        seg_lat = segment_latin_viterbi("ANINSTRUCTIONCOMMANDYOURSELF")
        self.assertIn(" ", seg_lat)
        self.assertEqual(seg_lat.replace(" ", ""), "ANINSTRUCTIONCOMMANDYOURSELF")

        # Preserve existing spaces and punctuation
        seg_punct = segment_latin_viterbi("AN INSTRUCTION, COMMAND!")
        self.assertIn(",", seg_punct)
        self.assertIn("!", seg_punct)

        # OOV resilience: must not collapse to -inf or raise
        seg_oov = segment_latin_viterbi("XQZXQZXQZ")
        self.assertEqual(seg_oov.replace(" ", ""), "XQZXQZXQZ")

        # Rune-level Viterbi segmentation
        runes = [INDEX_BY_RUNE[c] for c in latin_to_rune("ANINSTRUCTION") if c in INDEX_BY_RUNE]
        seg_r, avg_lp = segment_runes_viterbi(runes)
        self.assertIsInstance(seg_r, str)
        self.assertTrue(math.isfinite(avg_lp))
        self.assertLess(avg_lp, 0.0)

    def test_finite_sample_entropy_target_n25(self) -> None:
        from ciphers.spectral_masc import _unigram_entropy_penalty

        # At N=25, H_target = 4.18 - 28 / (2 * 25 * ln(2)) ~= 3.37209
        expected_target = 4.18 - 28.0 / (2.0 * 25.0 * math.log(2.0))
        # Degenerate all-same distribution has H_emp = 0
        counts = [25] + [0] * 28
        pen = _unigram_entropy_penalty(counts, seq_len=25, weight=1.0)
        self.assertAlmostEqual(pen, expected_target, places=5)

    def test_sinkhorn_and_hungarian_optimality_and_m29_bijection(self) -> None:
        from ciphers.spectral_masc import (
            hungarian_linear_assignment,
            project_affinity_bijection,
            sinkhorn_knopp_log,
        )

        # Brute-force optimality check for n <= 6
        scores = [
            [1.0, 4.0, 2.0, 0.5, 3.0],
            [3.0, 1.0, 5.0, 2.0, 1.0],
            [2.0, 3.0, 1.0, 4.0, 0.0],
            [0.0, 2.0, 3.0, 1.0, 5.0],
            [4.0, 0.0, 2.0, 3.0, 2.0],
        ]
        assign = hungarian_linear_assignment(scores)
        self.assertEqual(sorted(assign), [0, 1, 2, 3, 4])
        hung_val = sum(scores[r][assign[r]] for r in range(5))
        bf_val = max(
            sum(scores[r][perm[r]] for r in range(5))
            for perm in itertools.permutations(range(5))
        )
        self.assertAlmostEqual(hung_val, bf_val, places=9)

        # Sinkhorn doubly-stochastic check
        ds = sinkhorn_knopp_log(scores, n_iters=25, tau=1.0)
        for row in ds:
            self.assertAlmostEqual(sum(row), 1.0, places=3)
        for c in range(5):
            self.assertAlmostEqual(sum(ds[r][c] for r in range(5)), 1.0, places=3)

        # M=29 bijection check
        aff = [[float((r * 7 + c * 11) % 29) / 29.0 for c in range(29)] for r in range(29)]
        perm29 = project_affinity_bijection(aff)
        self.assertEqual(len(perm29), 29)
        self.assertEqual(sorted(perm29), list(range(29)))

    def test_repeating_bigram_scan(self) -> None:
        from ciphers.transposition_2d import (
            lag_repulsion_and_bigram_ic_scan,
            period_p_repeating_bigram_scan,
        )

        # Construct a sequence with strong period-19 repeating bigrams
        base = [(i * 7 + 3) % 29 for i in range(19)]
        seq = (base * 6)[:114]
        res = period_p_repeating_bigram_scan(seq, max_p=30, n_perm=20, seed=3301)
        p19 = next(r for r in res["periods"] if r["period"] == 19)
        self.assertGreater(p19["z_r"], 2.0)
        self.assertGreater(res["max_repeat_bigram_z"], 2.0)

        scan = lag_repulsion_and_bigram_ic_scan(seq, max_lag=30)
        self.assertIn("max_repeat_bigram_period", scan)
        self.assertIn("max_repeat_bigram_z", scan)

    def test_numpy_none_subprocess_segmentation_and_hungarian(self) -> None:
        code = (
            "import sys; sys.modules['numpy'] = None; "
            "from ciphers.segmentation import segment_latin_viterbi; "
            "from ciphers.spectral_masc import hungarian_linear_assignment, sinkhorn_knopp_log; "
            "s = segment_latin_viterbi('ANINSTRUCTION'); "
            "assert isinstance(s, str) and len(s) > 0; "
            "a = hungarian_linear_assignment([[1.0, 2.0], [3.0, 0.5]]); "
            "assert a == [1, 0]; "
            "ds = sinkhorn_knopp_log([[1.0, 2.0], [3.0, 0.5]], n_iters=10); "
            "assert len(ds) == 2"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(Path(__file__).resolve().parent.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_numpy_none_subprocess_optional_modules_and_fallbacks(self) -> None:
        code = "\n".join([
            "import sys",
            "sys.modules['numpy'] = None",
            "import ciphers.transposition_2d as t2d",
            "import ciphers.nist_f29 as nf29",
            "import ciphers.stego_dct as sdct",
            "import ciphers.hill29 as h29",
            "import ciphers.spectral_sbox as sb",
            "import ciphers.solvers_ext as sext",
            "assert t2d.np is None and nf29.np is None and sdct.np is None",
            "assert h29.np is None and sb.np is None and sext.np is None",
            "r_text = sdct.extract_text_stego_channels(b'alpha  \\nbeta\\t\\n')",
            "assert r_text['trailing_ws_lines'] == 2",
            "r_2d = t2d.sweep_2d_routes_z29([i % 29 for i in range(40)], top_k=2)",
            "assert len(r_2d['candidates']) <= 2",
            "r_blue = nf29.f29_spectral_blue_noise_test([i % 29 for i in range(48)], n_perm=10)",
            "assert r_blue['status'] == 'OK'",
            "for fn, args in (",
            "    (h29.projective_rows_f29, (2,)),",
            "    (sb.sweep_nonlinear_z29, ([1, 2, 3, 4],)),",
            "    (sext.sweep_autokey_z29, ([1, 2, 3, 4], ['A'], lambda x: 0.0)),",
            "):",
            "    try:",
            "        fn(*args)",
            "        raise AssertionError(f'Expected ImportError for {fn}')",
            "    except ImportError:",
            "        pass",
        ])
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(Path(__file__).resolve().parent.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)


if __name__ == "__main__":
    unittest.main()
