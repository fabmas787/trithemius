"""Tests for Wave 1 Statistical E-Process & Betting Engine (ciphers/eprocess.py)
and its integration with ciphers/layout.py and ciphers/nist_f29.py.
"""

import math
import random
import unittest

from ciphers.eprocess import (
    BettingMCResult,
    anytime_besag_clifford_pvalue,
    besag_clifford_e_process,
    betainc,
    binomial_mixture_wealth,
    sequential_mc_betting,
    ulr_besag_clifford_evalue,
)
from ciphers.layout import estimate_mutual_information
from ciphers.nist_f29 import second_level_uniformity_suite


class TestBetaIncAndBinomialMixtureWealth(unittest.TestCase):
    def test_exact_comb_for_small_trials(self) -> None:
        c = 0.0085
        for trials in (1, 5, 10, 20, 30):
            for losses in (0, 1, trials // 2, trials):
                cdf = sum(
                    math.comb(trials + 1, k) * (c ** k) * ((1.0 - c) ** (trials + 1 - k))
                    for k in range(losses + 1)
                )
                expected = (1.0 - cdf) / c
                got = binomial_mixture_wealth(losses, trials, c=c)
                self.assertAlmostEqual(
                    got,
                    expected,
                    places=9,
                    msg=f"Mismatch at trials={trials}, losses={losses}",
                )

    def test_zero_cancellation_at_losses_zero_large_trials(self) -> None:
        c = 0.0085
        trials = 5000
        got = binomial_mixture_wealth(0, trials, c=c)
        expected = -math.expm1((trials + 1) * math.log1p(-c)) / c
        self.assertTrue(math.isfinite(got))
        self.assertGreater(got, 0.0)
        self.assertAlmostEqual(got, expected, places=9)
        self.assertAlmostEqual(got, 1.0 / c, places=6)

    def test_losses_greater_than_trials_returns_zero(self) -> None:
        self.assertEqual(binomial_mixture_wealth(5, 4, c=0.0085), 0.0)
        self.assertEqual(binomial_mixture_wealth(1, 0, c=0.0085), 0.0)

    def test_betainc_symmetry_and_bounds(self) -> None:
        self.assertEqual(betainc(2.0, 3.0, 0.0), 0.0)
        self.assertEqual(betainc(2.0, 3.0, 1.0), 1.0)
        # Symmetry: I_x(a, b) = 1 - I_{1-x}(b, a)
        val = betainc(2.5, 4.5, 0.7)
        sym = 1.0 - betainc(4.5, 2.5, 0.3)
        self.assertAlmostEqual(val, sym, places=10)


class TestSequentialMCBetting(unittest.TestCase):
    def test_ville_inequality_under_null(self) -> None:
        rng = random.Random(12345)
        n_sims = 2000
        terminal_wealths = []
        for _ in range(n_sims):
            obs = rng.random()
            res = sequential_mc_betting(
                obs_stat=obs,
                shuffle_stat_fn=rng.random,
                alpha=0.01,
                c=0.0085,
                n_max=100,
                min_trials=25,
                tie_mode="conservative",
                seed=rng.randint(0, 10**9),
            )
            self.assertIsInstance(res, BettingMCResult)
            terminal_wealths.append(res.wealth)
        mean_wealth = sum(terminal_wealths) / n_sims
        self.assertLessEqual(mean_wealth, 1.0 + 0.05)

    def test_no_premature_t1_abort_on_loss(self) -> None:
        # First shuffle beats obs (losses=1 at t=1), then obs beats all subsequent shuffles
        calls = {"n": 0}

        def shuffle_fn() -> float:
            calls["n"] += 1
            return 2.0 if calls["n"] == 1 else 0.0

        res = sequential_mc_betting(
            obs_stat=1.0,
            shuffle_stat_fn=shuffle_fn,
            alpha=0.01,
            c=0.0085,
            n_max=100,
            min_trials=25,
            seed=7,
        )
        self.assertGreaterEqual(res.trials, 25)
        self.assertEqual(res.losses, 1)

    def test_anytime_p_and_rejection(self) -> None:
        # obs_stat always strictly greater than shuffle_stat_fn -> 0 losses -> rejects
        res = sequential_mc_betting(
            obs_stat=10.0,
            shuffle_stat_fn=lambda: 0.0,
            alpha=0.05,
            c=0.0085,
            n_max=1000,
            min_trials=25,
            seed=1,
        )
        self.assertTrue(res.rejected)
        self.assertLessEqual(res.anytime_p, 0.05)
        self.assertEqual(res.losses, 0)
        self.assertAlmostEqual(
            res.anytime_p,
            min(1.0, 1.0 / max(1.0, res.max_wealth)),
            places=12,
        )

    def test_tie_mode_randomized(self) -> None:
        res = sequential_mc_betting(
            obs_stat=1.0,
            shuffle_stat_fn=lambda: 1.0,
            alpha=0.01,
            c=0.0085,
            n_max=50,
            min_trials=25,
            tie_mode="randomized",
            seed=99,
        )
        self.assertGreater(res.losses, 0)
        self.assertLess(res.losses, res.trials)


class TestAnytimeBesagCliffordAndEValues(unittest.TestCase):
    def test_anytime_besag_clifford_pvalue(self) -> None:
        p = anytime_besag_clifford_pvalue(losses=2, trials=50, h=10, n_max=1000)
        expected = min(1.0, 10 / (50 + 10 - 2), (2 + 1 + 1000 - 50) / 1001)
        self.assertAlmostEqual(p, expected, places=12)
        self.assertLessEqual(p, 1.0)

    def test_ulr_besag_clifford_evalue_expectation_across_scales(self) -> None:
        rng = random.Random(2026)
        for scale in (1e-3, 1.0, 1e4):
            evals = []
            for _ in range(1000):
                sample = [rng.gauss(0.0, scale) for _ in range(21)]
                e = ulr_besag_clifford_evalue(
                    obs_stat=sample[0],
                    null_stats=sample[1:],
                    eta=2.0,
                    scale_by_null_std=True,
                )
                self.assertGreater(e, 0.0)
                evals.append(e)
            mean_e = sum(evals) / len(evals)
            self.assertAlmostEqual(mean_e, 1.0, delta=0.12)

    def test_besag_clifford_e_process(self) -> None:
        u_values = [1.2, 0.8, 1.5, 1.1]
        traj, terminal = besag_clifford_e_process(u_values)
        self.assertEqual(len(traj), len(u_values))
        self.assertAlmostEqual(traj[-1], terminal, places=12)
        # Explicit lambdas check
        traj2, term2 = besag_clifford_e_process(u_values, lambdas=[0.5, 0.5, 0.5, 0.5])
        expected = 1.0
        for u in u_values:
            expected *= 0.5 + 0.5 * u
        self.assertAlmostEqual(term2, expected, places=12)
        self.assertEqual(len(traj2), 4)


class TestLayoutAndNistIntegration(unittest.TestCase):
    def test_layout_estimate_mutual_information_betting(self) -> None:
        x = [1, 2, 3, 4, 1, 2, 3, 4] * 10
        y = [1, 2, 3, 4, 1, 2, 3, 4] * 10
        res = estimate_mutual_information(x, y, feature_name="synthetic", betting=True, n_max=500, alpha=0.05)
        self.assertTrue(res.is_significant)
        self.assertLessEqual(res.p_value, 0.05)

    def test_nist_second_level_uniformity_with_page_evalues(self) -> None:
        pvals = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.15]
        evals = [1.2, 0.9, 1.1, 1.3, 0.95, 1.05, 1.4, 0.85, 1.25, 1.1]
        base = second_level_uniformity_suite(pvals)
        self.assertNotIn("e_process_terminal", base)
        with_e = second_level_uniformity_suite(pvals, page_evalues=evals)
        self.assertIn("e_process_trajectory", with_e)
        self.assertIn("e_process_terminal", with_e)
        self.assertEqual(len(with_e["e_process_trajectory"]), len(evals))
        self.assertAlmostEqual(with_e["e_process_trajectory"][-1], with_e["e_process_terminal"], places=12)


if __name__ == "__main__":
    unittest.main()
