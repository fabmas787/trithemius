"""Pure-Python Statistical E-Process & Betting Engine (Wave 1).

Zero external dependencies (stdlib math, random, dataclasses, typing only),
zero imports from agents/ or workstation/, and zero import-time disk I/O.
"""

from dataclasses import dataclass
import math
import random
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


def _betacf(a: float, b: float, x: float) -> float:
    """Evaluate continued fraction for incomplete beta function via modified Lentz's method."""
    max_iter = 200
    eps = 3.0e-14
    fpmin = 1.0e-300

    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d

    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break

    return h


def betainc(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta function I_x(a, b) via Lentz continued fraction."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    if a <= 0.0 or b <= 0.0:
        raise ValueError("betainc requires a > 0 and b > 0")

    ln_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log1p(-x)
    )
    bt = math.exp(ln_bt)

    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def binomial_mixture_wealth(losses: int, trials: int, c: float = 0.0085) -> float:
    """Compute (1 - Bin(losses; trials + 1, c)) / c without catastrophic cancellation."""
    if c <= 0.0 or c >= 1.0:
        raise ValueError("c must be in (0, 1)")
    if losses > trials:
        return 0.0
    if losses < 0:
        return 1.0 / c
    if losses == 0:
        return -math.expm1((trials + 1) * math.log1p(-c)) / c
    return betainc(float(losses + 1), float(trials - losses + 1), c) / c


@dataclass
class BettingMCResult:
    """Result from sequential Monte Carlo betting test."""

    anytime_p: float
    wealth: float
    max_wealth: float
    losses: int
    trials: int
    rejected: bool
    stopped_reason: str


def sequential_mc_betting(
    obs_stat: float,
    shuffle_stat_fn: Callable[[], float],
    alpha: float = 0.01,
    c: float = 0.0085,
    n_max: int = 1000,
    min_trials: int = 25,
    tie_mode: str = "conservative",
    seed: Optional[int] = None,
) -> BettingMCResult:
    """Sequential Monte Carlo permutation test using binomial-mixture betting."""
    if tie_mode not in ("conservative", "randomized"):
        raise ValueError("tie_mode must be 'conservative' or 'randomized'")

    rng = random.Random(seed)
    threshold = 1.0 / alpha
    futility_floor = alpha * 0.1

    losses = 0
    wealth = 1.0
    max_wealth = 1.0
    trials = 0
    rejected = False
    stopped_reason = "n_max"

    for t in range(1, n_max + 1):
        trials = t
        shuf = shuffle_stat_fn()
        if tie_mode == "conservative":
            if shuf >= obs_stat:
                losses += 1
        else:
            if shuf > obs_stat or (shuf == obs_stat and rng.random() < 0.5):
                losses += 1

        wealth = binomial_mixture_wealth(losses, t, c=c)
        if wealth > max_wealth:
            max_wealth = wealth

        if wealth >= threshold:
            rejected = True
            stopped_reason = "rejection"
            break

        if t >= min_trials:
            max_possible = binomial_mixture_wealth(losses, n_max, c=c)
            if max_possible < threshold or wealth < futility_floor:
                stopped_reason = "futility"
                break

    anytime_p = min(1.0, 1.0 / max(1.0, max_wealth))
    return BettingMCResult(
        anytime_p=anytime_p,
        wealth=wealth,
        max_wealth=max_wealth,
        losses=losses,
        trials=trials,
        rejected=rejected,
        stopped_reason=stopped_reason,
    )


def anytime_besag_clifford_pvalue(
    losses: int, trials: int, h: int, n_max: int
) -> float:
    """Anytime-valid Besag-Clifford p-value."""
    denom1 = trials + h - losses
    p1 = h / denom1 if denom1 > 0 else 1.0
    p2 = (losses + 1 + n_max - trials) / (n_max + 1)
    return min(1.0, p1, p2)


def ulr_besag_clifford_evalue(
    obs_stat: float,
    null_stats: Sequence[float],
    eta: float = 2.0,
    scale_by_null_std: bool = True,
) -> float:
    """Universal likelihood-ratio Besag-Clifford e-value with pooled-std scaling."""
    all_stats = [float(obs_stat)] + [float(x) for x in null_stats]
    m_plus_1 = len(all_stats)
    if m_plus_1 <= 1:
        return 1.0

    if scale_by_null_std:
        mean_all = sum(all_stats) / m_plus_1
        var_all = sum((y - mean_all) ** 2 for y in all_stats) / m_plus_1
        sigma_pooled = math.sqrt(var_all)
        eta_eff = eta / max(sigma_pooled, 1e-6)
    else:
        eta_eff = eta

    scaled = [eta_eff * y for y in all_stats]
    max_s = max(scaled)
    exp_shifted = [math.exp(s - max_s) for s in scaled]
    return m_plus_1 * exp_shifted[0] / sum(exp_shifted)


def besag_clifford_e_process(
    u_values: Sequence[float],
    lambdas: Optional[Sequence[float]] = None,
) -> Tuple[List[float], float]:
    """Cross-page Besag-Clifford e-process with strictly predictable betting fractions."""
    if not u_values:
        return [], 1.0

    trajectory: List[float] = []
    prod = 1.0
    sum_diff = 0.0
    sum_sq = 0.0

    for i, u in enumerate(u_values):
        if lambdas is not None:
            lam = max(0.0, min(1.0, float(lambdas[i])))
        elif i == 0:
            lam = 0.5
        else:
            lam = max(0.0, min(1.0, sum_diff / (sum_sq + 1.0)))

        prod *= 1.0 - lam + lam * float(u)
        trajectory.append(prod)

        diff = float(u) - 1.0
        sum_diff += diff
        sum_sq += diff * diff

    return trajectory, prod


def fit_gpd_exceedances(
    samples: Sequence[float],
    tail_fraction: float = 0.10,
    min_exceedances: int = 20,
) -> Optional[Dict[str, float]]:
    """
    Fit a Generalized Pareto Distribution (GPD) to upper tail exceedances via
    Hosking-Wallis (1987) complementary Probability-Weighted Moments (PWM).
    Returns None when sample size or tail parameters are degenerate.
    """
    if not samples or min_exceedances < 2 or not (0.0 < tail_fraction < 1.0):
        return None
    s = sorted(float(x) for x in samples)
    n = len(s)
    k = max(int(min_exceedances), math.ceil(tail_fraction * n))
    if k >= n:
        return None

    u = s[n - k - 1]
    y = [x - u for x in s if x > u]
    m = len(y)
    if m < min_exceedances:
        return None

    a0 = math.fsum(y) / m
    a1 = math.fsum(((m - 1 - i) / (m - 1)) * yi for i, yi in enumerate(y)) / m
    denom = a0 - 2.0 * a1
    if a0 <= 0.0 or denom <= 1e-15:
        return None

    xi = 2.0 - a0 / denom
    sigma = 2.0 * a0 * a1 / denom
    if not (math.isfinite(xi) and math.isfinite(sigma)) or sigma <= 0.0 or xi >= 0.5:
        return None

    return {"u": u, "xi": xi, "sigma": sigma, "k": float(m), "n": float(n)}


def gpd_tail_pvalue(
    observed: float,
    samples: Sequence[float],
    tail_fraction: float = 0.10,
    min_exceedances: int = 20,
) -> Dict[str, Any]:
    """
    Extrapolate continuous tail p-value via PWM-fitted GPD exceedances,
    falling back to empirical (1 + #)/(N + 1) when invalid or below threshold u.
    """
    obs = float(observed)
    s_list = [float(x) for x in samples]
    n = len(s_list)
    exceed_count = sum(1 for x in s_list if x >= obs)
    p_emp = (1.0 + exceed_count) / (n + 1.0)

    fit = fit_gpd_exceedances(s_list, tail_fraction=tail_fraction, min_exceedances=min_exceedances)
    if fit is None or obs <= fit["u"]:
        return {
            "p_value": p_emp,
            "method": "empirical",
            "n_samples": n,
            "exceedances": exceed_count,
            "fit": fit,
        }

    u = fit["u"]
    xi = fit["xi"]
    sigma = fit["sigma"]
    p_u = fit["k"] / float(n)
    y_obs = obs - u

    if abs(xi) < 1e-6:
        p_val = max(1e-300, min(1.0, p_u * math.exp(-y_obs / sigma)))
        return {
            "p_value": p_val,
            "method": "gpd",
            "n_samples": n,
            "exceedances": exceed_count,
            "fit": fit,
        }

    if xi < 0.0 and obs >= u - sigma / xi:
        return {
            "p_value": (1.0 / (n + 1.0)) * 1e-6,
            "method": "gpd_beyond_endpoint",
            "n_samples": n,
            "exceedances": exceed_count,
            "fit": fit,
        }

    term = 1.0 + (xi * y_obs) / sigma
    if term <= 0.0:
        return {
            "p_value": (1.0 / (n + 1.0)) * 1e-6,
            "method": "gpd_beyond_endpoint",
            "n_samples": n,
            "exceedances": exceed_count,
            "fit": fit,
        }

    p_val = max(1e-300, min(1.0, p_u * (term ** (-1.0 / xi))))
    return {
        "p_value": p_val,
        "method": "gpd",
        "n_samples": n,
        "exceedances": exceed_count,
        "fit": fit,
    }
