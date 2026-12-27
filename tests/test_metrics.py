import numpy as np
import pytest
from sklearn.metrics import roc_auc_score

from audit.metrics import (auc_bootstrap, calibration, fairness_slices, ks_statistic,
                           population_stability)


def test_ks_hand_example():
    assert ks_statistic([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]) == 1.0


def test_psi_identical_vs_shifted():
    expected = list(range(100))
    assert population_stability(expected, expected) == pytest.approx(0)
    assert population_stability(expected, [v + 40 for v in expected]) > 0.1


def test_fairness_hand_example():
    metrics = fairness_slices([0, 0, 0, 0], [0.1, 0.2, 0.8, 0.9], ['a', 'a', 'b', 'b'], threshold=0.5)
    assert metrics['demographic_parity_difference'] == 1.0
    assert metrics['equalized_odds_difference'] == 1.0


def test_psi_detects_a_shift_when_quantile_edges_collapse():
    flag = [0] * 95 + [1] * 5
    assert population_stability(flag, flag) == pytest.approx(0)
    assert population_stability(flag, [1] * 100) > 0.25
    assert population_stability([3] * 50, [3] * 50) == pytest.approx(0)
    assert population_stability([3] * 50, [4] * 50) > 0.25


def test_calibration_hand_example_and_tied_scores_collapse_bins():
    risks = [0.2] * 5 + [0.6] * 5
    labels = [1, 1, 0, 0, 0] + [1, 1, 1, 0, 0]
    result = calibration(labels, risks, bins=2)
    # Low bin: 2 observed defaults against 1.0 expected; high bin: 3 against 3.0.
    assert result["hosmer_lemeshow_stat"] == pytest.approx((2 - 1) ** 2 / (1 * 0.8))
    assert result["hosmer_lemeshow_df"] == 1
    assert result["ece"] == pytest.approx(0.5 * abs(0.4 - 0.2))
    assert result["calibration_in_the_large"] == pytest.approx(0.5 - 0.4)
    assert result["brier"] == pytest.approx(0.26)
    assert [(row["count"], row["observed_rate"]) for row in result["reliability_bins"]] == [
        (5, pytest.approx(0.4)), (5, pytest.approx(0.6))]
    # Ten requested bins over two distinct scores drop duplicate edges to the same two bins.
    assert calibration(labels, risks, bins=10) == result


def test_calibration_of_matching_rates_reports_no_miscalibration():
    risks = [0.1] * 10 + [0.5] * 10
    labels = [1] + [0] * 9 + [1] * 5 + [0] * 5
    result = calibration(labels, risks, bins=2)
    assert result["ece"] == pytest.approx(0)
    assert result["hosmer_lemeshow_stat"] == pytest.approx(0)
    assert result["hosmer_lemeshow_p"] == pytest.approx(1)


def test_auc_bootstrap_is_seeded_bounded_and_brackets_the_point_auc():
    rng = np.random.default_rng(3)
    labels = rng.integers(0, 2, 300)
    risks = labels * 0.3 + rng.random(300)
    low, high = auc_bootstrap(labels, risks)
    assert low < roc_auc_score(labels, risks) < high
    assert 0 <= low < high <= 1
    assert auc_bootstrap(labels, risks) == [low, high]
    assert auc_bootstrap(labels, risks, seed=20) != [low, high]


def test_auc_bootstrap_of_perfect_separation_and_skipped_one_class_draws():
    assert auc_bootstrap([0, 0, 0, 1, 1, 1], [0.1, 0.2, 0.3, 0.7, 0.8, 0.9]) == [1.0, 1.0]
    # With one default in eight rows many resamples hold one class; they are skipped, not fatal.
    low, high = auc_bootstrap([1] + [0] * 7, [0.9] + [0.1 * i for i in range(7)], repeats=200)
    assert (low, high) == (pytest.approx(1.0), 1.0)
