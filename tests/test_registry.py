import pytest

from audit.registry import classify, load_plan


def test_repeated_threshold_id_is_refused(tmp_path):
    path = tmp_path / "plan.yaml"
    path.write_text("thresholds:\n  A: {metric: x, warn_above: 1, fail_above: 2}\n"
                    "  A: {metric: x, warn_above: 8, fail_above: 9}\n")
    with pytest.raises(ValueError, match="duplicate key"):
        load_plan(path)


def test_non_finite_metric_is_not_classified_as_pass():
    plan = {"thresholds": {"A": {"metric": "x", "warn_above": 1, "fail_above": 2}}}
    with pytest.raises(ValueError, match="not finite"):
        classify("A", float("nan"), plan)
