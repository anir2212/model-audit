"""YAML test registry with explicit local thresholds and severities."""
from __future__ import annotations

import math
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses repeated keys instead of keeping the last one."""


def _mapping(loader, node):
    keys = [loader.construct_object(key, deep=True) for key, _ in node.value]
    repeated = sorted({str(key) for key in keys if keys.count(key) > 1})
    if repeated:
        raise ValueError(f"duplicate key in audit plan: {', '.join(repeated)}")
    return loader.construct_mapping(node, deep=True)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load_plan(path=ROOT / "configs/audit_plan.yaml"):
    return yaml.load(Path(path).read_text(), Loader=_StrictLoader)


def classify(test_id, value, plan):
    threshold = plan["thresholds"][test_id]
    if not math.isfinite(value):
        raise ValueError(f"{test_id}: metric is not finite, so it cannot be classified")
    if "fail_above" in threshold:
        return "fail" if value > threshold["fail_above"] else (
            "warn" if value > threshold["warn_above"] else "pass")
    return "fail" if value < threshold["fail_below"] else (
        "warn" if value < threshold["warn_below"] else "pass")
