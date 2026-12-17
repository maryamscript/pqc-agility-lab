"""A migration rate that is not a whole number must not lose or invent keys."""

import pytest

from app.risk.simulation import migration_plan


def components(n):
    return [
        {"file": "f.py", "line": i + 1, "primitive": "RSA", "quantum_vulnerable": True,
         "risk": {"score": float(100 - i), "level": "CRITICAL"}}
        for i in range(n)
    ]


@pytest.mark.parametrize("rate", [0.5, 1, 1.5, 2, 2.5, 3, 3.5, 7, 10])
def test_every_key_is_scheduled_exactly_once(rate):
    plan = migration_plan(components(7), rate)
    migrated = [m["line"] for year in plan["schedule"] for m in year["migrated"]]
    assert sorted(migrated) == list(range(1, 8))
    assert plan["schedule"][-1]["remaining_components"] == 0
    assert len(plan["schedule"]) == plan["years_needed"]


def test_two_and_a_half_keys_a_year_means_2_then_5_then_7():
    plan = migration_plan(components(7), 2.5)
    assert [y["remaining_components"] for y in plan["schedule"]] == [5, 2, 0]


def test_riskiest_keys_still_go_first():
    plan = migration_plan(components(7), 2.5)
    lines = [m["line"] for year in plan["schedule"] for m in year["migrated"]]
    assert lines == sorted(lines)   # scores fall as line numbers rise
