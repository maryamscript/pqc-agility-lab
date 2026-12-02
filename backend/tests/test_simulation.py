from app.risk.cbom import create_cbom
from app.risk.simulation import migration_plan, mosca_assessment, run_simulation
from app.scanner.python_ast import CryptoFinding


def components(n):
    findings = [
        CryptoFinding("t.py", i + 1, 0, "RSA", "lib", 2048, None, True, "e") for i in range(n)
    ]
    return create_cbom(findings)["components"]


def test_mosca_at_risk_when_x_plus_y_exceeds_z():
    result = mosca_assessment(shelf_life_years=10, migration_years=8, years_to_crqc=15)
    assert result["at_risk"] is True
    assert result["exposure_years"] == 3
    assert result["slack_years"] == -3


def test_mosca_safe_when_there_is_slack():
    result = mosca_assessment(5, 2, 15)
    assert result["at_risk"] is False
    assert result["slack_years"] == 8
    assert result["exposure_years"] == 0


def test_mosca_boundary_is_not_at_risk():
    assert mosca_assessment(10, 5, 15)["at_risk"] is False


def test_plan_years_round_up():
    assert migration_plan(components(5), 2)["years_needed"] == 3


def test_plan_migrates_highest_risk_first():
    comps = components(2)
    comps[1]["risk"]["score"] = 99.0
    plan = migration_plan(comps, 1)
    assert plan["schedule"][0]["migrated"][0]["line"] == comps[1]["line"]


def test_plan_ends_with_zero_remaining_risk():
    plan = migration_plan(components(3), 1)
    assert plan["schedule"][-1]["remaining_components"] == 0
    assert plan["schedule"][-1]["remaining_risk_score"] == 0


def test_no_vulnerable_components_means_no_migration_time():
    assert migration_plan([], 2)["years_needed"] == 0


def test_run_simulation_from_component_count():
    result = run_simulation(None, 10, shelf_life_years=10, years_to_crqc=15, components_per_year=2)
    assert result["migration_plan"]["years_needed"] == 5
    assert result["assessment"]["at_risk"] is False  # 10 + 5 = 15, not > 15
