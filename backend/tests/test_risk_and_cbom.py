import yaml

from app.risk.cbom import create_cbom, create_policy, generate_policy, save_cbom
from app.risk.scoring import RiskInput, calculate_risk, classify_risk
from app.scanner.python_ast import CryptoFinding


def finding(primitive="RSA", key_size=2048, vulnerable=True):
    return CryptoFinding("t.py", 1, 0, primitive, "lib", key_size, None, vulnerable, "e")


def test_risk_formula():
    # (10 * 2.0) + (10 * 1.5) = 35
    assert calculate_risk(RiskInput(10, 2.0, 10, 1.5)) == 35.0


def test_risk_formula_rounds_to_two_decimals():
    assert calculate_risk(RiskInput(1.111, 1.0, 0, 0)) == 1.11


def test_classification_thresholds():
    assert classify_risk(20) == "CRITICAL"
    assert classify_risk(19.99) == "HIGH"
    assert classify_risk(15) == "HIGH"
    assert classify_risk(8) == "MEDIUM"
    assert classify_risk(7.99) == "LOW"


def test_larger_rsa_keys_score_lower():
    small = create_cbom([finding(key_size=2048)])["components"][0]["risk"]["score"]
    large = create_cbom([finding(key_size=4096)])["components"][0]["risk"]["score"]
    assert large < small


def test_cbom_summary_counts():
    cbom = create_cbom([finding(), finding("ECC", None)])
    assert cbom["summary"] == {"total_findings": 2, "quantum_vulnerable": 2}
    assert len(cbom["components"]) == 2


def test_empty_cbom_is_valid():
    cbom = create_cbom([])
    assert cbom["summary"]["total_findings"] == 0
    assert cbom["components"] == []


def test_custom_data_value_changes_score():
    low = create_cbom([finding()], data_value=0)["components"][0]["risk"]["score"]
    high = create_cbom([finding()], data_value=50)["components"][0]["risk"]["score"]
    assert high > low


def test_policy_is_hybrid_when_vulnerable_findings_exist():
    assert create_policy(create_cbom([finding()]))["crypto_mode"] == "PQC_HYBRID"


def test_policy_is_classical_when_nothing_found():
    assert create_policy(create_cbom([]))["crypto_mode"] == "CLASSICAL"


def test_save_cbom_and_policy_write_files(tmp_path):
    cbom = create_cbom([finding()])
    save_cbom(cbom, tmp_path / "cbom.json")
    generate_policy(cbom, tmp_path / "config.yaml")
    assert (tmp_path / "cbom.json").exists()
    assert yaml.safe_load((tmp_path / "config.yaml").read_text())["crypto_mode"] == "PQC_HYBRID"
