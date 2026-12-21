import pytest
import yaml

from app.risk.cbom import create_cbom, create_policy, generate_policy, save_cbom
from app.risk.rules import RulesError, load_rules, parse_rules
from app.risk.scoring import RiskInput, algorithm_weight, calculate_risk, classify_risk
from app.scanner.python_ast import CryptoFinding


def finding(primitive="RSA", key_size=2048, vulnerable=True, file="t.py", line=1, **extra):
    return CryptoFinding(file, line, 0, primitive, "lib", key_size, None, vulnerable, "e", **extra)


def component(**kwargs):
    return create_cbom([finding(**kwargs)])["components"][0]


def score(**kwargs):
    return component(**kwargs)["risk"]["score"]


def test_risk_formula():
    # (10 * 0.5) + (8 * 0.3) = 7.4
    assert calculate_risk(RiskInput(10, 0.5, 8, 0.3)) == 7.4


def test_risk_formula_rounds_to_two_decimals():
    assert calculate_risk(RiskInput(1.111, 0.5, 0, 0)) == 0.56


def test_risk_scale_is_zero_to_ten():
    assert calculate_risk(RiskInput(0, 0, 0, 0)) == 0
    assert calculate_risk(RiskInput(10, 0.5, 10, 0.5)) == 10


@pytest.mark.parametrize("values", [(11, 0, 0, 0), (0, 0.6, 0, 0), (0, 0, -1, 0), (0, 0, 0, 1)])
def test_out_of_range_inputs_are_rejected(values):
    with pytest.raises(ValueError):
        RiskInput(*values)


def test_classification_thresholds():
    assert [classify_risk(s) for s in (8, 7.99, 6, 5.99, 4, 3.99, 0)] == [
        "CRITICAL", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "LOW", "LOW"]


@pytest.mark.parametrize("purpose", ["key_establishment", "signature", "unknown"])
@pytest.mark.parametrize("primitive", ["RSA", "DH", "DSA"])
def test_weight_never_rises_with_key_size(primitive, purpose):
    weights = [algorithm_weight(primitive, size, purpose)
               for size in (512, 1024, 2048, 2049, 3072, 3073, 4096, 8192)]
    assert weights == sorted(weights, reverse=True)
    assert algorithm_weight(primitive, None, purpose) == weights[0]


def test_key_establishment_is_more_urgent_than_signatures():
    exchange, sign = score(purpose="key_establishment"), score(purpose="signature")
    assert exchange > sign
    assert score(purpose="unknown") == exchange


def test_non_vulnerable_findings_score_lower():
    safe = component(vulnerable=False)
    assert safe["risk"]["score"] < score()
    assert safe["recommended_pqc_replacement"] is None


def test_larger_rsa_keys_score_lower():
    small = create_cbom([finding(key_size=2048)])["components"][0]["risk"]["score"]
    large = create_cbom([finding(key_size=4096)])["components"][0]["risk"]["score"]
    assert large < small


def test_cbom_summary_counts():
    cbom = create_cbom([finding(), finding("ECC", None)])
    assert cbom["summary"] == {
        "total_findings": 2, "quantum_vulnerable": 2,
        "by_level": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0},
        "by_usage": {"key_generation": 2},
        "by_classification": {"INTERNAL": 2},
    }
    assert len(cbom["components"]) == 2


def test_empty_cbom_is_valid():
    cbom = create_cbom([])
    assert cbom["summary"]["total_findings"] == 0
    assert cbom["components"] == []


def test_custom_data_value_changes_score():
    low = create_cbom([finding()], data_value=0)["components"][0]["risk"]["score"]
    high = create_cbom([finding()], data_value=100)["components"][0]["risk"]["score"]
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


# ---------------------------------------------------------------- overrides
def test_caller_inputs_override_the_rules_and_are_scaled():
    top = create_cbom([finding()], data_value=100, exposure_weight=10)["components"][0]
    assert top["risk"]["score"] == 10
    assert top["oman_data_classification"] == "CUSTOM" and top["exposure"] == "custom"
    zero = create_cbom([finding()], data_value=0, exposure_weight=0)["components"][0]
    assert zero["risk"]["score"] == 5


# ---------------------------------------------------------------- CBOM fields
def test_component_has_the_report_fields():
    c = component(file="src/net/socket.cpp", line=112, purpose="key_establishment")
    assert c["asset_id"] == "CRYPTO-ASSET-001"
    assert (c["file_path"], c["line_number"]) == (c["file"], c["line"]) == ("src/net/socket.cpp", 112)
    assert (c["detected_primitive"], c["key_length_bits"]) == ("RSA", 2048)
    assert c["calculated_risk_score"] == c["risk"]["score"]
    assert c["quantum_risk_level"] == c["risk"]["level"]
    assert c["oman_data_classification"] == "SENSITIVE"
    assert c["recommended_pqc_replacement"] == "ML-KEM-768 (FIPS 203)"


def test_asset_ids_follow_position_not_input_order():
    findings = [finding(line=9), finding(line=2), finding(file="a.py", line=5)]
    ids = {(c["file"], c["line"]): c["asset_id"] for c in create_cbom(findings)["components"]}
    again = {(c["file"], c["line"]): c["asset_id"] for c in create_cbom(findings[::-1])["components"]}
    assert ids == again == {("a.py", 5): "CRYPTO-ASSET-001", ("t.py", 2): "CRYPTO-ASSET-002",
                            ("t.py", 9): "CRYPTO-ASSET-003"}


def test_replacement_depends_on_purpose():
    assert component(purpose="signature")["recommended_pqc_replacement"] == "ML-DSA-65 (FIPS 204)"
    unknown = component()["recommended_pqc_replacement"]
    assert "Review" in unknown and "ML-KEM-768" in unknown and "ML-DSA-65" in unknown
    assert component(primitive="DH")["purpose"] == "key_establishment"
    assert component(primitive="DSA")["purpose"] == "signature"


def test_policy_lists_dh_and_dsa_only_when_found():
    assert set(create_policy(create_cbom([]))["policy"]) == {"RSA", "ECC"}
    policy = create_policy(create_cbom([finding("DH"), finding("DSA")]))["policy"]
    assert policy["DH"] == {"action": "review_and_migrate", "key_establishment": "ML-KEM-768"}
    assert policy["DSA"] == {"action": "review_and_migrate", "signature": "ML-DSA"}


# ---------------------------------------------------------------- rules file
@pytest.mark.parametrize("path,expected", [
    ("auth/keys.py", "SENSITIVE"),
    ("src\\Auth\\keys.py", "SENSITIVE"),
    ("../project/scada/link.c", "CRITICAL_INFRASTRUCTURE"),
    ("tests/auth/test_keys.py", "PUBLIC"),          # first match wins
    ("author/keys.py", "INTERNAL"),
    ("submitted.py", "INTERNAL"),
    ("C:/tests/work/app/keys.py", "INTERNAL"),      # outer folders are ignored
    ("/home/me/tests/app/auth/keys.py", "SENSITIVE"),
])
def test_rules_classify_paths(path, expected):
    assert load_rules().context_for(path).classification == expected


def valid_rules():
    return {
        "version": 1,
        "classifications": {"SECRET": 9, "OPEN": 1},
        "exposures": {"wan": 0.5},
        "default": {"classification": "OPEN", "exposure": "wan"},
        "rules": [{"paths": ["*/Vault/*"], "classification": "SECRET", "exposure": "wan"}],
    }


def test_user_rules_file_is_used(tmp_path, monkeypatch):
    path = tmp_path / "mine.yaml"
    path.write_text(yaml.safe_dump(valid_rules()), encoding="utf-8")
    monkeypatch.setenv("PQC_RISK_RULES", str(path))
    assert component(file="vault/a.py")["oman_data_classification"] == "SECRET"
    assert component(file="other/a.py")["oman_data_classification"] == "OPEN"


@pytest.mark.parametrize("change,message", [
    ({"version": 2}, "version"),
    ({"classifications": {"SECRET": 11}}, "classifications.SECRET"),
    ({"classifications": {"SECRET": True}}, "classifications.SECRET"),
    ({"exposures": {"wan": float("nan")}}, "exposures.wan"),
    ({"exposures": None}, "exposures"),
    ({"default": None}, "default"),
    ({"default": {"classification": "NOPE", "exposure": "wan"}}, "unknown classification 'NOPE'"),
    ({"rules": {"a": 1}}, "must be a list"),
    ({"rules": [{"classification": "OPEN", "exposure": "wan"}]}, "rule 1: 'paths'"),
    ({"rules": [{"paths": "*/a/*", "classification": "OPEN", "exposure": "wan"}]}, "rule 1: 'paths'"),
])
def test_bad_rules_give_clear_errors(change, message):
    with pytest.raises(RulesError, match=message):
        parse_rules({**valid_rules(), **change})


def test_unreadable_rules_files_give_clear_errors(tmp_path):
    with pytest.raises(RulesError, match="cannot read"):
        load_rules(tmp_path / "missing.yaml")
    broken = tmp_path / "broken.yaml"
    broken.write_text("a: [", encoding="utf-8")
    with pytest.raises(RulesError, match="not valid YAML"):
        load_rules(broken)
