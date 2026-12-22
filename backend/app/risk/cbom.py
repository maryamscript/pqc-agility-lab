
import json
import yaml

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.scanner.python_ast import CryptoFinding
from app.risk.rules import RiskRules, load_rules
from app.risk.scoring import (
    LEVEL_THRESHOLDS,
    NOT_QUANTUM_BROKEN,
    QUANTUM_BROKEN,
    RiskInput,
    algorithm_weight,
    calculate_risk,
    classify_risk,
)


# --------------------------------------------------------------
# Project output directory
# --------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[3]
GENERATED_DIR = PROJECT_ROOT / "generated"


# --------------------------------------------------------------
# Purpose and replacement
# --------------------------------------------------------------

# These algorithms can only be used for one thing.
FIXED_PURPOSE = {"DH": "key_establishment", "DSA": "signature"}

REPLACEMENT = {
    "key_establishment": "ML-KEM-768 (FIPS 203)",
    "signature": "ML-DSA-65 (FIPS 204)",
    "unknown": (
        "Review: ML-KEM-768 (FIPS 203) for key establishment, "
        "ML-DSA-65 (FIPS 204) for signatures"
    ),
}


def get_purpose(finding: CryptoFinding) -> str:

    if finding.purpose in ("key_establishment", "signature"):
        return finding.purpose

    return FIXED_PURPOSE.get(finding.primitive, "unknown")


# --------------------------------------------------------------
# CBOM creation
# --------------------------------------------------------------

def create_cbom(
    findings: list[CryptoFinding],
    data_value: float | None = None,
    exposure_weight: float | None = None,
    rules: RiskRules | None = None,
) -> dict[str, Any]:
    """
    Convert scanner findings into a Cryptography
    Bill of Materials (CBOM).

    data_value (0 to 100) and exposure_weight (0 to 10) override what the
    rules file says about each path. They are scaled onto the risk model's
    V_data (0 to 10) and W_exp (0 to 0.5).
    """

    rules = rules or load_rules()

    # Numbered by position in the code, so the same input gives the same IDs.
    by_position = sorted(
        range(len(findings)),
        key=lambda i: (findings[i].file, findings[i].line, findings[i].column),
    )
    asset_ids = {
        index: f"CRYPTO-ASSET-{number:03d}"
        for number, index in enumerate(by_position, 1)
    }

    components = []

    for index, finding in enumerate(findings):

        context = rules.context_for(finding.file)
        purpose = get_purpose(finding)

        risk_score = calculate_risk(
            RiskInput(
                crypto_strength=QUANTUM_BROKEN
                if finding.quantum_vulnerable
                else NOT_QUANTUM_BROKEN,
                algorithm_weight=algorithm_weight(
                    finding.primitive, finding.key_size, purpose
                ),
                data_value=context.data_value
                if data_value is None
                else data_value / 10,
                exposure_weight=context.exposure_weight
                if exposure_weight is None
                else exposure_weight / 20,
            )
        )
        risk_level = classify_risk(risk_score)

        components.append({
            "asset_id": asset_ids[index],
            "file": finding.file,
            "line": finding.line,
            "column": finding.column,
            "primitive": finding.primitive,
            "library": finding.library,
            "key_size": finding.key_size,
            "curve": finding.curve,
            "quantum_vulnerable": finding.quantum_vulnerable,
            "evidence": finding.evidence,
            "usage": finding.usage,
            "purpose": purpose,
            "exposure": context.exposure
            if exposure_weight is None
            else "custom",
            "risk": {
                "score": risk_score,
                "level": risk_level,
            },

            # The names used in the project report. They repeat the values
            # above; the short names stay because the website reads them.
            "file_path": finding.file,
            "line_number": finding.line,
            "detected_primitive": finding.primitive,
            "key_length_bits": finding.key_size,
            "quantum_risk_level": risk_level,
            "oman_data_classification": context.classification
            if data_value is None
            else "CUSTOM",
            "calculated_risk_score": risk_score,
            "recommended_pqc_replacement": REPLACEMENT[purpose]
            if finding.quantum_vulnerable
            else None,
        })

    levels = Counter(c["quantum_risk_level"] for c in components)

    return {
        "cbom_version": "1.1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_findings": len(findings),
            "quantum_vulnerable": sum(
                finding.quantum_vulnerable
                for finding in findings
            ),
            "by_level": {level: levels[level] for level, _ in LEVEL_THRESHOLDS},
            "by_usage": dict(Counter(c["usage"] for c in components)),
            "by_classification": dict(
                Counter(c["oman_data_classification"] for c in components)
            ),
        },
        "components": components,
    }


# --------------------------------------------------------------
# Save CBOM as JSON
# --------------------------------------------------------------

def save_cbom(
    cbom: dict[str, Any],
    output_path: str | Path = GENERATED_DIR / "cbom.json",
) -> None:
    """
    Save the CBOM as a formatted JSON file.
    """

    path = Path(output_path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open("w", encoding="utf-8") as output_file:

        json.dump(
            cbom,
            output_file,
            indent=2,
        )

    print(f"CBOM written to: {path}")


# --------------------------------------------------------------
# Crypto-agility policy creation
# --------------------------------------------------------------

def create_policy(
    cbom: dict[str, Any],
) -> dict[str, Any]:
    """
    Create a crypto-agility policy from CBOM findings.

    This function returns a policy dictionary without
    writing anything to disk.
    """

    vulnerable_count = cbom["summary"]["quantum_vulnerable"]

    # A file nobody could read may hold a key, so it does not count as clean
    if vulnerable_count > 0 or cbom.get("skipped_files"):
        crypto_mode = "PQC_HYBRID"
    else:
        crypto_mode = "CLASSICAL"

    # RSA and ECC are always listed; DH and DSA only when they were found.
    found = {
        component["primitive"]
        for component in cbom["components"]
        if component["quantum_vulnerable"]
    }

    advice = {}

    for primitive in ("RSA", "ECC", "DH", "DSA"):

        if primitive in FIXED_PURPOSE and primitive not in found:
            continue

        entry = {"action": "review_and_migrate"}

        if FIXED_PURPOSE.get(primitive) != "signature":
            entry["key_establishment"] = "ML-KEM-768"

        if FIXED_PURPOSE.get(primitive) != "key_establishment":
            entry["signature"] = "ML-DSA"

        advice[primitive] = entry

    policy = {
        "version": 1,
        "crypto_mode": crypto_mode,

        "pqc": {
            "algorithm": "ML-KEM-768",
        },

        "classical": {
            "enabled": True,
            "fallback": False,
        },

        "policy": advice,
    }

    return policy


# --------------------------------------------------------------
# Save crypto-agility policy as YAML
# --------------------------------------------------------------

def generate_policy(
    cbom: dict[str, Any],
    output_path: str | Path = GENERATED_DIR / "config.yaml",
) -> None:
    """
    Generate a crypto-agility policy and save it
    as a YAML configuration file.
    """

    policy = create_policy(cbom)

    path = Path(output_path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open("w", encoding="utf-8") as output_file:

        yaml.safe_dump(
            policy,
            output_file,
            sort_keys=False,
        )

    print(f"Policy written to: {path}")
