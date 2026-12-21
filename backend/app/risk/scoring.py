"""
Risk model:  R = (S_crypto x W_alg) + (V_data x W_exp),  from 0 to 10.

    S_crypto  0 to 10   how badly a quantum computer breaks the algorithm
    W_alg     0 to 0.5  how urgent this algorithm, key size and purpose is
    V_data    0 to 10   how valuable the protected data is
    W_exp     0 to 0.5  how easily an attacker can record that data

Each half contributes at most 5 points. The weights are a project heuristic,
not an industry standard, and are not validated against real incidents.
"""

from dataclasses import dataclass
from typing import Optional


MAX_VALUE = 10.0
MAX_WEIGHT = 0.5

QUANTUM_BROKEN = 10.0
NOT_QUANTUM_BROKEN = 2.0

# Traffic recorded today can be decrypted later, but a signature can only be
# forged once a quantum computer exists, so signatures are less urgent.
SIGNATURE_FACTOR = 0.7


@dataclass
class RiskInput:
    """
    Inputs used by the PQC-Agility-Lab risk model.
    """

    crypto_strength: float
    algorithm_weight: float
    data_value: float
    exposure_weight: float

    def __post_init__(self):
        for name, maximum in (
            ("crypto_strength", MAX_VALUE),
            ("algorithm_weight", MAX_WEIGHT),
            ("data_value", MAX_VALUE),
            ("exposure_weight", MAX_WEIGHT),
        ):
            if not 0 <= getattr(self, name) <= maximum:
                raise ValueError(f"{name} must be from 0 to {maximum:g}")


def algorithm_weight(
    primitive: str,
    key_size: Optional[int],
    purpose: str,
) -> float:
    """
    W_alg. An unknown key size counts as the weakest, and an unknown purpose
    counts as key establishment, so missing information never lowers a score.

    Key size expresses MIGRATION PRIORITY, not quantum resistance: Shor's
    algorithm breaks RSA-4096 as surely as RSA-2048. Smaller keys go first
    because classical attacks reach them sooner too.
    """

    weight = MAX_WEIGHT

    if primitive in ("RSA", "DH", "DSA") and key_size is not None:
        if key_size > 3072:
            weight = 0.3
        elif key_size > 2048:
            weight = 0.4

    if purpose == "signature":
        weight *= SIGNATURE_FACTOR

    return weight


def calculate_risk(inputs: RiskInput) -> float:
    """
    Project-specific risk formula:

        Risk = (S_crypto x W_alg) + (V_data x W_exp)
    """

    risk = (
        inputs.crypto_strength * inputs.algorithm_weight
        + inputs.data_value * inputs.exposure_weight
    )

    return round(risk, 2)


LEVEL_THRESHOLDS = (("CRITICAL", 8.0), ("HIGH", 6.0), ("MEDIUM", 4.0), ("LOW", 0.0))


def classify_risk(score: float) -> str:
    """
    Convert a numerical score into a simple severity category.
    """

    for level, minimum in LEVEL_THRESHOLDS:
        if score >= minimum:
            return level

    return "LOW"
