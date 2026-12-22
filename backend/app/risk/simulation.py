"""
Harvest-now-decrypt-later simulation based on Mosca's inequality.

    X = years the data must stay confidential        (shelf life)
    Y = years needed to migrate to post-quantum crypto
    Z = years until a cryptographically relevant quantum computer (CRQC)

    If X + Y > Z, data protected today can be recorded now and decrypted
    once a CRQC exists: the organisation is already "at risk".

Z is an ASSUMPTION supplied by the user, not a prediction made by this tool.
"""

import math
from typing import Any


def mosca_assessment(
    shelf_life_years: float,
    migration_years: float,
    years_to_crqc: float,
) -> dict[str, Any]:
    """Evaluate Mosca's inequality X + Y > Z."""

    required = shelf_life_years + migration_years
    slack = years_to_crqc - required

    return {
        "shelf_life_years": shelf_life_years,
        "migration_years": migration_years,
        "years_to_crqc": years_to_crqc,
        "years_required_for_safety": round(required, 2),
        "slack_years": round(slack, 2),
        "at_risk": required > years_to_crqc,
        "exposure_years": round(max(0.0, required - years_to_crqc), 2),
    }


def migration_plan(
    components: list[dict[str, Any]],
    components_per_year: float,
) -> dict[str, Any]:
    """
    Order components by risk (highest first) and migrate a fixed number
    per year.  Returns the yearly schedule and the total migration time.
    """

    vulnerable = [c for c in components if c.get("quantum_vulnerable")]
    vulnerable.sort(key=lambda c: c["risk"]["score"], reverse=True)

    total = len(vulnerable)
    years_needed = math.ceil(total / components_per_year - 1e-9) if total else 0

    schedule = []
    remaining_score = sum(c["risk"]["score"] for c in vulnerable)
    index = 0

    for year in range(1, years_needed + 1):
        # Keys finished by the end of this year: floor(year * rate). A rate of
        # 2.5 a year gives 2, 5, 7 keys done after years 1, 2, 3, so no key is
        # lost when the rate is not a whole number.
        target = min(total, math.floor(year * components_per_year + 1e-9))
        batch = vulnerable[index:target]
        index = target
        remaining_score -= sum(c["risk"]["score"] for c in batch)

        schedule.append(
            {
                "year": year,
                "migrated": [
                    {
                        "file": c["file"],
                        "line": c["line"],
                        "primitive": c["primitive"],
                        "risk_level": c["risk"]["level"],
                    }
                    for c in batch
                ],
                "remaining_components": total - index,
                "remaining_risk_score": round(max(0.0, remaining_score), 2),
            }
        )

    return {
        "vulnerable_components": total,
        "components_per_year": components_per_year,
        "years_needed": years_needed,
        "schedule": schedule,
    }


def run_simulation(
    components: list[dict[str, Any]] | None,
    vulnerable_components: int | None,
    shelf_life_years: float,
    years_to_crqc: float,
    components_per_year: float,
) -> dict[str, Any]:
    """Combine the migration plan with Mosca's inequality."""

    if components is not None:
        plan = migration_plan(components, components_per_year)
        migration_years = float(plan["years_needed"])
    else:
        count = vulnerable_components or 0
        migration_years = float(math.ceil(count / components_per_year - 1e-9)) if count else 0.0
        plan = {
            "vulnerable_components": count,
            "components_per_year": components_per_year,
            "years_needed": int(migration_years),
            "schedule": [],
        }

    return {
        "assessment": mosca_assessment(
            shelf_life_years, migration_years, years_to_crqc
        ),
        "migration_plan": plan,
        "note": (
            "years_to_crqc is a user-supplied assumption, not a prediction."
        ),
    }
