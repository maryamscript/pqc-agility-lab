from typing import Literal, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, model_validator

from app.models import NO_NUL
from app.risk.cbom import create_cbom
from app.risk.simulation import run_simulation
from app.scanner.dispatch import SourceTooComplex, scan_text

router = APIRouter(tags=["Simulation"])


class SimulationRequest(BaseModel):
    """Inputs for the harvest-now-decrypt-later (Mosca) simulation."""

    source_code: Optional[str] = Field(default=None, max_length=100000)
    filename: str = Field(default="submitted.py", max_length=255, pattern=NO_NUL)
    language: Literal["python", "cpp"] = "python"

    # Used only when no source code is submitted.
    vulnerable_components: Optional[int] = Field(default=None, ge=0, le=100000)

    shelf_life_years: float = Field(default=10.0, ge=0, le=100)
    years_to_crqc: float = Field(default=15.0, ge=0, le=100)
    # At least one key in ten years: a slower rate only makes a huge reply.
    components_per_year: float = Field(default=2.0, ge=0.1, le=100000)

    @model_validator(mode="after")
    def need_a_source_of_components(self):
        if not self.source_code and self.vulnerable_components is None:
            raise ValueError("Provide source_code or vulnerable_components.")
        return self


@router.post("/simulation")
def simulate(request: SimulationRequest):
    """
    Harvest-now-decrypt-later simulation (Mosca's inequality).

    Send source code to derive the migration plan from real findings, or
    send vulnerable_components to skip scanning.
    """

    components = None

    if request.source_code:
        try:
            findings = scan_text(
                request.source_code, request.filename, request.language
            )
        except SyntaxError as error:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid Python syntax at line {error.lineno}",
            )
        except SourceTooComplex as error:
            raise HTTPException(status_code=400, detail=str(error))

        components = create_cbom(findings)["components"]

    return run_simulation(
        components=components,
        vulnerable_components=request.vulnerable_components,
        shelf_life_years=request.shelf_life_years,
        years_to_crqc=request.years_to_crqc,
        components_per_year=request.components_per_year,
    )
