from fastapi import APIRouter, HTTPException
import yaml
from pydantic import Field

from app.models import ScanRequest
from app.risk.cbom import create_cbom, create_policy
from app.scanner.dispatch import SourceTooComplex, scan_text

router = APIRouter(tags=["CBOM"])


class CbomRequest(ScanRequest):
    """Same input as /scan, plus the risk-model inputs.

    When they are left out, the risk rules decide from the filename.
    """

    data_value: float | None = Field(default=None, ge=0, le=100)
    exposure_weight: float | None = Field(default=None, ge=0, le=10)


@router.post("/cbom")
def build_cbom(request: CbomRequest):
    """
    Scan source and return the CBOM and policy, like /scan, but:
      * C/C++ uses the extended rule set (more OpenSSL calls, multi-line
        calls), and
      * the risk model inputs (data_value, exposure_weight) can be set.
    """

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

    cbom = create_cbom(
        findings,
        data_value=request.data_value,
        exposure_weight=request.exposure_weight,
    )
    policy = create_policy(cbom)

    return {
        "status": "success",
        "filename": request.filename,
        "language": request.language,
        "cbom": cbom,
        "policy": policy,
        "policy_yaml": yaml.safe_dump(policy, sort_keys=False),
    }
