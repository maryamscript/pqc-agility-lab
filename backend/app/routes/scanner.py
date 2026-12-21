
import yaml

from fastapi import APIRouter, HTTPException

from app.models import ScanRequest

from app.scanner.dispatch import SourceTooComplex, scan_text

from app.risk.cbom import create_cbom, create_policy


router = APIRouter(tags=["Scanner"])


@router.post("/scan")
def scan_source(request: ScanRequest):

    # ----------------------------------------------------------
    # Shared scanner (syntax tree for Python and C/C++)
    # ----------------------------------------------------------

    try:

        findings = scan_text(
            request.source_code,
            request.filename,
            request.language
        )

    except SyntaxError as error:

        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid Python syntax "
                f"at line {error.lineno}"
            )
        )

    except SourceTooComplex as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    # ----------------------------------------------------------
    # Shared CBOM and risk engine
    # ----------------------------------------------------------

    cbom = create_cbom(findings)

    # ----------------------------------------------------------
    # Shared policy generator
    # ----------------------------------------------------------

    policy = create_policy(cbom)

    policy_yaml = yaml.safe_dump(
        policy,
        sort_keys=False
    )

    # ----------------------------------------------------------
    # API response
    # ----------------------------------------------------------

    return {
        "status": "success",
        "filename": request.filename,
        "language": request.language,
        "cbom": cbom,
        "policy": policy,
        "policy_yaml": policy_yaml
    }
