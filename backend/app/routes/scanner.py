
import ast
import yaml

from fastapi import APIRouter, HTTPException

from app.models import ScanRequest

from app.scanner.python_ast import CryptoScanner
from app.scanner.cpp_analyzer import scan_cpp_source

from app.risk.cbom import create_cbom, create_policy


router = APIRouter(tags=["Scanner"])


@router.post("/scan")
def scan_source(request: ScanRequest):

    # ----------------------------------------------------------
    # Python scanner
    # ----------------------------------------------------------

    if request.language == "python":

        try:

            tree = ast.parse(
                request.source_code,
                filename=request.filename
            )

            scanner = CryptoScanner(request.filename)

            scanner.visit(tree)

        except SyntaxError as error:

            raise HTTPException(
                status_code=400,
                detail=(
                    f"Invalid Python syntax "
                    f"at line {error.lineno}"
                )
            )

        except RecursionError:

            raise HTTPException(
                status_code=400,
                detail="Source is nested too deeply to analyse"
            )

        findings = scanner.findings

    # ----------------------------------------------------------
    # C++ scanner
    # ----------------------------------------------------------

    elif request.language == "cpp":

        findings = scan_cpp_source(
            request.source_code,
            request.filename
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
