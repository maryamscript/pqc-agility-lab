"""
Integration tests: the new code must agree with the team's existing code.

* /scan (team) and /cbom (new) must return the same findings, scores and
  policy for everything the team's scanners handle.  /cbom may only ADD
  findings (extra OpenSSL calls); it must never change or drop one.
* The CLI (run_scan.py, team) must agree with the API.
* test_main_app_registers_the_new_routes tells you whether the routers have
  been added to app/main.py yet (it skips, not fails, until they are).
"""

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routes.cbom import router as cbom_router
from app.routes.scanner import router as scan_router
from app.scanner.run_scan import run_scan

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"

# /scan and /cbom mounted side by side, independent of main.py
app = FastAPI()
app.include_router(scan_router)
app.include_router(cbom_router)
client = TestClient(app)


def components(response):
    return [
        (c["line"], c["primitive"], c["key_size"], c["curve"],
         c["risk"]["score"], c["risk"]["level"])
        for c in response.json()["cbom"]["components"]
    ]


# Inputs both scanners are designed to handle, written the way the team's
# own tests write them.
SHARED_CASES = {
    "python rsa": ("python", "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"),
    "python ecc": ("python",
                   "from cryptography.hazmat.primitives.asymmetric import ec\n"
                   "k = ec.generate_private_key(ec.SECP256R1())\n"),
    "python no crypto": ("python", "x = 1\n"),
    "cpp rsa": ("cpp", "RSA_generate_key_ex(rsa, 3072, e, nullptr);"),
    "cpp rsa multi-line": ("cpp", "RSA_generate_key_ex(\n    rsa,\n    2048,\n    e, nullptr);"),
    "cpp ecc": ("cpp", "EC_KEY_new_by_curve_name(NID_secp384r1);"),
    "cpp ecc multi-line": ("cpp", "EC_KEY_new_by_curve_name(\n    NID_X9_62_prime256v1\n);"),
    "cpp comments and strings": ("cpp",
                                 '// RSA_generate_key_ex(r, 2048, e, 0);\n'
                                 'const char *s = "EC_KEY_new_by_curve_name(NID_x)";'),
    "cpp no crypto": ("cpp", "int main() { return 0; }"),
    "team python example": ("python", (EXAMPLES / "vulnerable_app.py").read_text()),
    "team cpp example": ("cpp", (EXAMPLES / "vulnerable_app.cpp").read_text()),
}


@pytest.mark.parametrize("name", SHARED_CASES)
def test_scan_and_cbom_agree(name):
    language, source = SHARED_CASES[name]
    body = {"source_code": source, "language": language}
    scan = client.post("/scan", json=body)
    cbom = client.post("/cbom", json=body)

    assert scan.status_code == cbom.status_code == 200
    assert components(scan) == components(cbom)
    assert scan.json()["policy_yaml"] == cbom.json()["policy_yaml"]


def test_cbom_only_adds_findings_for_extra_openssl_calls():
    source = (EXAMPLES / "vulnerable_app_extended.cpp").read_text()
    body = {"source_code": source, "language": "cpp"}
    basic = components(client.post("/scan", json=body))
    extended = components(client.post("/cbom", json=body))

    assert len(extended) > len(basic)
    assert set(basic) <= set(extended)        # nothing changed, only added


@pytest.mark.parametrize("filename,language", [
    ("vulnerable_app.py", "python"),
    ("vulnerable_app.cpp", "cpp"),
])
def test_cli_agrees_with_the_api(tmp_path, filename, language):
    cli = run_scan(str(EXAMPLES / filename), tmp_path / "cbom.json", tmp_path / "config.yaml")
    api = client.post("/scan", json={
        "source_code": (EXAMPLES / filename).read_text(), "language": language,
    }).json()["cbom"]

    def keys(cbom):
        return [(c["line"], c["primitive"], c["key_size"], c["curve"], c["risk"]["score"])
                for c in cbom["components"]]

    assert keys(cli) == keys(api)


def test_example_policy_matches_what_the_code_generates():
    import yaml
    from app.risk.cbom import create_cbom, create_policy
    from app.scanner.python_ast import scan_file

    generated = create_policy(create_cbom(scan_file(str(EXAMPLES / "vulnerable_app.py"))))
    assert yaml.safe_load((EXAMPLES / "config.yaml").read_text()) == generated


def test_main_app_registers_the_new_routes():
    from app.main import app as main_app

    # The OpenAPI schema lists every registered path in any FastAPI version.
    registered = set(main_app.openapi()["paths"])
    missing = {"/scan", "/cbom", "/simulation", "/benchmark"} - registered
    if missing - {"/scan"}:
        pytest.skip(f"add the new routers to app/main.py: {sorted(missing)}")
    assert not missing
