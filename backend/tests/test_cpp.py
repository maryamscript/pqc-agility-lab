
import yaml

from fastapi.testclient import TestClient

from app.main import app
from app.scanner.cpp_analyzer import scan_cpp_source


client = TestClient(app)


# --------------------------------------------------------------
# Test 1: RSA detection
# --------------------------------------------------------------

def test_cpp_rsa():

    source_code = """
RSA_generate_key_ex(rsa, 2048, exponent, nullptr);
"""

    findings = scan_cpp_source(
        source_code,
        "rsa.cpp"
    )

    assert len(findings) == 1
    assert findings[0].primitive == "RSA"
    assert findings[0].library == "OpenSSL"
    assert findings[0].key_size == 2048
    assert findings[0].quantum_vulnerable is True


# --------------------------------------------------------------
# Test 2: ECC detection
# --------------------------------------------------------------

def test_cpp_ecc():

    source_code = """
EC_KEY* key = EC_KEY_new_by_curve_name(
    NID_X9_62_prime256v1
);
"""

    findings = scan_cpp_source(
        source_code,
        "ecc.cpp"
    )

    assert len(findings) == 1
    assert findings[0].primitive == "ECC"
    assert findings[0].library == "OpenSSL"
    assert findings[0].curve == "NID_X9_62_prime256v1"
    assert findings[0].quantum_vulnerable is True


# --------------------------------------------------------------
# Test 3: Ignore comments and strings
# --------------------------------------------------------------

def test_cpp_ignore_comments():

    source_code = """
// RSA_generate_key_ex(rsa, 2048, exponent, nullptr);

/*
EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
*/

const char* text = "RSA_generate_key_ex(rsa, 2048)";
"""

    findings = scan_cpp_source(
        source_code,
        "comments.cpp"
    )

    assert len(findings) == 0


# --------------------------------------------------------------
# Test 4: Ordinary C++ code
# --------------------------------------------------------------

def test_cpp_no_crypto():

    source_code = """
#include <iostream>

int main() {
    std::cout << "Hello World";
    return 0;
}
"""

    response = client.post(
        "/scan",
        json={
            "filename": "ordinary.cpp",
            "language": "cpp",
            "source_code": source_code
        }
    )

    assert response.status_code == 200

    result = response.json()

    assert result["language"] == "cpp"
    assert result["cbom"]["summary"]["total_findings"] == 0
    assert result["policy"]["crypto_mode"] == "CLASSICAL"


# --------------------------------------------------------------
# Test 5: Complete C++ API pipeline
# --------------------------------------------------------------

def test_cpp_api():

    source_code = """
RSA_generate_key_ex(rsa, 2048, exponent, nullptr);

EC_KEY* key = EC_KEY_new_by_curve_name(
    NID_X9_62_prime256v1
);
"""

    response = client.post(
        "/scan",
        json={
            "filename": "vulnerable.cpp",
            "language": "cpp",
            "source_code": source_code
        }
    )

    assert response.status_code == 200

    result = response.json()

    assert result["status"] == "success"
    assert result["language"] == "cpp"

    assert result["cbom"]["summary"]["total_findings"] == 2

    assert result["cbom"]["summary"]["quantum_vulnerable"] == 2

    assert result["policy"]["crypto_mode"] == "PQC_HYBRID"

    assert result["policy"]["pqc"]["algorithm"] == "ML-KEM-768"

    assert result["policy"]["classical"]["fallback"] is False

    for component in result["cbom"]["components"]:

        assert component["risk"]["score"] == 35.0
        assert component["risk"]["level"] == "CRITICAL"

    parsed_yaml = yaml.safe_load(result["policy_yaml"])

    assert parsed_yaml == result["policy"]


# --------------------------------------------------------------
# Test 6: Unsupported programming language
# --------------------------------------------------------------

def test_unsupported_language():

    response = client.post(
        "/scan",
        json={
            "filename": "example.java",
            "language": "java",
            "source_code": "public class Example {}"
        }
    )

    assert response.status_code == 422
