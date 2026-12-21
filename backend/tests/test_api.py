
import yaml

from fastapi.testclient import TestClient
from app.main import app


client = TestClient(app)


# --------------------------------------------------------------
# Test 1: Backend health
# --------------------------------------------------------------

def test_health():

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


# --------------------------------------------------------------
# Test 2: Quantum-vulnerable cryptography
# --------------------------------------------------------------

def test_vulnerable_code():

    source_code = """
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import ec

rsa_key = RSA.generate(2048)
ecc_key = ec.generate_private_key(ec.SECP256R1())
"""

    response = client.post(
        "/scan",
        json={
            "filename": "vulnerable.py",
            "source_code": source_code
        }
    )

    assert response.status_code == 200

    result = response.json()

    assert result["status"] == "success"

    assert result["cbom"]["summary"]["total_findings"] == 2

    assert result["cbom"]["summary"]["quantum_vulnerable"] == 2

    assert result["policy"]["crypto_mode"] == "PQC_HYBRID"

    assert result["policy"]["pqc"]["algorithm"] == "ML-KEM-768"

    assert result["policy"]["classical"]["fallback"] is False

    for component in result["cbom"]["components"]:

        assert component["risk"]["score"] == 35.0
        assert component["risk"]["level"] == "CRITICAL"


# --------------------------------------------------------------
# Test 3: Code without detected cryptography
# --------------------------------------------------------------

def test_no_crypto():

    response = client.post(
        "/scan",
        json={
            "filename": "ordinary.py",
            "source_code": "print('Hello World')"
        }
    )

    assert response.status_code == 200

    result = response.json()

    assert result["cbom"]["summary"]["total_findings"] == 0

    assert result["cbom"]["summary"]["quantum_vulnerable"] == 0

    assert result["policy"]["crypto_mode"] == "CLASSICAL"


# --------------------------------------------------------------
# Test 4: Invalid Python syntax
# --------------------------------------------------------------

def test_invalid_syntax():

    response = client.post(
        "/scan",
        json={
            "filename": "invalid.py",
            "source_code": "def broken("
        }
    )

    assert response.status_code == 400


# --------------------------------------------------------------
# Test 4b: Deeply nested Python is a clean 400, not a 500
# --------------------------------------------------------------

def test_deeply_nested_python_is_a_400():

    response = client.post(
        "/scan",
        json={
            "filename": "nested.py",
            "source_code": "x = " + "1+" * 40000 + "1\n"
        }
    )

    assert response.status_code == 400

    assert "nested too deeply" in response.json()["detail"]

def test_empty_source():

    response = client.post(
        "/scan",
        json={
            "filename": "empty.py",
            "source_code": ""
        }
    )

    assert response.status_code == 422


# --------------------------------------------------------------
# Test 6: YAML policy consistency
# --------------------------------------------------------------

def test_policy_yaml():

    response = client.post(
        "/scan",
        json={
            "filename": "test.py",
            "source_code": (
                "from Crypto.PublicKey import RSA\n"
                "key = RSA.generate(2048)"
            )
        }
    )

    assert response.status_code == 200

    result = response.json()

    parsed_yaml = yaml.safe_load(result["policy_yaml"])

    assert parsed_yaml == result["policy"]



# --------------------------------------------------------------
# Test 7: /scan uses the same syntax-tree scanner as /cbom
# --------------------------------------------------------------

def test_scan_finds_calls_the_old_two_rules_missed():

    response = client.post(
        "/scan",
        json={
            "filename": "keys.cpp",
            "language": "cpp",
            "source_code": "void f() { EVP_RSA_gen(3072); }"
        }
    )

    components = response.json()["cbom"]["components"]

    assert [c["key_size"] for c in components] == [3072]
