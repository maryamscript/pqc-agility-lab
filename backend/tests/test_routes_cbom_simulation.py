"""
Tests for /cbom, /simulation and /benchmark.

They build their own FastAPI app, so they pass whether or not the routers
have been added to app/main.py yet.
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routes.benchmark import router as benchmark_router
from app.routes.cbom import router as cbom_router
from app.routes.simulation import router as simulation_router

app = FastAPI()
for router in (cbom_router, simulation_router, benchmark_router):
    app.include_router(router)

client = TestClient(app)

PY = "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
CPP = "EVP_RSA_gen(3072);\n"
DEEP = "x = " + "1+" * 40000 + "1\n"   # makes Python hit its recursion limit


# ---------------------------------------------------------------- /cbom
def test_cbom_python():
    r = client.post("/cbom", json={"source_code": PY})
    assert r.status_code == 200
    assert r.json()["cbom"]["summary"]["quantum_vulnerable"] == 1
    assert "PQC_HYBRID" in r.json()["policy_yaml"]


def test_cbom_cpp_uses_the_extended_rules():
    r = client.post("/cbom", json={"source_code": CPP, "language": "cpp", "filename": "a.cpp"})
    assert r.status_code == 200
    assert r.json()["cbom"]["components"][0]["key_size"] == 3072


def test_cbom_custom_risk_inputs_change_the_score():
    base = client.post("/cbom", json={"source_code": PY}).json()
    high = client.post("/cbom", json={"source_code": PY, "data_value": 100}).json()
    assert (high["cbom"]["components"][0]["risk"]["score"]
            > base["cbom"]["components"][0]["risk"]["score"])


def test_cbom_uses_the_filename_to_apply_the_rules():
    body = {"source_code": PY, "filename": "transport/keys.py"}
    c = client.post("/cbom", json=body).json()["cbom"]["components"][0]
    assert c["oman_data_classification"] == "SENSITIVE" and c["risk"]["level"] == "CRITICAL"


def test_cbom_accepts_the_full_input_ranges():
    for data_value, exposure, score in ((0, 0, 5), (100, 10, 10)):
        r = client.post("/cbom", json={"source_code": PY, "data_value": data_value,
                                       "exposure_weight": exposure})
        assert r.json()["cbom"]["components"][0]["risk"]["score"] == score
    assert client.post("/cbom", json={"source_code": PY, "data_value": 101}).status_code == 422


def test_cbom_clean_code_gives_classical_policy():
    r = client.post("/cbom", json={"source_code": "x = 1\n"})
    assert r.json()["policy"]["crypto_mode"] == "CLASSICAL"


def test_cbom_rejects_bad_input():
    assert client.post("/cbom", json={"source_code": ""}).status_code == 422
    assert client.post("/cbom", json={"source_code": "x" * 100001}).status_code == 422
    assert client.post("/cbom", json={"source_code": PY, "language": "java"}).status_code == 422
    r = client.post("/cbom", json={"source_code": "def ("})
    assert r.status_code == 400 and "line 1" in r.json()["detail"]


# ---------------------------------------------------------- /simulation
def test_simulation_from_source():
    r = client.post("/simulation", json={"source_code": PY, "years_to_crqc": 15})
    assert r.status_code == 200
    assert r.json()["migration_plan"]["vulnerable_components"] == 1
    assert "at_risk" in r.json()["assessment"]


def test_simulation_from_component_count():
    r = client.post("/simulation", json={"vulnerable_components": 10, "components_per_year": 1,
                                         "shelf_life_years": 10, "years_to_crqc": 15})
    assert r.json()["assessment"]["at_risk"] is True


def test_simulation_needs_a_source_of_components():
    assert client.post("/simulation", json={}).status_code == 422


# ----------------------------------------------------------- robustness
def test_deeply_nested_code_is_a_400_not_a_500():
    for path in ("/cbom", "/simulation"):
        r = client.post(path, json={"source_code": DEEP})
        assert r.status_code == 400, path
        assert "nested too deeply" in r.json()["detail"]


# ----------------------------------------------------------- /benchmark
def test_benchmark_endpoint():
    r = client.get("/benchmark?repeats=1")
    assert r.status_code == 200
    assert r.json()["accuracy"]["by_scanner"]["python"]["f1"] == 1.0
