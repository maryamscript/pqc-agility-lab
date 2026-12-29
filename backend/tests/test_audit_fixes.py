"""Bugs found by the December 2026 audit, kept as tests so they stay fixed."""

import time

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.risk.simulation import migration_plan, run_simulation
from app.scanner.dispatch import scan_text

client = TestClient(app, raise_server_exceptions=False)
RSA = "from Crypto.PublicKey import RSA\nRSA.generate(2048)\n"

MACROS = "".join(
    f"#define A{level} {'(' * extra}A{level + 1}{')' * extra}\n"
    for level in range(8) for extra in range(6)
) + "#define A8 2048\nvoid f() { RSA_generate_key_ex(r, A0, e, 0); }"

CONTEXTS = ("void f() {" + "c=EVP_PKEY_CTX_new(k,0);EVP_PKEY_sign_init(c);\n" * 2000 + "}")

ANNOTATIONS = (
    "from cryptography.hazmat.primitives.serialization import load_pem_private_key as L\n"
    + 'k:"a"=L(b)\n' * 1500)


@pytest.mark.parametrize("language, source, count", [
    ("cpp", MACROS, 1), ("cpp", CONTEXTS, 2000), ("python", ANNOTATIONS, 1500)])
def test_small_hostile_input_is_fast(language, source, count):
    # These took 9, 5 and 6 seconds.
    start = time.perf_counter()
    assert len(scan_text(source, "x", language)) == count
    assert time.perf_counter() - start < 2


def test_macro_values_are_still_followed():
    assert scan_text(MACROS, "x.cpp", "cpp")[0].key_size == 2048


@pytest.mark.parametrize("language, source, sizes", [
    ("python",
     "from cryptography.hazmat.primitives.asymmetric import rsa, padding\n"
     "k = rsa.generate_private_key(65537, 4096)\n"
     "k.sign(m, padding.PKCS1v15(), h)\n"
     "k.public_key().verify(s, m, padding.PKCS1v15(), h)\n", [4096, 4096, 4096]),
    ("python",
     "from Crypto.PublicKey import RSA\nfrom Crypto.Signature import pkcs1_15\n"
     "k = RSA.generate(3072)\npkcs1_15.new(k)\n", [3072, 3072]),
    ("cpp",
     "void f() { EVP_PKEY* k = EVP_RSA_gen(4096);\nEVP_DigestSignInit(c,0,m,0,k); }",
     [4096, 4096]),
    # Two sizes in one variable: still found, size unknown.
    ("cpp",
     "void f() { if (a) k = EVP_RSA_gen(2048);\nelse k = EVP_RSA_gen(4096);\n"
     "EVP_SignFinal(c,s,&n,k); }", [2048, 4096, None])])
def test_a_known_key_size_follows_the_key(language, source, sizes):
    assert [f.key_size for f in scan_text(source, "x", language)] == sizes


@pytest.mark.parametrize("curve, purpose", [
    ("Ed25519", "signature"), ("X25519", "key_establishment"), ("P-256", "unknown")])
def test_pycryptodome_curve_names_say_the_purpose(curve, purpose):
    source = f"from Crypto.PublicKey import ECC\nECC.generate(curve='{curve}')\n"
    assert scan_text(source)[0].purpose == purpose


def test_both_planners_agree():
    keys = [{"file": "a", "line": 1, "primitive": "RSA", "quantum_vulnerable": True,
             "risk": {"score": 5, "level": "MEDIUM"}}] * 21
    counted = run_simulation(None, 21, 10, 15, 0.7)["migration_plan"]["years_needed"]
    assert migration_plan(keys, 0.7)["years_needed"] == counted == 30


@pytest.mark.parametrize("path", ["/scan", "/cbom", "/simulation"])
@pytest.mark.parametrize("body", [
    '{"source_code": "x = 1", "filename": "a\\u0000.py"}',
    '{"source_code": "x = \\ud800"}',
    '{"source_code": "x = 1", "filename": "\\ud800.py"}'])
def test_broken_text_is_refused_cleanly(path, body):
    response = client.post(path, content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 422 and response.json()["detail"][0]["msg"]


@pytest.mark.parametrize("path, field", [
    ("/cbom", '"data_value": NaN'), ("/cbom", '"exposure_weight": 1e400'),
    ("/simulation", '"shelf_life_years": NaN'), ("/simulation", '"years_to_crqc": 1e400'),
    ("/simulation", '"components_per_year": 1e-320'),
    ("/simulation", '"components_per_year": 0.000001')])
def test_impossible_numbers_are_refused_cleanly(path, field):
    body = '{"source_code": "x = 1", ' + field + "}"
    response = client.post(path, content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 422


def test_absurd_key_size_is_unknown():
    source = RSA.replace("2048", "0x" + "f" * 9000)
    response = client.post("/scan", json={"source_code": source})
    assert response.status_code == 200
    assert response.json()["cbom"]["components"][0]["key_size"] is None


# ---- found when the fixes above were reviewed

PY = ("from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding\n"
      "from cryptography.hazmat.primitives.serialization import load_pem_private_key as L\n")


def found(source, language="python"):
    return [(f.line, f.primitive, f.usage, f.key_size)
            for f in scan_text(source, "x", language)]


def test_one_context_used_for_two_rsa_keys():
    source = ("void f() {\nEVP_PKEY *a = EVP_RSA_gen(2048);\nEVP_PKEY *b = EVP_RSA_gen(4096);\n"
              "ctx = EVP_PKEY_CTX_new(a, NULL);\nEVP_PKEY_sign_init(ctx);\n"
              "ctx = EVP_PKEY_CTX_new(b, NULL);\nEVP_PKEY_encrypt_init(ctx);\n}")
    assert found(source, "cpp")[2:] == [
        (5, "RSA", "signing", None), (7, "RSA", "encryption", None)]


@pytest.mark.parametrize("change", [
    "k = user;", "EVP_PKEY_keygen(ctx, &k);", "k = make_key();", "k = EVP_RSA_gen(1024);"])
def test_c_key_size_is_unknown_if_the_variable_can_hold_another_key(change):
    source = ("void f() { EVP_PKEY *k = NULL; k = EVP_RSA_gen(4096);\nif (x) " + change
              + "\nEVP_DigestSignInit(c, 0, m, 0, k); }")
    uses = [size for line, _, _, size in found(source, "cpp") if line == 3]
    assert uses in ([None], [])         # never 4096


@pytest.mark.parametrize("source", [
    # The size is a parameter, although the class or module has the same name.
    "class A:\n    bits = 4096\n    def __init__(self, bits):\n"
    "        self.k = rsa.generate_private_key(65537, bits)\n"
    "    def s(self):\n        self.k.sign(m, padding.PKCS1v15(), h)\n",
    "bits = 4096\ndef setup(bits):\n    global k\n"
    "    k = rsa.generate_private_key(65537, bits)\nk.sign(m, padding.PKCS1v15(), h)\n",
    # Another function replaces the key.
    "def f():\n    k = rsa.generate_private_key(65537, 4096)\n    def g():\n"
    "        nonlocal k\n        k = rsa.generate_private_key(65537, 1024)\n    g()\n"
    "    k.sign(m, padding.PKCS1v15(), h)\n"])
def test_python_key_size_is_never_borrowed_from_another_name(source):
    assert found(PY + source)[-1][2:] == ("signing", None)


def test_python_local_size_follows_the_key():
    source = ("class A:\n    def __init__(self):\n        bits = 4096\n"
              "        self.k = rsa.generate_private_key(65537, bits)\n"
              "    def s(self):\n        self.k.sign(m, padding.PKCS1v15(), h)\n")
    assert [size for *_, size in found(PY + source)] == [4096, 4096]


@pytest.mark.parametrize("first, use, loaded", [
    ("rsa.generate_private_key(65537, 2048)", "k.sign(m)", ("UNKNOWN", None)),
    ("rsa.generate_private_key(65537, 2048)", "k.sign(m, ec.ECDSA(h))", ("ECC", None)),
    ("ec.generate_private_key(ec.SECP256R1())", "k.sign(m, ec.ECDSA(h))", ("ECC", None))])
def test_a_guess_is_never_remembered_as_a_stated_type(first, use, loaded):
    source = f"{PY}k = {first}\nif p:\n    k = L(d, None)\n{use}\n"
    load = next(f for f in scan_text(source) if f.usage == "key_loading")
    assert (load.primitive, load.curve) == loaded


@pytest.mark.parametrize("source", [
    PY + "k:'a'\n" * 5000 + "def f():\n global k\n k=L(b)\n" * 2400,
    PY + "isinstance(k,R)\n" * 2500 + "def f():\n global k\n k=L(b)\n" * 2000])
def test_many_functions_sharing_one_key_are_fast(source):
    start = time.perf_counter()
    assert len(scan_text(source)) >= 2000
    assert time.perf_counter() - start < 3


def test_absurd_c_key_size_is_unknown():
    assert found("void f() { RSA_generate_key_ex(r, 99999999999, e, 0); }", "cpp")[0][3] is None


@pytest.mark.parametrize("call", [
    "pkcs1_15.new(rsa_key=k)", "PKCS1_OAEP.new(key=k)", "PKCS1_OAEP.new(k)"])
def test_size_follows_a_key_passed_by_name(call):
    source = ("from Crypto.PublicKey import RSA\nfrom Crypto.Signature import pkcs1_15\n"
              f"from Crypto.Cipher import PKCS1_OAEP\nk = RSA.generate(3072)\n{call}\n")
    assert [size for *_, size in found(source)] == [3072, 3072]


def test_a_name_belongs_to_the_function_that_uses_it():
    # self.k holds the method's own `a` (4096), not the module's (1024).
    source = ("a = rsa.generate_private_key(65537, 1024)\nclass C:\n    def __init__(self):\n"
              "        a = rsa.generate_private_key(65537, 4096)\n        self.k = a\n"
              "    def s(self):\n        self.k.sign(m, padding.PKCS1v15(), h)\n")
    assert found(PY + source)[-1][2:] == ("signing", 4096)
