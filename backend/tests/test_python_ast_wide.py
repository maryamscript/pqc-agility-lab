"""Wider Python detection: usage, purpose, traced values and precision."""

import base64
import time

import pytest

from app.scanner.dispatch import SourceTooComplex, scan_text

ASYM = "from cryptography.hazmat.primitives.asymmetric import "
SERIAL = "from cryptography.hazmat.primitives import serialization\n"
ALL = ASYM + "rsa, ec, dsa, dh, padding, ed25519, x25519, x448, ed448\n" + SERIAL


def scan(source):
    return scan_text(source, "t.py", "python")


def one(source):
    findings = scan(source)
    assert len(findings) == 1, findings
    return findings[0]


# ------------------------------------------------ the three old blind spots

@pytest.mark.parametrize("source,size", [
    ("from Crypto.PublicKey.RSA import generate\nk = generate(2048)\n", 2048),
    ("from Crypto.PublicKey import RSA\nBITS = 3072\nk = RSA.generate(BITS)\n", 3072),
    (ALL + "k = rsa.generate_private_key(65537, 2048)\n", 2048),
])
def test_old_blind_spots(source, size):
    f = one(source)
    assert (f.primitive, f.key_size) == ("RSA", size)


def test_wrapper_parameter_size_is_unknown():
    f = one("from Crypto.PublicKey import RSA\ndef make(bits):\n    return RSA.generate(bits)\nmake(2048)\n")
    assert (f.line, f.key_size) == (3, None)


# ------------------------------------------------ values

@pytest.mark.parametrize("body,size", [
    ("class A:\n    BITS = 2048\n    def f(self):\n        RSA.generate(self.BITS)\n", 2048),
    ("def f():\n    n = 1024\n    RSA.generate(n)\n", 1024),
    ("a = 2048\nb = a\nRSA.generate(b)\n", 2048),
    ("RSA.generate(bits=4096)\n", 4096),
    ("n = 2048\nn += 1\nRSA.generate(n)\n", None),
    ("n = 2048\nn = 1024\nRSA.generate(n)\n", None),
    ("n = 2048\ndef f(n):\n    RSA.generate(n)\n", None),
    ("n = 2048\ndef f():\n    global n\n    n = int(x)\nRSA.generate(n)\n", None),
    ("for n in (1, 2):\n    RSA.generate(n)\n", None),
    ("RSA.generate(*args)\n", None),
    ("RSA.generate(True)\n", None),
])
def test_size_is_traced_or_unknown(body, size):
    assert one("from Crypto.PublicKey import RSA\n" + body).key_size == size


def test_curve_is_traced_and_never_a_variable_name():
    assert one(ALL + "c = ec.SECP384R1()\nec.generate_private_key(c)\n").curve == "SECP384R1"
    assert one(ALL + "def f(curve):\n    ec.generate_private_key(curve)\n").curve is None
    assert one(ALL + "ec.generate_private_key(pick())\n").curve is None
    assert one("from Crypto.PublicKey import ECC\nECC.generate(curve='P-256')\n").curve == "P-256"


def test_attribute_overridden_by_a_subclass_is_unknown():
    base = ("class A:\n    curve = ec.SECP256R1()\n"
            "    def f(self):\n        ec.generate_private_key(self.curve)\n")
    assert one(ALL + base).curve == "SECP256R1"
    assert one(ALL + base + "class B(A):\n    pass\n"
               "class C(B):\n    curve = ec.SECP384R1()\n").curve is None


# ------------------------------------------------ usage

@pytest.mark.parametrize("line,expected", [
    ("dsa.generate_private_key(key_size=2048)", ("DSA", "key_generation", "signature")),
    ("dh.generate_parameters(2, 2048)", ("DH", "key_generation", "key_establishment")),
    ("x25519.X25519PrivateKey.generate()", ("ECC", "key_generation", "key_establishment")),
    ("ed448.Ed448PrivateKey.generate()", ("ECC", "key_generation", "signature")),
    ("ed25519.Ed25519PublicKey.from_public_bytes(b)", ("ECC", "key_loading", "signature")),
    ("ec.EllipticCurvePublicKey.from_encoded_point(c, b)", ("ECC", "key_loading", "unknown")),
    ("rsa.RSAPrivateNumbers(1, 2, 3, 4, 5, 6, rsa.RSAPublicNumbers(3, 5))",
     ("RSA", "key_loading", "unknown")),
    ("k.sign(d, ec.ECDSA(h))", ("ECC", "signing", "signature")),
    ("k.verify(s, d, padding.PSS(m, 1), h)", ("RSA", "signing", "signature")),
    ("k.exchange(ec.ECDH(), p)", ("ECC", "key_exchange", "key_establishment")),
    ("k.decrypt(c, padding.OAEP(m, h, None))", ("RSA", "encryption", "key_establishment")),
])
def test_cryptography_usage(line, expected):
    f = one(ALL + line + "\n")
    assert (f.primitive, f.usage, f.purpose) == expected


@pytest.mark.parametrize("line,expected", [
    ("RSA.import_key(d)", ("RSA", "key_loading", "unknown")),
    ("pkcs1_15.new(k)", ("RSA", "signing", "signature")),
    ("PKCS1_OAEP.new(k)", ("RSA", "encryption", "key_establishment")),
    ("DSS.new(k, 'fips-186-3')", None),                 # DSA or ECC: unknown
])
@pytest.mark.parametrize("package", ["Crypto", "Cryptodome"])
def test_pycryptodome_usage(package, line, expected):
    found = scan(f"from {package}.PublicKey import RSA\n"
                 f"from {package}.Signature import pkcs1_15, DSS\n"
                 f"from {package}.Cipher import PKCS1_OAEP\n{line}\n")
    assert [(f.primitive, f.usage, f.purpose) for f in found] == ([expected] if expected else [])


def test_purpose_comes_from_how_the_key_is_used():
    f = scan(ALL + "k = ec.generate_private_key(ec.SECP256R1())\nk.exchange(ec.ECDH(), p)\n")
    assert [(x.usage, x.purpose, x.curve) for x in f] == [
        ("key_generation", "key_establishment", "SECP256R1"),
        ("key_exchange", "key_establishment", "SECP256R1")]
    both = scan(ALL + "k = rsa.generate_private_key(65537, 2048)\n"
                "k.sign(d, padding.PSS(m, 1), h)\nk.decrypt(d, padding.OAEP(m, h, None))\n")
    assert both[0].purpose == "unknown"


# ------------------------------------------------ evidence of the key type

@pytest.mark.parametrize("body", [
    "k = ed25519.Ed25519PrivateKey.generate()\nk.sign(d)\n",
    "def f(k: ed25519.Ed25519PrivateKey):\n    k.sign(d)\n",
    "def f(k: 'ed25519.Ed25519PrivateKey | None'):\n    k.sign(d)\n",
    "class A:\n    def __init__(self):\n        self.k = ed25519.Ed25519PrivateKey.generate()\n"
    "    def f(self):\n        self.k.sign(d)\n",
    "def f(k):\n    if isinstance(k, ed25519.Ed25519PrivateKey):\n        k.sign(d)\n",
])
def test_sign_is_reported_when_the_key_type_is_known(body):
    f = scan(ALL + body)[-1]
    assert (f.primitive, f.curve, f.usage) == ("ECC", "Ed25519", "signing")


@pytest.mark.parametrize("body", [
    "import hmac\nh = hmac.new(k)\nh.verify(x)\n",
    "def f(k):\n    k.sign(d)\n",
    "token.sign(d)\njwt.encrypt(d)\nstock.exchange(a)\n",
    "k = ed25519.Ed25519PrivateKey.generate\nk = other()\nk.sign(d)\n",
    "from .local import rsa\nrsa.generate_private_key(65537, 2048)\n",
    "from mylib import RSA\nRSA.generate(2048)\n",
    "def f(rsa):\n    rsa.generate_private_key(65537, 2048)\n",
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(k).encrypt(n, d, None)\n",
])
def test_no_finding_without_evidence(body):
    assert scan(ALL + body) == []


def test_generic_loader_without_evidence_is_reported_as_unknown():
    f, = scan(ALL + "k = serialization.load_ssh_private_key(d, None)\n")
    assert (f.primitive, f.usage, f.purpose) == ("UNKNOWN", "key_loading", "unknown")
    assert (f.key_size, f.curve) == (None, None)


@pytest.mark.parametrize("body", [
    "k = serialization.load_pem_private_key(d, None)\nk.sign(d, padding.PKCS1v15(), h)\n",
    "k = serialization.load_pem_private_key(d, None)\nassert isinstance(k, rsa.RSAPrivateKey)\n",
    "def f() -> rsa.RSAPrivateKey:\n    return serialization.load_pem_private_key(d, None)\n",
])
def test_generic_loader_with_evidence(body):
    f = scan(ALL + body)[0]
    assert (f.primitive, f.usage) == ("RSA", "key_loading")


# ------------------------------------------------ hardcoded keys

@pytest.fixture(scope="module")
def pems():
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa, x25519

    def pem(key, form):
        return key.private_bytes(s.Encoding.PEM, form, s.NoEncryption()).decode()

    r = rsa.generate_private_key(65537, 2048)
    e = ec.generate_private_key(ec.SECP256R1())
    P, T, O = (s.PrivateFormat.PKCS8, s.PrivateFormat.TraditionalOpenSSL,
               s.PrivateFormat.OpenSSH)
    return [
        (pem(r, P), "RSA", None), (pem(r, T), "RSA", None), (pem(r, O), "RSA", None),
        (pem(e, P), "ECC", None), (pem(e, T), "ECC", None), (pem(e, O), "ECC", None),
        (pem(dsa.generate_private_key(2048), T), "DSA", None),
        (pem(ed25519.Ed25519PrivateKey.generate(), P), "ECC", "Ed25519"),
        (pem(x25519.X25519PrivateKey.generate(), P), "ECC", "X25519"),
    ]


def test_hardcoded_keys_in_python_and_c(pems):
    for pem, primitive, curve in pems:
        c_lines = "\n".join(f'    "{line}\\n"' for line in pem.splitlines())
        c_macro = " \\\n".join(f'"{line}\\n"' for line in pem.splitlines())
        for source, language in (
            (f'K = """{pem}"""\n', "python"),
            (f"K = {pem.encode()!r}\n", "python"),
            (f"static const char key[] =\n{c_lines};\n", "cpp"),
            (f'auto key = R"({pem})";\n', "cpp"),
            (f"#define KEY {c_macro}\n", "cpp"),
        ):
            [f] = scan_text(source, "t", language)
            assert (f.primitive, f.curve, f.usage) == (primitive, curve, "hardcoded_key")
            # No part of the key may leave the scanner.
            assert pem.splitlines()[1][:12] not in repr(f)


@pytest.mark.parametrize("text", [
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----",
    "-----BEGIN PUBLIC KEY-----\n" + "A" * 100 + "\n-----END PUBLIC KEY-----",
    "-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(b"x" * 90).decode(),
])
def test_text_that_only_looks_like_a_key(text):
    assert scan(f"K = {text!r}\n") == []


# ------------------------------------------------ hostile input

@pytest.mark.parametrize("source", [
    "a = b; b = a\n" * 5000 + "from Crypto.PublicKey import RSA\n" + "RSA.generate(a)\n" * 1000,
    "a = b; b = a\n" * 5000 + "a.sign(d)\n" * 2000,
    "class A:\n pass\n" + "class A(A, A):\n x = 1\n" * 3500 + "class A(A): \n def f(s, self): self.x.sign(1)\n",
    "class A:\n def f(self): self.x.sign(1)\n" + "class A(A, A):\n x = 1\n" * 300,
    "x = " + "[" * 150 + "]" * 150,
    "x = " + "1+" * 40000 + "1\n",
    "x" + ".a" * 40000 + "(1)\n",
])
def test_hostile_input_is_fast_or_a_clean_error(source):
    start = time.perf_counter()
    try:
        scan(source[:100000])
    except (SourceTooComplex, SyntaxError):
        pass
    assert time.perf_counter() - start < 3.0
