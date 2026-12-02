from app.scanner.dispatch import scan_text

HEADER = (
    "from Crypto.PublicKey import RSA\n"
    "from cryptography.hazmat.primitives.asymmetric import ec, rsa\n"
)


def scan(body: str):
    return scan_text(HEADER + body, "t.py", "python")


def test_detects_pycryptodome_rsa_with_key_size():
    [f] = scan("k = RSA.generate(2048)\n")
    assert (f.primitive, f.library, f.key_size) == ("RSA", "PyCryptodome", 2048)
    assert f.quantum_vulnerable is True


def test_detects_cryptography_rsa_keyword_key_size():
    [f] = scan("k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n")
    assert (f.primitive, f.library, f.key_size) == ("RSA", "cryptography", 3072)


def test_detects_ecc_and_curve_name():
    [f] = scan("k = ec.generate_private_key(ec.SECP384R1())\n")
    assert (f.primitive, f.curve) == ("ECC", "SECP384R1")


def test_reports_line_numbers():
    findings = scan("\n\nk = RSA.generate(2048)\n")
    assert findings[0].line == 5  # two header lines + two blank lines


def test_multiple_findings_in_one_file():
    assert len(scan("a = RSA.generate(2048)\nb = ec.generate_private_key(ec.SECP256R1())\n")) == 2


def test_import_alias_is_tracked():
    src = (
        "import cryptography.hazmat.primitives.asymmetric.ec as curves\n"
        "k = curves.generate_private_key(curves.SECP256R1())\n"
    )
    assert len(scan_text(src, "t.py", "python")) == 1


def test_symmetric_and_hash_code_is_ignored():
    assert scan_text("import hashlib\nhashlib.sha256(b'x')\n", "t.py", "python") == []


def test_comments_and_strings_are_ignored():
    assert scan("# RSA.generate(2048)\ns = 'RSA.generate(2048)'\n") == []


def test_syntax_error_raises():
    import pytest
    with pytest.raises(SyntaxError):
        scan_text("def (:", "t.py", "python")


def test_example_file_has_three_findings():
    from pathlib import Path
    from app.scanner.python_ast import scan_file
    example = Path(__file__).resolve().parents[2] / "examples" / "vulnerable_app.py"
    assert len(scan_file(str(example))) == 3
