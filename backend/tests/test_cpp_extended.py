from pathlib import Path

from app.scanner.cpp_analyzer import scan_cpp_source
from app.scanner.patterns import scan_cpp_extended

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def test_rsa_generate_key_ex():
    [f] = scan_cpp_extended("RSA_generate_key_ex(rsa, 2048, e, nullptr);")
    assert (f.primitive, f.library, f.key_size) == ("RSA", "OpenSSL", 2048)


def test_multi_line_call_is_found():
    src = "RSA_generate_key_ex(\n    rsa,\n    4096,\n    e, nullptr);\n"
    [f] = scan_cpp_extended(src)
    assert (f.line, f.key_size) == (1, 4096)


def test_evp_rsa_gen():
    [f] = scan_cpp_extended("EVP_PKEY *k = EVP_RSA_gen(3072);")
    assert f.key_size == 3072


def test_evp_context_rsa_picks_up_key_size_from_following_lines():
    src = (
        "ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);\n"
        "EVP_PKEY_keygen_init(ctx);\n"
        "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);\n"
    )
    [f] = scan_cpp_extended(src)
    assert f.key_size == 4096


def test_ec_curve_by_name_and_by_string():
    [a] = scan_cpp_extended("EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);")
    [b] = scan_cpp_extended('EVP_EC_gen("P-256");')
    assert a.curve == "NID_X9_62_prime256v1"
    assert b.curve == "P-256"


def test_ec_curve_picked_up_from_following_lines():
    src = (
        "ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);\n"
        "EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1);\n"
    )
    [f] = scan_cpp_extended(src)
    assert f.curve == "NID_secp384r1"


def test_x25519_and_ed25519_are_reported_as_ecc():
    [x] = scan_cpp_extended("EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);")
    [e] = scan_cpp_extended("EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);")
    assert (x.primitive, x.curve) == ("ECC", "X25519")
    assert (e.primitive, e.curve) == ("ECC", "Ed25519")


def test_comments_and_strings_are_ignored():
    src = (
        "// RSA_generate_key_ex(rsa, 2048, e, nullptr);\n"
        "/* EVP_RSA_gen(1024); */\n"
        'const char *s = "EVP_RSA_gen(2048)";\n'
    )
    assert scan_cpp_extended(src) == []


def test_line_numbers_survive_comment_removal():
    src = "/* one\n   two */\nEVP_RSA_gen(2048);\n"
    [f] = scan_cpp_extended(src)
    assert f.line == 3


def test_symmetric_code_is_ignored():
    assert scan_cpp_extended("EVP_aes_256_gcm(); EVP_sha256();") == []


def test_extended_is_a_superset_of_the_basic_analyzer_on_the_team_example():
    source = (EXAMPLES / "vulnerable_app.cpp").read_text()
    basic = [(f.line, f.primitive, f.key_size, f.curve) for f in scan_cpp_source(source)]
    extended = [(f.line, f.primitive, f.key_size, f.curve) for f in scan_cpp_extended(source)]
    assert basic == extended and len(basic) == 2


def test_extended_example_has_five_findings_where_basic_finds_two():
    source = (EXAMPLES / "vulnerable_app_extended.cpp").read_text()
    assert len(scan_cpp_extended(source)) == 5
    assert len(scan_cpp_source(source)) == 2


def test_crafted_input_does_not_cause_slow_regex_backtracking():
    # 90,000 spaces after a call used to take ~3 s with an unbounded pattern.
    import time
    for source in ("RSA_generate_key_ex(" + " " * 90000,
                   " RSA_generate_key_ex(a" * 4000):
        start = time.perf_counter()
        scan_cpp_extended(source)
        assert time.perf_counter() - start < 1.0


def test_basic_analyzer_is_not_slow_on_crafted_input():
    # The evaluation still runs the old analyzer, so it needs the same bound.
    import time
    for source in ("RSA_generate_key_ex(" + " " * 90000,
                   " RSA_generate_key_ex(a" * 4000):
        start = time.perf_counter()
        scan_cpp_source(source)
        assert time.perf_counter() - start < 1.0
