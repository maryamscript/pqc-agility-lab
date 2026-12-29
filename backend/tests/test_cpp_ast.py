"""The syntax-tree C/C++ scanner: real calls only, with traced values."""

import time

import pytest

from app.scanner.cpp_ast import blank_disabled_code, scan_cpp_ast
from app.scanner.patterns import scan_cpp_extended


def scan(source, name="t.cpp"):
    return scan_cpp_ast(source, name)


def one(source, name="t.cpp"):
    findings = scan(source, name)
    assert len(findings) == 1, findings
    return findings[0]


# ---------------------------------------------------------------- parity

@pytest.mark.parametrize("source", [
    "RSA_generate_key_ex(rsa, 2048, e, nullptr);",
    "RSA_generate_key(1024, 3, 0, 0);",
    "EVP_PKEY *k = EVP_RSA_gen(3072);",
    "ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);\nEVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);",
    "EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);",
    'EVP_EC_gen("P-256");',
    "ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, 0);\n"
    "EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1);",
    "EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);",
    "EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);",
])
def test_covers_all_nine_regex_rules(source):
    def key(f):
        return f.line, f.column, f.primitive, f.key_size, f.curve, f.evidence
    old = [key(f) for f in scan_cpp_extended(source)]
    assert old and [key(f) for f in scan(source)] == old


# ---------------------------------------------------------------- not code

@pytest.mark.parametrize("source", [
    "// RSA_generate_key_ex(rsa, 2048, e, nullptr);",
    "/* EVP_RSA_gen(1024); */",
    'const char *s = "EVP_RSA_gen(2048)";',
    'const char *s = R"(a " quote then EVP_RSA_gen(2048);)";',
    "int RSA_generate_key_ex(RSA *rsa, int bits, BIGNUM *e, BN_GENCB *cb);",
    "#if 0\nvoid f() { EVP_RSA_gen(512); }\n#endif",
    "#if 1\nint x;\n#else\nvoid f() { EVP_RSA_gen(512); }\n#endif",
    "void f() { other.EVP_RSA_gen(2048); Mine::EVP_RSA_gen(2048); my_EVP_RSA_gen(1); }",
    "void f() { EVP_aes_256_gcm(); EVP_sha256(); EVP_DigestInit(m, d); }",
])
def test_text_that_is_not_a_real_call_is_ignored(source):
    assert scan(source) == []


def test_disabled_code_ends_where_the_preprocessor_says():
    source = (
        "#if 0\n"
        "don't parse this\n"
        "#ifdef A\n#else\nEVP_RSA_gen(1);\n#endif\n"
        "#else\n"
        "void f() { EVP_RSA_gen(2048); }\n"
        "#endif\n"
        "void g() { EVP_RSA_gen(3072); }\n"
    )
    assert [(f.line, f.key_size) for f in scan(source)] == [(8, 2048), (10, 3072)]


def test_if_zero_inside_a_comment_does_not_hide_code():
    source = "/*\n#if 0\n*/\nvoid f() { EVP_RSA_gen(2048); }\n"
    assert one(source).line == 4


def test_unknown_conditions_keep_both_branches():
    source = "#ifdef A\nvoid f(){EVP_RSA_gen(2048);}\n#else\nvoid f(){EVP_RSA_gen(4096);}\n#endif\n"
    assert [f.key_size for f in scan(source)] == [2048, 4096]


def test_blanking_keeps_every_position():
    source = "#if 0\nabc é\n#endif\nx\n"
    blanked = blank_disabled_code(source)
    assert len(blanked) == len(source) and blanked.count("\n") == source.count("\n")


# ---------------------------------------------------------------- values

@pytest.mark.parametrize("source,size", [
    ("static const int kBits = 3072;\nvoid f(RSA*r){ RSA_generate_key_ex(r, kBits, e, 0); }", 3072),
    ("#define BITS (2048)\nvoid f(RSA*r){ RSA_generate_key_ex(r, BITS, e, 0); }", 2048),
    ("#define A 2048 // old\n#define B A\nvoid f(){ EVP_RSA_gen(B); }", 2048),
    ("enum { BITS = 4096 };\nvoid f(){ EVP_RSA_gen(BITS); }", 4096),
    ("void f(){ int bits; bits = 2048; EVP_RSA_gen(bits); }", 2048),
    ("void f(){ EVP_RSA_gen(2048u); }", 2048),
    ("void f(){ EVP_RSA_gen((unsigned int)0x800); }", 2048),
    # not constant, so the size must be unknown rather than guessed
    ("int bits = 2048;\nvoid f(int bits){ EVP_RSA_gen(bits); }", None),
    ("void f(){ int bits = 2048; read(&bits); EVP_RSA_gen(bits); }", None),
    ("void f(){ int bits = 2048; if (x) bits = 1024; EVP_RSA_gen(bits); }", None),
    ("void f(){ int bits = 2048; bits += 8; EVP_RSA_gen(bits); }", None),
    ("#ifdef X\n#define N 1024\n#else\n#define N 2048\n#endif\nvoid f(){ EVP_RSA_gen(N); }", None),
    ("#define N N\nvoid f(){ EVP_RSA_gen(N); }", None),
])
def test_key_size_is_traced_or_unknown(source, size):
    assert one(source).key_size == size


@pytest.mark.parametrize("argument,before,curve", [
    ("curve", "", None),                            # a parameter, not a curve
    ("nid", "int nid = NID_secp384r1;", "NID_secp384r1"),
    ('OBJ_sn2nid("prime256v1")', "", "prime256v1"),
    ("pick(x)", "", None),
])
def test_curve_is_never_a_variable_name(argument, before, curve):
    source = f"void f(int curve) {{ {before} EC_KEY_new_by_curve_name({argument}); }}"
    assert one(source).curve == curve


def test_two_contexts_in_one_function_keep_their_own_sizes():
    source = """
    void f() {
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);
    }"""
    assert [f.key_size for f in scan(source)] == [2048, 4096]


@pytest.mark.parametrize("deleter", ["", ", D()", ", EVP_PKEY_CTX_free", ", &EVP_PKEY_CTX_free"])
def test_smart_pointer_context(deleter):
    source = """
    void f() {
        std::unique_ptr<EVP_PKEY_CTX, D> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)DELETER);
        EVP_PKEY_keygen_init(ctx.get());
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 3072);
    }""".replace("DELETER", deleter)
    assert one(source).key_size == 3072


def test_smart_pointer_with_a_constant_argument():
    f = one("const int kBits = 2048;\nvoid f() { KeyPtr key(EVP_RSA_gen(kBits)); }")
    assert (f.line, f.key_size) == (2, 2048)


# ---------------------------------------------------------------- usage

@pytest.mark.parametrize("call,expected", [
    ("PEM_read_bio_RSAPrivateKey(b, 0, 0, 0)", ("RSA", "key_loading", "unknown")),
    ("d2i_ECPrivateKey_bio(b, 0)", ("ECC", "key_loading", "unknown")),
    ("d2i_DSA_PUBKEY(0, &p, n)", ("DSA", "key_loading", "signature")),
    ("RSA_set0_key(r, n, e, d)", ("RSA", "key_loading", "unknown")),
    ("EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, 0, p, 32)",
     ("ECC", "key_loading", "key_establishment")),
    ("RSA_sign(NID_sha256, m, l, s, &n, r)", ("RSA", "signing", "signature")),
    ("ECDSA_do_verify(d, n, s, k)", ("ECC", "signing", "signature")),
    ("DSA_do_sign(d, n, k)", ("DSA", "signing", "signature")),
    ("ECDH_compute_key(o, n, p, k, 0)", ("ECC", "key_exchange", "key_establishment")),
    ("DH_compute_key(o, p, d)", ("DH", "key_exchange", "key_establishment")),
    ("RSA_public_encrypt(n, a, b, r, 1)", ("RSA", "encryption", "key_establishment")),
    ("DH_generate_key(d)", ("DH", "key_generation", "key_establishment")),
    ("DSA_generate_key(d)", ("DSA", "key_generation", "signature")),
    ("EVP_PKEY_CTX_new_id(EVP_PKEY_X448, 0)", ("ECC", "key_generation", "key_establishment")),
    ('EVP_PKEY_CTX_new_from_name(0, "ED448", 0)', ("ECC", "key_generation", "signature")),
    ('EVP_PKEY_Q_keygen(0, 0, "RSA", 2048)', ("RSA", "key_generation", "unknown")),
])
def test_usage_and_purpose(call, expected):
    f = one(f"void f() {{ {call}; }}")
    assert (f.primitive, f.usage, f.purpose) == expected


def test_dh_and_dsa_parameter_sizes():
    findings = scan("void f(){ DH_generate_parameters_ex(d, 2048, 2, 0);"
                    " DSA_generate_parameters_ex(s, 1024, 0, 0, 0, 0, 0); }")
    assert [(f.primitive, f.key_size) for f in findings] == [("DH", 2048), ("DSA", 1024)]


def test_one_curve_key_is_reported_once():
    new = "EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp384r1);"
    made = one(f"void f() {{ {new} EC_KEY_generate_key(k); }}")
    loaded = one(f"void f() {{ {new} EC_KEY_set_private_key(k, b); EC_KEY_set_public_key(k, q); }}")
    assert (made.usage, loaded.usage) == ("key_generation", "key_loading")


def test_context_used_to_import_a_key_is_loading():
    f = one("void f() { c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);"
            " EVP_PKEY_fromdata_init(c); EVP_PKEY_fromdata(c, &k, 1, p); }")
    assert f.usage == "key_loading"


def test_general_evp_calls_take_the_algorithm_from_the_key():
    known = scan("void f() { EVP_PKEY *k = EVP_RSA_gen(2048);"
                 " EVP_DigestSignInit(m, 0, d, 0, k); }")
    assert [(f.primitive, f.usage) for f in known] == [
        ("RSA", "key_generation"), ("RSA", "signing")]
    # a key from elsewhere: something is signed, and a person has to check with what
    f = one("void f(EVP_PKEY *k) { EVP_DigestSignInit(m, 0, d, 0, k); }")
    assert (f.primitive, f.usage, f.purpose) == ("UNKNOWN", "signing", "signature")
    # a second, unknown key in the same variable removes the certainty
    assert [f.primitive for f in scan(
        "void f() { EVP_PKEY *k = EVP_RSA_gen(2048); k = load();"
        " EVP_DigestSignInit(m, 0, d, 0, k); }")] == ["RSA", "UNKNOWN"]


def test_context_operation_with_rsa_only_padding():
    f = one("void f(EVP_PKEY *k) { EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, 0);"
            " EVP_PKEY_decrypt_init(c); EVP_PKEY_CTX_set_rsa_padding(c, 4); }")
    assert (f.primitive, f.usage) == ("RSA", "encryption")


# ---------------------------------------------------------------- files

def test_c_files_may_use_cpp_keywords_as_names():
    source = "void f(int new, int class) { this = new + class; RSA_generate_key_ex(r, 2048, e, 0); }"
    assert one(source, "old.c").key_size == 2048


def test_columns_count_characters_not_bytes():
    source = 'void f() { p("é🔐"); EVP_RSA_gen(2048); }'
    assert one(source).column == source.index("EVP_RSA_gen")


def test_code_with_errors_is_still_scanned():
    assert one("void f() { if (x { EVP_RSA_gen(2048); }").key_size == 2048


@pytest.mark.parametrize("source", [
    "RSA_generate_key_ex(" + " " * 90000,
    " RSA_generate_key_ex(a" * 4000,
    "RSA_sign(" * 11000,
    "EVP_RSA_gen" + "(" * 90000,
    "EVP_RSA_gen{" + "{" * 90000,
    "EVP_RSA_gen;" + "a<" * 45000,
    "EVP_RSA_gen;#if 0\n" * 5500,
    "#if 0\n" * 15000 + "EVP_RSA_gen(1);",
    "EVP_RSA_gen;\n#if 0\n" + "/*" * 45000,
    "EVP_RSA_gen;\n#if 0\n" + 'R"(' * 30000,
    '"PRIVATE KEY' * 8000,
    "x = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);" * 2400,
    "EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);" * 2700,
    "EC_KEY_set_public_key(k, q);" * 3500,
    "k = EVP_RSA_gen(1);" * 2500 + "EVP_DigestSignInit(m, 0, d, 0, k);" * 1400,
    "int a0 = 1;" + "".join(f"int a{i} = a{i-1} ;" for i in range(1, 3000)) + "EVP_RSA_gen(a2999);",
    "a = b; b = a;" * 3500 + "EVP_RSA_gen(a);" * 3000,
], ids=range(17))
def test_hostile_input_is_fast_and_does_not_crash(source):
    # Processor time, so that other programs on the computer do not matter.
    start = time.process_time()
    scan(source[:100000])
    assert time.process_time() - start < 3.0


# ------------------------------------------------ keys of an unknown algorithm

@pytest.mark.parametrize("source, purpose", [
    ("k = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);", "unknown"),
    ("k = ENGINE_load_private_key(engine, path, ui, NULL);", "unknown"),
    ("SSL_CTX_use_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM);", "signature"),
])
def test_key_loading_without_a_visible_algorithm(source, purpose):
    f = one(source)
    assert (f.primitive, f.usage, f.purpose) == ("UNKNOWN", "key_loading", purpose)
    assert (f.key_size, f.curve) == (None, None)


def test_algorithm_given_to_a_general_loader_is_used():
    assert one("d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, n);").primitive == "RSA"


def test_certificates_and_key_writing_are_not_key_loading():
    assert scan("SSL_CTX_use_certificate_file(c, p, 1); PEM_write_bio_PrivateKey(b, k, 0, 0, 0, 0, 0);") == []
