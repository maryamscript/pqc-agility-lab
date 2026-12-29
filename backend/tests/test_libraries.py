"""
Libraries and patterns added in December 2026, after reading what the scanner
missed in 32 real projects.  Every "is found" group has its "stays silent" group.
"""

import pytest

from app.scanner.cpp_ast import KEYWORDS, STARTING_POINTS, scan_cpp_ast
from app.scanner.cpp_libraries import LIBRARY_RULES, algorithm_in
from app.scanner.dispatch import scan_text

GEN, LOAD, SIGN, KEX, ENC = (
    "key_generation", "key_loading", "signing", "key_exchange", "encryption")


def c(body, before=""):
    return [(f.primitive, f.usage, f.key_size, f.curve)
            for f in scan_cpp_ast(f"{before}\nvoid work(void) {{ {body} }}", "x.c")]


def py(source):
    return [(f.primitive, f.usage, f.key_size, f.curve) for f in scan_text(source, "x.py")]


# ------------------------------------------------------------ C: other libraries

@pytest.mark.parametrize("body, expected", [
    ("mbedtls_rsa_gen_key(&r, f, p, 2048, 65537);", ("RSA", GEN, 2048, None)),
    ("mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, &k, f, p);", ("ECC", GEN, None, None)),
    ("mbedtls_pk_parse_keyfile(&k, path, pw, f, p);", ("UNKNOWN", LOAD, None, None)),
    ("mbedtls_rsa_rsassa_pss_sign(&r, f, p, a, n, h, s);", ("RSA", SIGN, None, None)),
    ("mbedtls_ecdh_calc_secret(&e, &n, b, l, f, p);", ("ECC", KEX, None, None)),
    ("gnutls_privkey_generate(k, GNUTLS_PK_RSA, 3072, 0);", ("RSA", GEN, 3072, None)),
    ("gnutls_privkey_generate(k, GNUTLS_PK_ECDH_X25519, 0, 0);", ("ECC", GEN, None, "X25519")),
    ("gnutls_pubkey_encrypt_data(k, 0, &d, &o);", ("RSA", ENC, None, None)),
    ("gnutls_privkey_derive_secret(a, b, 0, &s, 0);", ("UNKNOWN", KEX, None, None)),
    ("wolfSSL_CTX_use_PrivateKey_file(x, f, t);", ("UNKNOWN", LOAD, None, None)),
    ("wolfSSL_RSA_generate_key_ex(r, 2048, e, 0);", ("RSA", GEN, 2048, None)),
    ("wc_ed25519_sign_msg(m, n, s, &l, &k);", ("ECC", SIGN, None, "Ed25519")),
    ("PK11_GenerateKeyPair(s, CKM_RSA_PKCS_KEY_PAIR_GEN, &p, &b, 0, 0, 0);", ("RSA", GEN, None, None)),
    ("VFY_CreateContext(k, s, a, 0);", ("UNKNOWN", SIGN, None, None)),
    ("crypto_scalarmult_curve25519(q, n, p);", ("ECC", KEX, None, "X25519")),
    ("crypto_sign_ed25519_keypair(p, s);", ("ECC", GEN, None, "Ed25519")),
    ("fido_dev_get_assert(d, a, pin);", ("UNKNOWN", SIGN, None, None)),
    ("NCryptSecretAgreement(a, b, &s, 0);", ("UNKNOWN", KEX, None, None)),
    ("CryptGenKey(p, CALG_RSA_SIGN, 0, &k);", ("RSA", GEN, None, None)),
    ("BCryptImportKeyPair(h, 0, BCRYPT_ECDSA_PRIVATE_P256_BLOB, &k, b, n, 0);",
     ("ECC", LOAD, None, "P-256")),
    ("BCryptDecrypt(k, i, n, 0, 0, 0, o, l, &r, BCRYPT_PAD_OAEP);", ("RSA", ENC, None, None)),
])
def test_other_c_libraries(body, expected):
    assert c(body) == [expected]


@pytest.mark.parametrize("body", [
    "gnutls_cipher_init(&h, GNUTLS_CIPHER_AES_128_CBC, &k, &i);",
    "BCryptEncrypt(k, i, n, 0, 0, 0, o, l, &r, 0);",
    "BCryptDecrypt(k, i, n, 0, 0, 0, o, l, &r, BCRYPT_BLOCK_PADDING);",
    "CryptGenKey(p, CALG_AES_256, 0, &k);",
    "CryptGenKey(p, algorithm, 0, &k);",            # may be AES: not claimed
    "psa_set_key_type(&a, PSA_KEY_TYPE_AES); psa_generate_key(&a, &k);",
    "psa_generate_key(&a, &k);",
    'gcry_sexp_build(&s, 0, "(data (flags raw)(value %m))", m);',
    "BCryptImportKeyPair(h, 0, BCRYPT_MLKEM_PRIVATE_BLOB, &k, b, n, 0);",
    "p11->C_EncryptInit(s, &m, k);",
    "mbedtls_ssl_conf_own_cert(&c, &crt, NULL);",
    # post-quantum signatures through the same general functions
    "PK11_VerifyWithMechanism(k, CKM_ML_DSA, p, s, d, 0);",
    "NCryptSignHash(k, &pqdsaPaddingInfo, d, n, s, l, &r, BCRYPT_PAD_PQDSA);",
    "crypto_secretbox_easy(o, m, n, i, k);",
])
def test_other_uses_of_these_libraries_stay_silent(body):
    assert c(body) == []


def test_the_algorithm_may_come_from_an_earlier_call():
    assert c("BCryptOpenAlgorithmProvider(&h, BCRYPT_RSA_ALGORITHM, 0, 0);"
             " BCryptGenerateKeyPair(h, &k, 2048, 0);") == [("RSA", GEN, 2048, None)]
    assert c("psa_set_key_type(&a, PSA_KEY_TYPE_RSA_KEY_PAIR); psa_generate_key(&a, &k);") == [
        ("RSA", GEN, None, None)]
    assert c('gcry_sexp_build(&k, 0, "(private-key(ecc(curve Ed25519)(d %b)))", n, d);'
             " gcry_pk_sign(&s, h, k);") == [("ECC", LOAD, None, None), ("ECC", SIGN, None, None)]
    assert c('d = OSSL_DECODER_CTX_new_for_pkey(&k, "PEM", 0, "RSA", 0, 0, 0);'
             " OSSL_DECODER_from_bio(d, b);") == [("RSA", LOAD, None, None)]


def test_smart_card_functions_and_their_mechanism():
    assert c("CK_MECHANISM m = { CKM_RSA_PKCS, 0, 0 }; p11->C_SignInit(s, &m, k);"
             " p11->C_Sign(s, d, n, o, &l);") == [("RSA", SIGN, None, None)]
    assert c("CK_MECHANISM m = { CKM_SHA256_HMAC, 0, 0 }; p11->C_SignInit(s, &m, k);") == []
    assert c("m.mechanism = CKM_ECDH1_DERIVE; p11->C_DeriveKey(s, &m, k, t, 1, &o);") == [
        ("ECC", KEX, None, None)]


def test_copying_a_key_is_not_loading_one():
    text = 'gcry_sexp_build(&k, 0, "(private-key(rsa(n %m)(e %m)))", n, e);'
    assert [f.primitive for f in scan_cpp_ast(f"void load(void) {{ {text} }}", "x.c")] == ["RSA"]
    assert scan_cpp_ast(f"void pki_key_dup(void) {{ {text} }}", "x.c") == []


def test_libgcrypt_calls_ecdh_encryption():
    assert c('gcry_sexp_build(&k, 0, "(public-key(ecdh(curve Curve25519)(q %b)))", n, q);'
             " gcry_pk_encrypt(&r, d, k);")[1][:2] == ("ECC", KEX)


def test_a_function_of_the_project_with_a_library_name():
    own = "int ed25519_sign(char *s) { return 0; }"
    assert c("ed25519_sign(s);") == [("ECC", SIGN, None, "Ed25519")]
    assert c("ed25519_sign(s);", own) == []


@pytest.mark.parametrize("name, expected", [
    ("GNUTLS_PK_EDDSA_ED25519", ("ECC", "Ed25519")), ("BCRYPT_ECDH_P384_ALGORITHM", ("ECC", "P-384")),
    ("CKM_DSA_KEY_PAIR_GEN", ("DSA", None)), ("LEGACY_RSAPUBLIC_BLOB", ("RSA", None)),
    ("BCRYPT_DH_PRIVATE_BLOB", ("DH", None)), ("CKM_AES_CBC", ("", None)),
    ("CKM_ML_DSA", ("", None)), ("SOMETHING", None), ("WIDTH", None), ("SECTOR", None)])
def test_algorithm_in_a_constant_name(name, expected):
    found = algorithm_in(name)
    assert (found and (found.primitive, found.curve)) == expected


def test_every_starting_point_contains_a_keyword():
    assert [n for n in STARTING_POINTS if not any(k in n for k in KEYWORDS)] == []


def test_every_library_function_can_start_a_scan():
    names = {name.removeprefix("->") for name in LIBRARY_RULES}
    assert names <= STARTING_POINTS
    for name, rule in LIBRARY_RULES.items():
        if rule.only_if_known or rule.key_arg is not None:
            continue
        arrow = "p" if name.startswith("->") else ""
        assert len(c(f"{arrow}{name}(a, b, c, d);")) == 1, name


# ------------------------------------------------------------ C: more of OpenSSL

@pytest.mark.parametrize("body, expected", [
    ("SSL_CTX_set_tmp_dh(x, d);", ("DH", KEX, None, None)),
    ("SSL_CTX_set0_tmp_dh_pkey(x, d);", ("DH", KEX, None, None)),
    ("SSL_CTX_set_tmp_ecdh(x, e);", ("ECC", KEX, None, None)),
    ("DH_new_by_nid(NID_ffdhe2048);", ("DH", LOAD, 2048, None)),
    ("PKCS12_parse(p, w, &k, &x, 0);", ("UNKNOWN", LOAD, None, None)),
    ("SSL_CTX_use_cert_and_key(x, t, k, 0, 1);", ("UNKNOWN", LOAD, None, None)),
    ("X509_sign(x, k, EVP_sha256());", ("UNKNOWN", SIGN, None, None)),
    ("SSL_CTX_use_PrivateKey_ASN1(EVP_PKEY_RSA, x, d, n);", ("RSA", LOAD, None, None)),
    ("d2i_PublicKey(EVP_PKEY_EC, 0, &p, n);", ("ECC", LOAD, None, None)),
    ("EVP_PKEY_new_raw_private_key(kind, 0, b, n);", ("UNKNOWN", LOAD, None, None)),
    ("EVP_PKEY_derive_init(s->ctx);", ("UNKNOWN", KEX, None, None)),
    ("EVP_PKEY_sign(s->ctx, o, &l, d, n);", ("UNKNOWN", SIGN, None, None)),
    ("EVP_PKEY_decrypt_init(ctx);", ("RSA", ENC, None, None)),
    ("EVP_PKEY_CTX_set_rsa_keygen_bits(c, 4096); EVP_PKEY_keygen(c, &k);", ("RSA", GEN, 4096, None)),
])
def test_more_openssl_functions(body, expected):
    assert c(body) == [expected]


@pytest.mark.parametrize("body", [
    "SSL_CTX_set_tmp_dh(x, NULL);",
    "SSL_CTX_set_dh_auto(x, 0);",
    "PKCS12_parse(p, w, NULL, &x, 0);",
    # HMAC, HKDF and post-quantum keys use the same general functions
    "k = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, 0, b, n); EVP_DigestSignInit(m, 0, d, 0, k);",
    "k = EVP_PKEY_new_mac_key(t, 0, b, n); if (x) k = 0; EVP_DigestSignInit(m, 0, d, 0, k);",
    "k = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, 0, b, n); EVP_DigestSignInit(m, 0, d, 0, k);",
    "EVP_DigestSignInit(m, 0, d, 0, hmac_key);",
    "c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, 0); EVP_PKEY_derive_init(c);",
    "EVP_PKEY_derive_init(c); EVP_PKEY_CTX_set_hkdf_md(c, d);",
    'c = EVP_PKEY_CTX_new_from_name(0, "ML-KEM-768", 0); EVP_PKEY_keygen_init(c);',
    'EVP_PKEY_Q_keygen(0, 0, "ML-DSA-65");',
    "EVP_DigestSignInit(m, NULL, NULL, NULL, NULL);",
])
def test_these_openssl_calls_stay_silent(body):
    assert c(body) == []


def test_hmac_function_names_are_respected():
    assert scan_cpp_ast("int my_hmac_start(EVP_PKEY *k) { EVP_DigestSignInit(m, 0, d, 0, k); }",
                        "x.c") == []


def test_one_operation_is_one_finding():
    assert c("EVP_PKEY_sign_init(x); EVP_PKEY_sign(x, 0, &l, d, n); EVP_PKEY_sign(x, o, &l, d, n);") == [
        ("UNKNOWN", SIGN, None, None)]
    assert c("EVP_PKEY_keygen_init(x); EVP_PKEY_keygen(x, &k);") == [("UNKNOWN", GEN, None, None)]


def test_a_generated_key_is_followed_to_its_use():
    assert c("c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, 0); EVP_PKEY_keygen_init(c);"
             " EVP_PKEY_keygen(c, &k); X509_sign(x, k, d);") == [
        ("ECC", GEN, None, None), ("ECC", SIGN, None, None)]


def test_rsa_padding_in_one_branch_does_not_prove_rsa():
    always = "EVP_PKEY_sign_init(c); if (EVP_PKEY_CTX_set_rsa_padding(c, 1) <= 0) goto end; end: ;"
    sometimes = "EVP_PKEY_sign_init(c); if (rsa) { EVP_PKEY_CTX_set_rsa_padding(c, 1); }"
    assert [f[0] for f in c(always)] == ["RSA"]
    assert [f[0] for f in c(sometimes)] == ["UNKNOWN"]


@pytest.mark.parametrize("groups, expected", [
    ('"X25519:P-256"', [("ECC", KEX, None, "X25519:P-256")]),
    ('"X25519MLKEM768:X25519"', [("ECC", KEX, None, "X25519")]),
    ('"X25519MLKEM768"', []), ('"ffdhe2048"', [("DH", KEX, None, None)]),
    ("from_settings", [("UNKNOWN", KEX, None, None)])])
def test_tls_groups(groups, expected):
    assert c(f"SSL_CTX_set1_groups_list(x, {groups});") == expected


def test_an_empty_ec_key_filled_by_a_reading_function_is_loading():
    assert c("k = EC_KEY_new_by_curve_name(NID_secp384r1); buf_get_eckey(b, k);") == [
        ("ECC", LOAD, None, "NID_secp384r1")]


# ------------------------------------------------------------ pasted keys

BODY = "MIIEowIBAAKCAQEAwJ8h3cSYNnS0Yx5sJ1kqkq0hQyZ2vJZ0m1Q2b3c4d5e6f7g8h9i0"


def test_locked_and_split_private_keys():
    locked = f'const char *k = "-----BEGIN ENCRYPTED PRIVATE KEY-----\\n{BODY}\\n-----END ENCRYPTED PRIVATE KEY-----";'
    assert c("", locked) == [("UNKNOWN", "hardcoded_key", None, None)]
    lines = ", ".join(f'"{x}"' for x in (
        "-----BEGIN RSA PRIVATE KEY-----", BODY, "-----END RSA PRIVATE KEY-----"))
    assert c("", f"const char *k[] = {{ {lines}, NULL }};") == [("RSA", "hardcoded_key", None, None)]
    assert c("", 'const char *k[] = { "-----BEGIN RSA PRIVATE KEY-----", "a", "b" };') == []


# ------------------------------------------------------------ Python: libraries

@pytest.mark.parametrize("source, expected", [
    ("import rsa\nrsa.newkeys(2048)", ("RSA", GEN, 2048, None)),
    ("import rsa\nrsa.encrypt(m, k)", ("RSA", ENC, None, None)),
    ("from ecdsa import SigningKey, NIST256p\nSigningKey.generate(curve=NIST256p)", ("ECC", GEN, None, "NIST256p")),
    ("import ecdsa\necdsa.VerifyingKey.from_pem(t)", ("ECC", LOAD, None, None)),
    ("from nacl.signing import SigningKey\nSigningKey.generate()", ("ECC", GEN, None, "Ed25519")),
    ("import nacl.public\nnacl.public.Box(a, b)", ("ECC", KEX, None, "X25519")),
    ("from OpenSSL import crypto\ncrypto.load_privatekey(crypto.FILETYPE_PEM, d)", ("UNKNOWN", LOAD, None, None)),
    ("from OpenSSL import crypto\nk = crypto.PKey()\nk.generate_key(crypto.TYPE_RSA, 2048)", ("RSA", GEN, 2048, None)),
    ("from OpenSSL import crypto\nx = crypto.X509()\nx.sign(k, 'sha256')", ("UNKNOWN", SIGN, None, None)),
    ("import ssl\nc = ssl.create_default_context()\nc.load_cert_chain('a.pem', 'k.pem')", ("UNKNOWN", LOAD, None, None)),
    ("import jwt\njwt.encode(d, k, algorithm='RS256')", ("RSA", SIGN, None, None)),
    ("import jwt\njwt.decode(d, k, algorithms=['ES256'])", ("ECC", SIGN, None, "P-256")),
    ("import paramiko\nparamiko.RSAKey.generate(3072)", ("RSA", GEN, 3072, None)),
    ("from joserfc.jwk import RSAKey\nRSAKey.generate_key(2048)", ("RSA", GEN, 2048, None)),
    ("from cryptography.hazmat.primitives.serialization import pkcs12\n"
     "pkcs12.load_key_and_certificates(d, None)", ("UNKNOWN", LOAD, None, None)),
])
def test_other_python_libraries(source, expected):
    assert py(source) == [expected]


@pytest.mark.parametrize("source", [
    "import jwt\njwt.encode(d, k, algorithm='HS256')",
    "import jwt\njwt.encode(d, k, algorithm=chosen)",
    "import nacl.secret\nnacl.secret.SecretBox(k)",
    "from .rsa import newkeys\nnewkeys(2048)",
    "rsa = Mine()\nrsa.encrypt(m, k)",
    "document.sign(name)\npdf.verify()",
    "import hmac\nhmac.new(k, d).verify(s)",
])
def test_similar_python_calls_stay_silent(source):
    assert py(source) == []


# ------------------------------------------------------------ Python: following keys

HEAD = ("from cryptography import x509\n"
        "from cryptography.hazmat.primitives import hashes, serialization\n"
        "from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa\n"
        "from typing import Union, cast\n")


def test_certificate_builders():
    chain = HEAD + "k = ec.generate_private_key(ec.SECP256R1())\nx509.CertificateBuilder().issuer_name(n).sign(k, hashes.SHA256())\n"
    assert py(chain)[1] == ("ECC", SIGN, None, "SECP256R1")
    steps = HEAD + "b = x509.CertificateBuilder()\nb = b.issuer_name(n)\nb = b.not_valid_after(t)\nb.sign(private_key=k, algorithm=h)\n"
    assert py(steps) == [("UNKNOWN", SIGN, None, None)]
    elsewhere = HEAD + "make_builder().sign(k, hashes.SHA256())\n"
    assert py(elsewhere) == [("UNKNOWN", SIGN, None, None)]


def test_a_loaded_key_is_followed_to_its_use():
    source = HEAD + "k = serialization.load_pem_private_key(d, None)\nk.sign(m)\n"
    assert py(source) == [("UNKNOWN", LOAD, None, None), ("UNKNOWN", SIGN, None, None)]


def test_classes_picked_from_a_table():
    source = HEAD + ("T = {'a': ed25519.Ed25519PrivateKey, 'b': ed448.Ed448PrivateKey}\n"
                     "def f(name):\n    return T[name].generate()\n")
    assert py(source) == [("ECC", GEN, None, None)]
    unknown = source.replace("ed448.Ed448PrivateKey", "Other")
    assert py(unknown) == []
    choice = HEAD + "k = (ed25519.Ed25519PrivateKey if x else ed448.Ed448PrivateKey).generate()\n"
    assert py(choice) == [("ECC", GEN, None, None)]


@pytest.mark.parametrize("source", [
    "def f(k):\n    cast(ed25519.Ed25519PrivateKey, k).sign(m)\n",
    "def key() -> ed25519.Ed25519PrivateKey:\n    return found\nkey().sign(m)\n",
    "def f(k: Union[ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey]):\n    k.sign(m)\n",
    "Key = Union[ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey]\ndef f(k: Key):\n    k.sign(m)\n",
    "class A:\n    def key(self) -> ed448.Ed448PrivateKey: ...\n    def f(self):\n        self.key().sign(m)\n",
])
def test_types_written_in_the_code(source):
    assert [f[:2] for f in py(HEAD + source)] == [("ECC", SIGN)]


def test_functions_that_call_each_other_do_not_loop():
    assert py(HEAD + "def a():\n    return b()\ndef b():\n    return a()\na().sign(m)\nx = y\ny = x\nx.generate()\n") == []
