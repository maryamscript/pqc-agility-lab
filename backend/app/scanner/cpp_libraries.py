"""
C and C++ cryptography libraries other than OpenSSL: which function does what.

Each entry says which algorithm a function uses, for what, and where in its
arguments the size, curve or algorithm is given.  `cpp_ast.py` does the work.

The entries were chosen from what the scanner missed in the "improve" projects
of evaluation/repos_wide.json, never from the projects used for the final test.
"""

import re
from typing import NamedTuple, Optional

from app.scanner.python_ast import (
    ENC, GEN, KEM, KEX, LOAD, SIG, SIGN, UNKNOWN, UNKNOWN_ALGORITHM,
)


class Rule(NamedTuple):
    primitive: str
    usage: str
    purpose: str = UNKNOWN
    size_arg: Optional[int] = None
    curve_arg: Optional[int] = None
    library: str = "OpenSSL"
    algorithm_arg: Optional[int] = None     # the argument that names the algorithm
    key_arg: Optional[int] = None           # the key; NULL here means "no key"
    curve: Optional[str] = None             # the function works on one curve only
    only_if_known: bool = False             # the function also handles other algorithms


class Algorithm(NamedTuple):
    primitive: str
    curve: Optional[str]
    purpose: str
    size: Optional[int] = None


# The code shows that something else is used, for example HMAC or ML-KEM.
NOT_VULNERABLE = Algorithm("", None, UNKNOWN)

OTHER_KIND = re.compile(
    r"HMAC|CMAC|AES|DES3|3DES|CHACHA|POLY1305|SIPHASH|HKDF|PBKDF|SCRYPT|TLS1_PRF|"
    r"ML_?KEM|ML_?DSA|SLH_?DSA|KYBER|DILITHIUM|SECRET_KEY|RAW_DATA")

NAMES = [(re.compile(pattern), algorithm) for pattern, algorithm in (
    (r"X25519|(?:CURVE|CV|MONTGOMERY)_?25519", Algorithm("ECC", "X25519", KEM)),
    (r"X448|CURVE448", Algorithm("ECC", "X448", KEM)),
    (r"ED_?25519", Algorithm("ECC", "Ed25519", SIG)),
    (r"ED_?448", Algorithm("ECC", "Ed448", SIG)),
    (r"EDDSA|ECDSA", Algorithm("ECC", None, SIG)),
    (r"ECDH", Algorithm("ECC", None, KEM)),
    (r"(?<![A-Z])ECC?(?![A-Z])|ECC(?:PUBLIC|PRIVATE)", Algorithm("ECC", None, UNKNOWN)),
    (r"RSA_?PSS|RSA_SIGN|RSASSA", Algorithm("RSA", None, SIG)),
    (r"RSA_?OAEP|RSA_KEYX|RSAES", Algorithm("RSA", None, KEM)),
    (r"RSA", Algorithm("RSA", None, UNKNOWN)),
    (r"DSA|DSS", Algorithm("DSA", None, SIG)),
    (r"(?<![A-Z])DHE?(?![A-Z])|DH(?:PUBLIC|PRIVATE)", Algorithm("DH", None, KEM)),
)]


def algorithm_in(text: str) -> Optional[Algorithm]:
    """The algorithm in a constant's name, such as GNUTLS_PK_RSA."""
    text = text.upper()
    if OTHER_KIND.search(text):
        return NOT_VULNERABLE
    for pattern, algorithm in NAMES:
        if pattern.search(text):
            curve = re.search(r"P_?(256|384|521)(?!\d)", text)
            if algorithm == Algorithm("ECC", None, algorithm.purpose) and curve:
                return algorithm._replace(curve=f"P-{curve.group(1)}")
            return algorithm
    return None


LIBRARY_RULES: dict[str, Rule] = {}


def _add(library: str, primitive: str, usage: str, names: str, purpose: str = "", **where):
    """`names` is a list in one string; "a_{b,c}" is short for "a_b a_c"."""
    purpose = purpose or {SIGN: SIG, KEX: KEM, ENC: KEM}.get(
        usage, {"DH": KEM, "DSA": SIG}.get(primitive, UNKNOWN))
    for name in names.split():
        options = re.search(r"\{(.*?)\}", name)
        for option in options.group(1).split(",") if options else [""]:
            full = name.replace(options.group(0), option) if options else name
            LIBRARY_RULES[full] = Rule(primitive, usage, purpose, library=library, **where)


ANY = UNKNOWN_ALGORITHM     # the key can be of any kind: a person has to check

# ------------------------------------------------------------------ mbedTLS
_L = "mbedTLS"
_add(_L, "RSA", GEN, "mbedtls_rsa_gen_key", size_arg=3)
_add(_L, "ECC", GEN, "mbedtls_ecp_gen_keypair mbedtls_ecp_gen_keypair_base")
_add(_L, "ECC", GEN, "mbedtls_ecp_gen_key", curve_arg=0)
_add(_L, "ECC", GEN, "mbedtls_ecdsa_genkey", SIG, curve_arg=1)
_add(_L, "ECC", GEN, "mbedtls_ecdh_{gen_public,make_public,make_params}", KEM)
_add(_L, "DH", GEN, "mbedtls_dhm_{make_public,make_params}")
_add(_L, ANY, LOAD, "mbedtls_pk_parse_{key,keyfile,public_key,public_keyfile,subpubkey}")
_add(_L, "RSA", LOAD, "mbedtls_rsa_{parse_key,parse_pubkey,import,import_raw}")
_add(_L, "ECC", LOAD, "mbedtls_ecp_read_key", curve_arg=0)
_add(_L, "ECC", LOAD, "mbedtls_ecp_point_read_binary")
_add(_L, "DH", LOAD, "mbedtls_dhm_{parse_dhm,parse_dhmfile,set_group,read_public}")
_add(_L, ANY, LOAD, "mbedtls_ssl_{conf_own_cert,set_hs_own_cert}", SIG, key_arg=2)
_add(_L, ANY, SIGN, "mbedtls_pk_{sign,sign_ext,sign_restartable,verify,verify_ext,verify_restartable}")
_add(_L, ANY, SIGN, "mbedtls_x509write_{crt_der,crt_pem,csr_der,csr_pem}")
_add(_L, "ECC", SIGN, "mbedtls_ecdsa_{sign,sign_det_ext,sign_restartable,verify,verify_restartable}")
_add(_L, "ECC", SIGN, "mbedtls_ecdsa_{write_signature,write_signature_ext,write_signature_restartable}")
_add(_L, "ECC", SIGN, "mbedtls_ecdsa_{read_signature,read_signature_restartable}")
_add(_L, "RSA", SIGN, "mbedtls_rsa_{pkcs1_sign,pkcs1_verify,rsassa_pkcs1_v15_sign,rsassa_pkcs1_v15_verify}")
_add(_L, "RSA", SIGN, "mbedtls_rsa_rsassa_pss_{sign,sign_ext,verify,verify_ext}")
_add(_L, "RSA", ENC, "mbedtls_rsa_{pkcs1_encrypt,pkcs1_decrypt,rsaes_oaep_encrypt,rsaes_oaep_decrypt}")
_add(_L, "RSA", ENC, "mbedtls_rsa_{rsaes_pkcs1_v15_encrypt,rsaes_pkcs1_v15_decrypt,public,private}")
_add(_L, "RSA", ENC, "mbedtls_pk_{encrypt,decrypt}")
_add(_L, "ECC", KEX, "mbedtls_ecdh_{compute_shared,calc_secret} mbedtls_ecp_{mul,mul_restartable}")
_add(_L, "DH", KEX, "mbedtls_dhm_calc_secret mbedtls_ssl_conf_dh_{param_bin,param_ctx}")
_add(_L, ANY, GEN, "psa_generate_key", only_if_known=True)
_add(_L, ANY, LOAD, "psa_import_key", only_if_known=True)
_add(_L, ANY, SIGN, "psa_{sign_hash,sign_message,verify_hash,verify_message}")
_add(_L, ANY, KEX, "psa_raw_key_agreement")
_add(_L, "RSA", ENC, "psa_asymmetric_{encrypt,decrypt}")

# ------------------------------------------------------------------ GnuTLS
_L = "GnuTLS"
_add(_L, ANY, GEN, "gnutls_{privkey,x509_privkey}_generate gnutls_{privkey,x509_privkey}_generate2",
     algorithm_arg=1, size_arg=2)
_add(_L, "DH", GEN, "gnutls_dh_params_generate2", size_arg=1)
_add(_L, ANY, LOAD, "gnutls_privkey_import_{x509,x509_raw,url,pkcs11,pkcs11_url,ext,ext2,ext3,ext4}")
_add(_L, ANY, LOAD, "gnutls_x509_privkey_{import,import2,import_pkcs8,import_openssl}")
_add(_L, ANY, LOAD, "gnutls_pubkey_{import,import_url,import_pkcs11,import_privkey}")
for _p, _k in (("RSA", "rsa"), ("DSA", "dsa"), ("ECC", "ecc")):
    _add(_L, _p, LOAD, f"gnutls_{{privkey,x509_privkey,pubkey}}_import_{_k}_raw "
                       f"gnutls_{{privkey,x509_privkey,pubkey}}_import_{_k}_raw2")
_add(_L, "ECC", LOAD, "gnutls_{privkey,pubkey}_import_ecc_x962")
_add(_L, ANY, LOAD, "gnutls_certificate_set_{key,x509_key,x509_key_file,x509_key_file2}", SIG)
_add(_L, ANY, LOAD, "gnutls_certificate_set_x509_{key_mem,key_mem2,simple_pkcs12_file,simple_pkcs12_mem}", SIG)
_add(_L, "DH", LOAD, "gnutls_dh_params_{import_pkcs3,import_raw,import_raw2,import_raw3}")
_add(_L, "DH", KEX, "gnutls_certificate_set_{dh_params,known_dh_params}")
_add(_L, ANY, SIGN, "gnutls_privkey_sign_{data,data2,hash,hash2} gnutls_x509_privkey_sign_{data,hash}")
_add(_L, ANY, SIGN, "gnutls_pubkey_verify_{data,data2,hash,hash2}")
_add(_L, ANY, SIGN, "gnutls_x509_{crt_sign,crt_sign2,crq_sign,crq_sign2,crl_sign,crl_sign2}")
_add(_L, ANY, SIGN, "gnutls_x509_{crt_privkey_sign,crq_privkey_sign,crl_privkey_sign}")
_add(_L, "RSA", ENC, "gnutls_pubkey_encrypt_data gnutls_privkey_{decrypt_data,decrypt_data2}")
_add(_L, ANY, KEX, "gnutls_privkey_derive_secret")

# ------------------------------------------------------------------ wolfSSL
# Its wolfSSL_RSA_sign(...) style copies of OpenSSL names are found by
# taking the "wolfSSL_" away; these are the names of its own.
_L = "wolfSSL"
_add(_L, ANY, LOAD, "wolfSSL_{CTX_use,use}_PrivateKey_buffer wolfSSL_{CTX_use,use}_PrivateKey_file", SIG)
_add(_L, "RSA", LOAD, "wolfSSL_{CTX_use,use}_RSAPrivateKey_file", SIG)
_add(_L, "DH", KEX, "wolfSSL_{CTX_SetTmpDH,SetTmpDH} wolfSSL_{CTX_SetTmpDH,SetTmpDH}_file "
                    "wolfSSL_{CTX_SetTmpDH,SetTmpDH}_buffer")
_add(_L, "RSA", GEN, "wc_MakeRsaKey", size_arg=1)
_add(_L, "RSA", LOAD, "wc_Rsa{PrivateKeyDecode,PublicKeyDecode,PublicKeyDecodeRaw}")
_add(_L, "RSA", SIGN, "wc_RsaSSL_{Sign,Verify,VerifyInline} wc_RsaPSS_{Sign,Sign_ex,Verify,Verify_ex}")
_add(_L, "RSA", ENC, "wc_Rsa{PublicEncrypt,PublicEncrypt_ex,PrivateDecrypt,PrivateDecrypt_ex}")
_add(_L, "ECC", GEN, "wc_ecc_make_key")
_add(_L, "ECC", GEN, "wc_ecc_make_key_ex", curve_arg=3)
_add(_L, "ECC", LOAD, "wc_ecc_import_{x963,x963_ex,private_key,private_key_ex,raw,raw_ex}")
_add(_L, "ECC", LOAD, "wc_Ecc{PrivateKeyDecode,PublicKeyDecode}")
_add(_L, "ECC", SIGN, "wc_ecc_{sign_hash,sign_hash_ex,verify_hash,verify_hash_ex}")
_add(_L, "ECC", KEX, "wc_ecc_{shared_secret,shared_secret_ex}")
_add(_L, "DH", GEN, "wc_DhGenerateKeyPair")
_add(_L, "DH", LOAD, "wc_Dh{SetKey,SetKey_ex,KeyDecode}")
_add(_L, "DH", KEX, "wc_DhAgree")
_add(_L, "DSA", GEN, "wc_MakeDsaKey")
_add(_L, "DSA", SIGN, "wc_Dsa{Sign,Verify}")
for _k, _c in (("curve25519", "X25519"), ("curve448", "X448")):
    _add(_L, "ECC", GEN, f"wc_{_k}_make_key", KEM, curve=_c)
    _add(_L, "ECC", LOAD, f"wc_{_k}_import_{{private,private_ex,public,public_ex,private_raw}}", KEM, curve=_c)
    _add(_L, "ECC", KEX, f"wc_{_k}_{{shared_secret,shared_secret_ex}}", curve=_c)
for _k, _c in (("ed25519", "Ed25519"), ("ed448", "Ed448")):
    _add(_L, "ECC", GEN, f"wc_{_k}_make_key", SIG, curve=_c)
    _add(_L, "ECC", LOAD, f"wc_{_k}_import_{{public,private_key,private_only}}", SIG, curve=_c)
    _add(_L, "ECC", SIGN, f"wc_{_k}_{{sign_msg,sign_msg_ex,verify_msg,verify_msg_ex}}", curve=_c)

# ------------------------------------------------------------------ libgcrypt
_L = "libgcrypt"
_add(_L, ANY, GEN, "gcry_pk_genkey")
_add(_L, ANY, SIGN, "gcry_pk_{sign,verify}")
_add(_L, ANY, ENC, "gcry_pk_{encrypt,decrypt}")
_add(_L, ANY, LOAD, "gcry_sexp_{build,sscan,new}", only_if_known=True)

# ------------------------------------------------------------------ NSS
_L = "NSS"
_add(_L, ANY, GEN, "PK11_{GenerateKeyPair,GenerateKeyPairWithFlags,GenerateKeyPairWithOpFlags}", algorithm_arg=1)
_add(_L, "RSA", GEN, "SECKEY_CreateRSAPrivateKey", size_arg=0)
_add(_L, "ECC", GEN, "SECKEY_CreateECPrivateKey")
_add(_L, "DSA", GEN, "PK11_{PQG_ParamGen,PQG_ParamGenSeedLen}")
_add(_L, ANY, LOAD, "PK11_Import{DERPrivateKeyInfoAndReturnKey,PrivateKeyInfoAndReturnKey,EncryptedPrivateKeyInfoAndReturnKey}")
_add(_L, ANY, LOAD, "PK11_Import{DERPrivateKeyInfo,PrivateKeyInfo,EncryptedPrivateKeyInfo} SECKEY_ExtractPublicKey")
_add(_L, ANY, LOAD, "SSL_{ConfigServerCert,ConfigSecureServer}", SIG)
_add(_L, ANY, SIGN, "PK11_{Sign,Verify}")
_add(_L, ANY, SIGN, "PK11_{SignWithMechanism,VerifyWithMechanism}", algorithm_arg=1)
_add(_L, ANY, SIGN, "SGN_{NewContext,NewContextWithAlgorithmID,Digest} SEC_{SignData,DerSignData}")
_add(_L, ANY, SIGN, "VFY_{CreateContext,CreateContextDirect,CreateContextWithAlgorithmID}")
_add(_L, ANY, SIGN, "VFY_{VerifyData,VerifyDataDirect,VerifyDataWithAlgorithmID,VerifyDigest,VerifyDigestDirect}")
_add(_L, ANY, KEX, "PK11_{PubDerive,PubDeriveWithKDF}")
_add(_L, "RSA", ENC, "PK11_{PubWrapSymKey,PubUnwrapSymKey,PubEncrypt,PrivDecrypt}")
_add(_L, "RSA", ENC, "PK11_{PubEncryptPKCS1,PrivDecryptPKCS1,PubEncryptRaw,PubDecryptRaw,PrivDecryptRaw}")

# ------------------------------------------------------------------ Windows
_L = "Windows"
_add(_L, ANY, GEN, "BCryptGenerateKeyPair", size_arg=2)
_add(_L, ANY, LOAD, "BCryptImportKeyPair", algorithm_arg=2)
_add(_L, ANY, GEN, "NCryptCreatePersistedKey", algorithm_arg=2)
_add(_L, ANY, LOAD, "NCryptImportKey", algorithm_arg=2)
_add(_L, ANY, LOAD, "CryptAcquireCertificatePrivateKey PFXImportCertStore")
_add(_L, ANY, SIGN, "BCrypt{SignHash,VerifySignature} NCrypt{SignHash,VerifySignature}")
_add(_L, ANY, SIGN, "CryptSignHash{,A,W} CryptVerifySignature{,A,W}")
_add(_L, ANY, KEX, "{B,N}CryptSecretAgreement")
_add(_L, ANY, GEN, "CryptGenKey", algorithm_arg=1, only_if_known=True)
# These also do AES.  Asking for RSA padding shows that it is RSA.
RSA_PADDING_SHOWS_RSA = {
    "BCryptEncrypt": 9, "BCryptDecrypt": 9, "NCryptEncrypt": 7, "NCryptDecrypt": 7,
}

# ------------------------------------------------------------------ libsodium, NaCl
_L = "libsodium"
_add(_L, "ECC", GEN, "crypto_sign_{keypair,seed_keypair,ed25519_keypair,ed25519_seed_keypair}", SIG, curve="Ed25519")
_add(_L, "ECC", SIGN, "crypto_{sign,sign_open,sign_detached,sign_verify_detached}", curve="Ed25519")
_add(_L, "ECC", SIGN, "crypto_sign_{ed25519,ed25519_open,ed25519_detached,ed25519_verify_detached}", curve="Ed25519")
_add(_L, "ECC", GEN, "crypto_{box_keypair,box_seed_keypair,kx_keypair,kx_seed_keypair}", KEM, curve="X25519")
_add(_L, "ECC", GEN, "crypto_scalarmult_{base,curve25519_base}", KEM, curve="X25519")
_add(_L, "ECC", KEX, "crypto_{scalarmult,scalarmult_curve25519}", curve="X25519")
_add(_L, "ECC", KEX, "crypto_box_{easy,open_easy,detached,open_detached,seal,seal_open,beforenm}", curve="X25519")
_add(_L, "ECC", KEX, "crypto_kx_{client_session_keys,server_session_keys}", curve="X25519")

# ------------------------------------------------------------------ smaller ones
_add("BoringSSL", ANY, LOAD, "SSL_{CTX_set,set}_chain_and_key", SIG)
_add("BoringSSL", "ECC", LOAD, "EVP_HPKE_KEY_init", KEM)
_add("BoringSSL", "ECC", GEN, "EVP_HPKE_KEY_generate", KEM)
_add("ed25519", "ECC", GEN, "ed25519_create_keypair", SIG, curve="Ed25519")
_add("ed25519", "ECC", SIGN, "ed25519_{sign,verify}", curve="Ed25519")
_add("ed25519", "ECC", KEX, "ed25519_key_exchange", curve="X25519")
_add("libfido2", ANY, GEN, "fido_dev_make_cred", SIG)
_add("libfido2", ANY, SIGN, "fido_dev_get_assert fido_assert_verify fido_cred_{verify,verify_self}")

# PKCS#11 (smart cards) is called through a table of functions: p11->C_Sign().
# The same functions do AES and HMAC, so the mechanism decides when it is visible.
_L = "PKCS#11"
_add(_L, ANY, GEN, "->C_GenerateKeyPair")
_add(_L, ANY, SIGN, "->C_{SignInit,VerifyInit,Sign,Verify}")
_add(_L, ANY, KEX, "->C_DeriveKey", only_if_known=True)
_add(_L, "RSA", ENC, "->C_{EncryptInit,DecryptInit}", only_if_known=True)

# The algorithm was chosen by an earlier call that shares a variable:
# function -> (its argument, the earlier call, the argument naming the algorithm)
SETUP = {
    "BCryptGenerateKeyPair": (0, "BCryptOpenAlgorithmProvider", 1),
    "BCryptImportKeyPair": (0, "BCryptOpenAlgorithmProvider", 1),
    "psa_generate_key": (0, "psa_set_key_type", 1),
    "psa_import_key": (0, "psa_set_key_type", 1),
    "OSSL_DECODER_from_bio": (0, "OSSL_DECODER_CTX_new_for_pkey", 3),
    "OSSL_DECODER_from_fp": (0, "OSSL_DECODER_CTX_new_for_pkey", 3),
    "OSSL_DECODER_from_data": (0, "OSSL_DECODER_CTX_new_for_pkey", 3),
}

# libgcrypt describes a key as text: "(private-key(rsa(n %m)(e %m)))".
GCRYPT_KEY = re.compile(r"\((?:private|public)-key\s*\((?:\d+:)?(\w+)")
GCRYPT_ANY = re.compile(r"\((?:genkey|private-key|public-key|sig-val|enc-val)\s*\((?:\d+:)?(\w+)")
