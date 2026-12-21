"""What a simple grep-style audit tool would do.

One pass per line over the raw text, matching well-known crypto calls by name.
It does not know about comments, strings, imports or multi-line calls. The
patterns were written and committed BEFORE any results were looked at; do not
tune them afterwards.
"""
import re

PATTERNS = {
    "python": [
        ("key_generation", r"\bRSA\.generate\s*\(|\bDSA\.generate\s*\(|\bECC\.generate\s*\(|\bgenerate_private_key\s*\(|\bgenerate_parameters\s*\(|\b(?:X25519|X448|Ed25519|Ed448)PrivateKey\.generate\s*\("),
        ("key_loading", r"\bload_(?:pem|der|ssh)_(?:private|public)_key\s*\(|\b(?:RSA|DSA|ECC)\.import_?[kK]ey\s*\(|\bfrom_(?:private|public)_bytes\s*\("),
        ("signing", r"\.(?:sign|verify)\s*\("),
        ("key_exchange", r"\.exchange\s*\("),
        ("encryption", r"\bPKCS1_(?:OAEP|v1_5)\.new\s*\(|\bOAEP\s*\("),
    ],
    "cpp": [
        ("key_generation", r"\b(?:RSA_generate_key(?:_ex)?|EC_KEY_generate_key|EC_KEY_new_by_curve_name|DH_generate_key|DSA_generate_key|EVP_PKEY_keygen|EVP_PKEY_generate|EVP_RSA_gen|EVP_EC_gen|EVP_PKEY_Q_keygen)\s*\("),
        ("key_loading", r"\b(?:PEM_read(?:_bio)?_\w*(?:PrivateKey|PUBKEY|PublicKey)|d2i_\w*(?:PrivateKey|PublicKey|PUBKEY)\w*|SSL_CTX_use_\w*PrivateKey\w*)\s*\("),
        ("signing", r"\b(?:RSA_sign|RSA_verify|ECDSA_(?:do_)?(?:sign|verify)|DSA_(?:do_)?(?:sign|verify)|EVP_PKEY_(?:sign|verify)|EVP_Digest(?:Sign|Verify)\w*)\s*\("),
        ("key_exchange", r"\b(?:ECDH_compute_key|DH_compute_key|EVP_PKEY_derive)\s*\("),
        ("encryption", r"\b(?:RSA_(?:public|private)_(?:en|de)crypt|EVP_PKEY_(?:en|de)crypt)\s*\("),
    ],
}
PATTERNS = {lang: [(usage, re.compile(p)) for usage, p in rows] for lang, rows in PATTERNS.items()}
HARDCODED = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
KEY_SIZE = re.compile(r"\b(1024|2048|3072|4096|8192)\b")
CURVE = re.compile(r"\b(SECP\w+R1|NID_(?:X9_62_)?\w*(?:prime|secp)\w+|P-(?:256|384|521)|[XE]d?25519)\b")


def scan(text, language):
    findings = []
    for number, line in enumerate(text.split("\n"), 1):
        size, curve = KEY_SIZE.search(line), CURVE.search(line)
        usages = [u for u, pattern in PATTERNS[language] if pattern.search(line)]
        if HARDCODED.search(line):
            usages.append("hardcoded_key")
        for usage in usages:
            findings.append({"line": number, "usage": usage, "primitive": None,
                             "key_size": int(size.group(1)) if size else None,
                             "curve": curve.group(1) if curve else None})
    return findings
