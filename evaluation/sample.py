"""Draw the seeded sample that people label.

Candidates come from a deliberately broad list of API names, wider than any
scanner's rules and including libraries no scanner supports. Lines are grouped
into statements, and statements are sampled uniformly without replacement.
"""
import argparse
import csv
import random
import re
from pathlib import Path

from common import HERE, REPOS_DIR, load_repos, read_source, source_files, statement_spans

SEED = 20261221
SIZE = 50
FIELDS = ["id", "file", "line", "end_line", "excerpt", "proposed_label", "library", "reason", "human_label", "reviewer"]

BROAD = {
    "python": re.compile(
        r"\b(?:rsa|dsa|ec|dh|RSA|DSA|DSS|ECC|x25519|x448|ed25519|ed448|padding)\.(?!key\b|pub\b)\w+"
        r"|\b(?:X25519|X448|Ed25519|Ed448|RSA|EC|EllipticCurve|DSA|DH)(?:Private|Public)\w*"
        r"|\bload_\w*(?:key|certificate|parameters)\w*\s*\(|\bgenerate_(?:private_key|parameters)\b"
        r"|\.(?:sign|verify|exchange|derive|import_?key|public_key|private_key|private_bytes|public_bytes)\s*\("
        r"|\b(?:ECDSA|ECDH|OAEP|PSS|PKCS1v15|PKCS1_\w+|pkcs1_15|Prehashed)\b"
        r"|\bpow\s*\(|\bnacl\.|\bload_cert_chain\s*\(|BEGIN [A-Z ]*PRIVATE KEY"),
    "cpp": re.compile(
        r"\b(?:RSA|DSA|DH|ECDSA|ECDH|EC_KEY|EC_GROUP|EC_POINT|EVP_PKEY|OSSL_DECODER|OSSL_ENCODER|OSSL_STORE)_\w+"
        r"|\bEVP_(?:RSA|EC)_gen\b|\bEVP_(?:Digest)?(?:Sign|Verify)\w*|\bEVP_(?:Seal|Open)(?:Init|Final)\w*"
        r"|\b(?:PEM_read|PEM_write|d2i|i2d)_\w*(?:Key|KEY|params)\w*|\bENGINE_load_\w*key\w*"
        r"|\bSSL_(?:CTX_)?(?:use_\w*(?:PrivateKey|certificate)\w*|set_\w*(?:ecdh|tmp_dh|dh_auto|groups|curves)\w*)"
        r"|\bmbedtls_(?:rsa|ecp|ecdsa|ecdh|pk|dhm)_\w+|\bgcry_pk_\w+|\bpsa_(?:sign|verify|raw_key|generate_key|import_key)\w*"
        r"|\bBCrypt(?:ImportKeyPair|GenerateKeyPair|FinalizeKeyPair|SignHash|VerifySignature|SecretAgreement|DeriveKey|Encrypt|Decrypt)\b"
        r"|\bQc3(?:CalculateSignature|VerifySignature|GenerateDiffieHellman\w*|CalculateDiffieHellman\w*|GenerateDH\w*|CalculateDH\w*|EncryptData|DecryptData|ExtractPublicKey|ImportKey)\w*|\bbn_mod_exp\b|\bBN_mod_exp\w*|BEGIN [A-Z ]*PRIVATE KEY"),
}


def candidates_in(text, language):
    """One (first line, last line, matching line) per statement."""
    span_of = statement_spans(text, language)
    seen = {}
    for number, line in enumerate(text.split("\n"), 1):
        if BROAD[language].search(line):
            seen.setdefault(span_of(number), number)
    return [(first, last, line) for (first, last), line in sorted(seen.items())]


def draw(candidates, size, seed):
    """Uniform sample, independent of the order the candidates arrive in."""
    ordered = sorted(candidates, key=lambda c: (c["file"], c["line"], c["end_line"]))
    chosen = random.Random(seed).sample(ordered, min(size, len(ordered)))
    return sorted(chosen, key=lambda c: (c["file"], c["line"], c["end_line"]))


def collect(root):
    rows = []
    for path, language in source_files(root):
        text = read_source(Path(root, path))
        if text is None:
            continue
        lines = text.split("\n")
        for first, last, hit in candidates_in(text, language):
            rows.append({"file": path, "line": first, "end_line": last,
                         "excerpt": " ".join(lines[hit - 1].split())[:120]})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="overwrite existing label files")
    args = parser.parse_args()
    (HERE / "labels").mkdir(exist_ok=True)
    for repo in load_repos():
        target = HERE / "labels" / f"{repo['name']}.csv"
        if target.exists() and not args.force:
            print(f"{target.name} exists; use --force to replace it and lose its labels")
            continue
        pool = collect(REPOS_DIR / repo["name"])
        rows = draw(pool, SIZE, f"{SEED}:{repo['name']}")
        with target.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, FIELDS, restval="", lineterminator="\n")
            writer.writeheader()
            for number, row in enumerate(rows, 1):
                writer.writerow({"id": f"{repo['name']}-{number:02}", **row})
        print(f"{repo['name']}: {len(rows)} of {len(pool)} candidate statements")


if __name__ == "__main__":
    main()
