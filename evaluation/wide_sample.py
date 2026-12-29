"""Draw the statements that are judged for the 50-project study.

    python wide_sample.py test       up to 20 per final-test project -> labels_wide/<project>.csv
    python wide_sample.py misses     what the scanner did not report in the improvement
                                     projects -> work/misses/<project>.json (for reading, not scoring)

The list of names below was written before any of the 44 new projects was
scanned or read. It is wider than the scanner's rules and includes libraries
that the scanner does not support.
"""
import csv
import json
import random
import re
import sys
from pathlib import Path

from common import HERE, REPOS_DIR, load_repos, read_source, statement_spans
from sample import BROAD, FIELDS, draw

sys.path.insert(0, str(HERE.parent / "backend"))
SEED, SIZE = 20261222, 20

MORE = {
    "python": re.compile(
        r"\b(?:SigningKey|VerifyingKey|PrivateKey|PublicKey|KeyPair)\b\s*[.(]|\bPKey\s*\(|\bTYPE_(?:RSA|DSA|EC|DH)\b"
        r"|\.(?:generate_key|dump_privatekey|load_privatekey|load_publickey|use_privatekey\w*|set_tmp_ecdh|load_tmp_dh)\s*\("
        r"|\bload_(?:key_and_certificates|pkcs12|privatekey|publickey)\s*\(|\brsa\.newkeys\b|\b(?:ecdsa|M2Crypto|gmpy2|tlslite|rsa)\.\w+\s*\("),
    "cpp": re.compile(
        r"\bgnutls_(?:privkey|pubkey|x509_privkey|dh_params|pk)_\w+|\bgnutls_certificate_set_\w*key\w*|\bgcry_(?:ecc|mpi_powm)\w*"
        r"|\bwc_(?:\w*Rsa\w*|ecc_\w+|\w*Dh\w*|\w*(?:25519|448)\w*)|\bwolfSSL_(?:CTX_)?use_\w*PrivateKey\w*|\bmbedtls_(?:x509write_\w*key|ssl_conf_own_cert|ssl_conf_dh\w*)"
        r"|\bnettle_(?:rsa|dsa|ecdsa|ecc|ed25519|curve25519)_\w+|\b(?:crypto_sign|crypto_box|crypto_scalarmult|crypto_kx)\w*|\bcurve25519_\w+|\bed25519_\w+"
        r"|\bPKCS12_parse\b|\bPEM_(?:read|read_bio)_\w*(?:Parameters|DHparams)\b|\bSSL_CTX_set0_tmp_dh_pkey\b|\bSSL_(?:CTX_)?use_cert_and_key\b"
        r"|\b(?:PK11|SECKEY|NSS|CERT)_\w*(?:Key|Sign|Verify|Derive)\w*|\bC_(?:GenerateKeyPair|Sign|SignInit|Verify|VerifyInit|DeriveKey)\b|\bCrypt(?:GenKey|ImportKey|SignHash\w*|VerifySignature\w*)\b"),
}


def files_of(root):
    from app.scanner.paths import source_files
    for path in source_files(Path(root)):
        yield path.relative_to(root).as_posix(), "python" if path.suffix.lower() == ".py" else "cpp"


def candidates(root):
    rows = []
    for path, language in files_of(root):
        text = read_source(Path(root, path))
        if text is None:        # an old text encoding: still readable, one byte per letter
            text = Path(root, path).read_bytes().decode("latin-1").replace("\r\n", "\n")
        patterns = BROAD[language], MORE[language]
        if not any(p.search(text) for p in patterns):
            continue
        lines, span_of, seen = text.split("\n"), statement_spans(text, language), {}
        for number, line in enumerate(lines, 1):
            if any(p.search(line) for p in patterns):
                seen.setdefault(span_of(number), number)
        for (first, last), hit in sorted(seen.items()):
            rows.append({"file": path, "line": first, "end_line": last,
                         "excerpt": " ".join(lines[hit - 1].split())[:120]})
    return rows


def sample_test():
    (HERE / "labels_wide").mkdir(exist_ok=True)
    for repo in load_repos("repos_wide.json"):
        target = HERE / "labels_wide" / f"{repo['name']}.csv"
        if repo["set"] != "test":
            continue
        if target.exists():
            print(f"{target.name} exists and is kept")
            continue
        pool = candidates(REPOS_DIR / repo["name"])
        rows = draw(pool, SIZE, f"{SEED}:{repo['name']}")
        with target.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, FIELDS, restval="", lineterminator="\n")
            writer.writeheader()
            for number, row in enumerate(rows, 1):
                writer.writerow({"id": f"{repo['name']}-{number:02}", **row})
        print(f"{repo['name']}: {len(rows)} of {len(pool)} candidate statements")


def list_misses(size=60):
    from scan_wide import all_repos
    out = HERE / "work" / "misses"
    out.mkdir(parents=True, exist_ok=True)
    for repo in all_repos():
        if repo["set"] != "improve":
            continue
        report = json.loads((HERE / "results_wide" / "before" / f"{repo['name']}.json").read_text(encoding="utf-8"))
        found = {}
        for f in report["findings"]:
            found.setdefault(f["file"], []).append(f["line"])
        pool = candidates(REPOS_DIR / repo["name"])
        missed = [r for r in pool if not any(r["line"] <= n <= r["end_line"] for n in found.get(r["file"], ()))]
        rng = random.Random(f"misses:{repo['name']}")
        (out / f"{repo['name']}.json").write_text(json.dumps({
            "repo": repo["name"], "candidates": len(pool), "not_reported": len(missed),
            "sample_not_reported": draw(missed, size, f"misses:{repo['name']}"),
            "sample_reported": sorted(rng.sample(report["findings"], min(25, len(report["findings"]))),
                                      key=lambda f: (f["file"], f["line"]))}, indent=1), encoding="utf-8")
        print(f"{repo['name']:<14} candidates={len(pool)} not reported={len(missed)} findings={len(report['findings'])}")


if __name__ == "__main__":
    {"test": sample_test, "misses": list_misses}[sys.argv[1]]()
