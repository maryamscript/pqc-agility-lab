"""
Recognise private keys pasted into source code as PEM text.

Only the algorithm is reported.  The key text itself is never returned,
stored or logged, so it cannot leak into a CBOM.
"""

import base64
import binascii
import re
from typing import NamedTuple, Optional


class PemKey(NamedTuple):
    primitive: str
    curve: Optional[str]
    purpose: str


BEGIN = re.compile(r"-----BEGIN ((?:[A-Z0-9]{2,9} )?PRIVATE KEY)-----")

# A header on its own (for example `if "BEGIN RSA PRIVATE KEY" in text`) is
# not a key.  The shortest real key, Ed25519, has 64 base64 characters.
MIN_BASE64 = 60

BY_LABEL = {
    "RSA PRIVATE KEY": PemKey("RSA", None, "unknown"),
    "EC PRIVATE KEY": PemKey("ECC", None, "unknown"),
    "DSA PRIVATE KEY": PemKey("DSA", None, "signature"),
    "ED25519 PRIVATE KEY": PemKey("ECC", "Ed25519", "signature"),
    # Locked with a password: a key, but its algorithm is hidden.
    "ENCRYPTED PRIVATE KEY": PemKey("UNKNOWN", None, "unknown"),
}

# "PRIVATE KEY" (PKCS#8) names its algorithm with a DER object identifier.
BY_OID = [
    (bytes.fromhex("06092a864886f70d010101"), PemKey("RSA", None, "unknown")),
    (bytes.fromhex("06072a8648ce3d0201"), PemKey("ECC", None, "unknown")),
    (bytes.fromhex("06072a8648ce380401"), PemKey("DSA", None, "signature")),
    (bytes.fromhex("06092a864886f70d010301"), PemKey("DH", None, "key_establishment")),
    (bytes.fromhex("06032b656e"), PemKey("ECC", "X25519", "key_establishment")),
    (bytes.fromhex("06032b656f"), PemKey("ECC", "X448", "key_establishment")),
    (bytes.fromhex("06032b6570"), PemKey("ECC", "Ed25519", "signature")),
    (bytes.fromhex("06032b6571"), PemKey("ECC", "Ed448", "signature")),
]

BY_SSH_NAME = [
    (b"ssh-rsa", PemKey("RSA", None, "signature")),
    (b"ssh-ed25519", PemKey("ECC", "Ed25519", "signature")),
    (b"ecdsa-sha2-", PemKey("ECC", None, "signature")),
    (b"ssh-dss", PemKey("DSA", None, "signature")),
]


def _body(text: str, start: int) -> str:
    """The base64 text between the BEGIN and END lines."""
    end = text.find("-----END", start)
    block = text[start:end if end != -1 else len(text)]
    # "Proc-Type: 4,ENCRYPTED" style header lines are not part of the key.
    return "".join(
        line.strip() for line in block.splitlines() if ":" not in line
    )


def find_private_key(text: str) -> Optional[PemKey]:
    """Return the algorithm of the first PEM private key in `text`, if any."""

    match = BEGIN.search(text)
    if not match:
        return None

    body = _body(text, match.end())
    if len(body) < MIN_BASE64 or not re.fullmatch(r"[A-Za-z0-9+/=]+", body):
        return None

    label = match.group(1)
    if label in BY_LABEL:
        return BY_LABEL[label]

    start = body[:400]
    try:
        head = base64.b64decode(start[:len(start) // 4 * 4])
    except (binascii.Error, ValueError):
        return None

    if label == "PRIVATE KEY":
        for oid, key in BY_OID:
            if oid in head[:40]:
                return key

    if label == "OPENSSH PRIVATE KEY":
        for name, key in BY_SSH_NAME:
            if name in head:
                return key

    return None     # an algorithm this project does not look for
