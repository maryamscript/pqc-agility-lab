"""Identity and session keys for Acme Secure Messenger (fictional demo project).

Lines marked "@plant" are the ground truth for the simulation: the marker sits
on the line ABOVE the statement it describes.
"""
import hashlib

from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import ec

# @plant RSA 2048
SERVER_IDENTITY_KEY = RSA.generate(2048)


def new_session_key():
    # @plant ECC SECP256R1
    return ec.generate_private_key(ec.SECP256R1())


def fingerprint(public_bytes: bytes) -> str:
    # A hash is not public-key crypto: must not be reported.
    return hashlib.sha256(public_bytes).hexdigest()
