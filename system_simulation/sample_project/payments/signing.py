"""Receipt and archive signing (fictional demo project)."""
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import rsa

# @plant RSA 4096
ARCHIVE_SIGNING_KEY = RSA.generate(4096)


def make_receipt_key():
    # @plant RSA 3072
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


# Decoys: these mention key generation but do not perform it.
# The old code used RSA.generate(1024) here; it was removed in 2023.
WARNING = "never call RSA.generate(512) in production"
