"""Legacy helpers. The scanner is NOT expected to find everything in here.

These cases are the scanner's documented blind spots (docs/threat-model.md,
section 5). The simulation reports what happens to them but does not count
them as failures.
"""
from Crypto.PublicKey import RSA
from Crypto.PublicKey.RSA import generate

# @blind direct-import
LEGACY_KEY = generate(2048)

KEY_BITS = 3072
# @blind size-in-variable
BACKUP_KEY = RSA.generate(KEY_BITS)


def _wrap(bits):
    # @blind wrapper-function
    return RSA.generate(bits)
