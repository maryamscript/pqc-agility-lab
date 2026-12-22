"""Legacy helpers: three cases that are hard for a scanner.

The original scanner missed the first and found the other two without their
size. The current one finds all three and knows the size of the first two; the
third is only known when the program runs. Reported, but not scored.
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
