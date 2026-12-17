// "Acme Secure Messenger": a made-up codebase for the demo.
// It mirrors system_simulation/sample_project (same story, without the
// ground-truth marker comments) so the page reads like real code.

import type { DemoFile } from "./types";

export const DEMO_NAME = "Acme Secure Messenger";

export const DEMO_FILES: DemoFile[] = [
  {
    path: "auth/key_management.py",
    language: "python",
    text: `import hashlib

from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import ec

SERVER_IDENTITY_KEY = RSA.generate(2048)


def new_session_key():
    return ec.generate_private_key(ec.SECP256R1())


def fingerprint(public_bytes: bytes) -> str:
    return hashlib.sha256(public_bytes).hexdigest()
`,
  },
  {
    path: "payments/signing.py",
    language: "python",
    text: `from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import rsa

ARCHIVE_SIGNING_KEY = RSA.generate(4096)


def make_receipt_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


# The old code used RSA.generate(1024) here. It was removed in 2023.
WARNING = "never call RSA.generate(512) in production"
`,
  },
  {
    path: "crypto/symmetric.py",
    language: "python",
    text: `import hashlib
import hmac

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def new_message_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def new_file_key() -> bytes:
    return Fernet.generate_key()


def sign_message(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()
`,
    note: "Symmetric keys and hashes are not broken by quantum computers, so this file is left alone.",
  },
  {
    path: "transport/tls_setup.cpp",
    language: "cpp",
    text: `#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

static RSA *make_server_rsa(BIGNUM *e) {
    RSA *rsa = RSA_new();
    RSA_generate_key_ex(rsa, 2048, e, nullptr);
    return rsa;
}

static EC_KEY *make_ecdsa_key() {
    return EC_KEY_new_by_curve_name(NID_secp384r1);
}

static EVP_PKEY *make_backup_key() {
    return EVP_RSA_gen(3072);
}

static const EVP_CIPHER *record_cipher() { return EVP_aes_256_gcm(); }
static const EVP_MD *record_digest() { return EVP_sha256(); }
`,
  },
  {
    path: "transport/session.cpp",
    language: "cpp",
    text: `#include <openssl/evp.h>
#include <openssl/rsa.h>

EVP_PKEY_CTX *start_key_agreement() {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
}

RSA *make_session_rsa(BIGNUM *e) {
    RSA *rsa = RSA_new();
    RSA_generate_key_ex(
        rsa,
        2048,
        e, nullptr);
    return rsa;
}
`,
  },
  {
    path: "legacy/old_helpers.py",
    language: "python",
    text: `from Crypto.PublicKey.RSA import generate

# Created through a directly imported function.
LEGACY_KEY = generate(2048)
`,
    note:
      "This file holds an RSA key, but the scanner reads calls like RSA.generate(...) and does not follow " +
      "directly imported functions. A clean scan is not proof that code is safe.",
  },
];

export const SCANNER_EXAMPLES: { label: string; language: "python" | "cpp"; text: string }[] = [
  {
    label: "Python with RSA and ECC",
    language: "python",
    text: `from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import ec

signing_key = RSA.generate(2048)

session_key = ec.generate_private_key(
    ec.SECP256R1()
)
`,
  },
  {
    label: "C++ with OpenSSL",
    language: "cpp",
    text: `#include <openssl/evp.h>

EVP_PKEY *make_identity_key() {
    return EVP_RSA_gen(3072);
}

EVP_PKEY_CTX *start_key_agreement() {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
}
`,
  },
  {
    label: "Symmetric crypto only",
    language: "python",
    text: `import hashlib
from cryptography.fernet import Fernet

key = Fernet.generate_key()
digest = hashlib.sha256(b"hello").hexdigest()
`,
  },
  {
    label: "Broken Python (shows an error)",
    language: "python",
    text: `def make_key(:
    return RSA.generate(2048)
`,
  },
];
