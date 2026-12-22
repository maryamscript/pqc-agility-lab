# Post-Quantum Cryptography Design

## 1. Why migrate

Shor's algorithm, run on a large enough quantum computer, breaks the
mathematical problems behind **RSA**, **Diffie-Hellman** and **elliptic-curve**
cryptography (ECDH, ECDSA, X25519, Ed25519). Symmetric ciphers and hashes are
affected much less (Grover's algorithm roughly halves the effective key
length), so AES-256 and SHA-256 are not the target of this project.

The practical danger starts **before** such a computer exists: an attacker can
record encrypted traffic today and decrypt it later ("harvest now, decrypt
later"). Data that must stay secret for many years is therefore exposed now.
`backend/app/risk/simulation.py` models this (section 5).

## 2. Algorithms used

The NIST post-quantum standards were published in August 2024:

| Standard | Algorithm | Purpose | Used here |
|---|---|---|---|
| FIPS 203 | ML-KEM (from CRYSTALS-Kyber) | Key establishment | `ML-KEM-768` (NIST security category 3) |
| FIPS 204 | ML-DSA (from CRYSTALS-Dilithium) | Digital signatures | Named in the policy for signature migration |
| FIPS 205 | SLH-DSA (from SPHINCS+) | Hash-based signatures | Not used |

`ML-KEM-768` is the balanced choice (ML-KEM-512 is category 1, ML-KEM-1024 is
category 5). Verify current guidance at https://csrc.nist.gov before citing
these in the final report; recommendations are still evolving.

## 3. Hybrid mode

In `PQC_HYBRID` mode a key exchange runs **both** a classical KEM and ML-KEM
and combines the two shared secrets. The aim is that the result stays secure as
long as **either** algorithm is unbroken: against a flaw in the newer PQC
algorithm, and against quantum attacks on the classical one. This project's way
of combining them has not been proven or reviewed (section 7).

`shim/src/pqc_shim.cpp` implements this with OpenSSL 3.5:

- **Classical part:** ECDH on P-256 with a fresh key each time, used as a KEM.
  This is the default. RSA-3072 can be chosen instead (see below).
- **Post-quantum part:** ML-KEM-768 (FIPS 203).
- **Combining:** HKDF-SHA256 over both secrets, bound to both ciphertexts.

The combination is this project's own and does not claim to match a published
hybrid standard. TLS 1.3 deployments commonly use X25519 with ML-KEM-768.

The three modes are `CLASSICAL`, `PQC_HYBRID` and `PQC_ONLY`. If ML-KEM is not
available, `fallback: false` makes the program refuse to start; `true` uses the
classical algorithm and prints a warning. Fallback is never used because an
operation failed.

### The RSA option

RSA is one of the algorithms the scanner looks for, so the shim can also run
with RSA-3072 as its classical algorithm. One policy line switches it:

```yaml
classical:
  algorithm: RSA-3072            # leave this line out for ECDH-P256
```

It applies to `CLASSICAL`, to the classical half of `PQC_HYBRID` and to the
fallback. `PQC_ONLY` has no classical part and ignores it. Keys made with one
algorithm do not work with the other.

**RSA-3072 is not quantum-safe**, and neither is ECDH. On its own it only shows
that the program can change algorithm without a code change. The protection
against a quantum computer comes from ML-KEM.

How it works:

1. **RSASVE** (NIST SP 800-56B, done by OpenSSL): pick a random number as large
   as the key and encrypt it with RSA, without padding. PKCS#1 v1.5 padding,
   which has a long history of attacks, is not used anywhere.
2. **HKDF-SHA256** turns that number into a 32-byte secret, bound to the
   ciphertext and the public key. This step is the project's own. It has not
   been reviewed and cannot talk to other RSA software.

The public key is the 384-byte modulus alone; the exponent is always 65537. The
shim refuses a modulus that is even or not exactly 3072 bits, and a ciphertext
`c` outside `1 < c < n-1`. It does not check that the modulus is a well-made RSA
key, so the public key must come from someone you trust, as in every mode here.
After decrypting it encrypts the result again and compares, so a damaged secret
key gives an error, never a wrong secret. If only a spare number in the key is
damaged, the correct secret can still come out.

## 4. The risk model

```
Risk = (S_crypto x W_alg) + (V_data x W_exp)
```

| Symbol | Meaning | Values |
|---|---|---|
| `S_crypto` | Can a quantum computer break it? | 10 yes, 2 no |
| `W_alg` | Algorithm weight | 0.5 for ECC, for sizes up to 2048 bits and for unknown sizes; 0.4 up to 3072; 0.3 above. Signatures: multiplied by 0.7 |
| `V_data` | Value of the protected data | 10 critical infrastructure, 8 sensitive, 5 internal (default), 2 public |
| `W_exp` | How easily an attacker can record it | 0.5 external, 0.3 internal (default), 0.1 isolated |

The score runs from 0 to 10. Levels: `CRITICAL >= 8`, `HIGH >= 6`,
`MEDIUM >= 4`, otherwise `LOW`.

Example: RSA-2048 in `transport/` scores `(10 x 0.5) + (8 x 0.5) = 9.0`,
CRITICAL. RSA-4096 for payments scores `(10 x 0.3) + (8 x 0.3) = 5.4`, MEDIUM.

Signatures weigh less because recorded traffic can be decrypted later, while a
signature can only be forged once a quantum computer exists.

`backend/app/risk/rules.yaml` chooses `V_data` and `W_exp` from the file's path.
Point the environment variable `PQC_RISK_RULES` at your own copy to change it.
`POST /cbom` can override both with `data_value` (0 to 100, divided by 10) and
`exposure_weight` (0 to 10, divided by 20).

## 5. Migration simulation (Mosca's inequality)

Let **X** be how long the data must stay confidential, **Y** how long the
migration takes, and **Z** the time until a cryptographically relevant quantum
computer (CRQC) exists. If `X + Y > Z`, the data is already at risk.

`simulation.py` computes **Y** from the scan: it sorts quantum-vulnerable
findings by risk score (highest first), migrates a fixed number per year, and
rounds the total up to whole years. **Z is an assumption supplied by the
user**, not something the tool predicts.

Example: 10 findings, 2 migrated per year gives Y = 5; with X = 10 and
Z = 15 the boundary case `10 + 5 = 15` is *not* at risk, while Z = 14 is.

## 6. Policy file

The CLI and API generate this file (`examples/config.yaml` is a real copy of
the CLI's output):

```yaml
version: 1
crypto_mode: PQC_HYBRID        # or CLASSICAL when nothing was found (see below)
pqc:
  algorithm: ML-KEM-768
classical:
  enabled: true
  fallback: false              # no silent downgrade to classical-only
  # algorithm: RSA-3072        # optional, added by hand; default ECDH-P256
policy:
  RSA: {action: review_and_migrate, key_establishment: ML-KEM-768, signature: ML-DSA}
  ECC: {action: review_and_migrate, key_establishment: ML-KEM-768, signature: ML-DSA}
```

The shim reads `crypto_mode`, `pqc.algorithm`, `classical.enabled`,
`classical.fallback` and `classical.algorithm`. The last one is optional
(`ECDH-P256` or `RSA-3072`) and the CLI and API do not write it. The
per-primitive `policy:` section is documentation for humans and tools; the shim
ignores it.

`CLASSICAL` means only that the scan found nothing and could read every Python
and C/C++ file it opened. Left-out folders and other file types were not looked
at, so check that list before relying on it.

The shim reads this simple layout only, not all of YAML. It refuses a setting it
does not know, one given twice, a line it cannot read or that is not lined up,
and `pqc: {...}` written on one line. That way a typing mistake is likely to
stop the program instead of quietly weakening the encryption.

## 7. Limitations (read before relying on the results)

1. **The shim is not production cryptography.** Its algorithms come from
   OpenSSL, but the hybrid construction, the RSA secret derivation, the policy
   parser and the key handling have not been independently reviewed. The policy
   file is not signed.
2. **Key size is not quantum resistance.** Shor's algorithm breaks RSA-4096 as
   surely as RSA-2048. The `W_alg` weights by key size only rank *migration
   priority* (smaller keys also fall to classical attacks sooner). They do not
   mean larger RSA keys are safe.
3. **The path is only a hint.** A file in `payments/` is assumed to protect
   sensitive data; the tool cannot know. Check the labels before acting on them.
4. **The weights and data labels are project-specific heuristics.** They come
   from no Omani law, regulation or industry standard and are not validated
   against real incidents.
5. **ML-DSA is named but not exercised.** Signature migration appears in the
   policy; the shim only does key encapsulation.
6. **The classical side is ECDH P-256 or RSA-3072 only.** No other RSA key size
   works, and existing RSA keys or certificates cannot be loaded from a file.
   The shim also does not handle the other side lacking ML-KEM: both sides must
   use the same policy.
