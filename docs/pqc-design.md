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
and combines the two shared secrets. The result stays secure as long as
**either** algorithm is unbroken. This protects against a flaw in the newer
PQC algorithm and against quantum attacks on the classical one.

`shim/src/pqc_shim.cpp` implements the structure: `HybridKem` generates both
key pairs, encapsulates to both, and derives one secret from the pair
(`combine_secrets`).

## 4. The risk model

```
Risk = (S_crypto x W_alg) + (V_data x W_exp)
```

| Symbol | Meaning | Default |
|---|---|---|
| `S_crypto` | Strength term: 10 if quantum-vulnerable, otherwise 2 | 10 |
| `W_alg` | Algorithm weight (below) | see below |
| `V_data` | Value of the protected data | 10 (`data_value`) |
| `W_exp` | Exposure weight | 1.5 (`exposure_weight`) |

Algorithm weights (`get_algorithm_weight`):

| Finding | `W_alg` |
|---|---|
| RSA, key size unknown or <= 2048 | 2.0 |
| RSA <= 3072 | 1.5 |
| RSA > 3072 | 1.0 |
| ECC (any curve) | 2.0 |

Levels: `CRITICAL >= 20`, `HIGH >= 15`, `MEDIUM >= 8`, otherwise `LOW`.

`POST /cbom` accepts `data_value` (0 to 100) and `exposure_weight` (0 to 10),
so the same code can be scored for different data sensitivity. `/scan` and
the CLI use the defaults.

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
crypto_mode: PQC_HYBRID        # or CLASSICAL when nothing vulnerable is found
pqc:
  algorithm: ML-KEM-768
classical:
  enabled: true
  fallback: false              # no silent downgrade to classical-only
policy:
  RSA: {action: review_and_migrate, key_establishment: ML-KEM-768, signature: ML-DSA}
  ECC: {action: review_and_migrate, key_establishment: ML-KEM-768, signature: ML-DSA}
```

The shim reads `crypto_mode`, `pqc.algorithm`, `classical.enabled` and
`classical.fallback`. The per-primitive `policy:` section is documentation for
humans and tools; the shim ignores it.

## 7. Limitations (read before relying on the results)

1. **The shim's algorithms are toys.** `ToyClassicalKem` and `ToyPqcKem` use a
   non-cryptographic hash so the project builds with no dependencies. They
   prove the *agility logic* (policy -> provider -> hybrid combination), not
   security. A production version implements `KemProvider` with OpenSSL and
   liboqs; no other shim code needs to change.
2. **Key size is not quantum resistance.** Shor's algorithm breaks RSA-4096 as
   surely as RSA-2048. The `W_alg` weights by key size only rank *migration
   priority* (smaller keys also fall to classical attacks sooner). They do not
   mean larger RSA keys are safe.
3. **With default inputs every vulnerable finding is CRITICAL.** The smallest
   possible score for a vulnerable finding is `10 x 1.0 + 10 x 1.5 = 25`,
   above the CRITICAL threshold of 20. Levels only differ when `data_value` or
   `exposure_weight` are lowered, or for non-vulnerable findings. Tune the
   thresholds before using levels to prioritise real work.
4. **The weights are project-specific heuristics**, not an industry standard,
   and are not validated against real incident data.
5. **ML-DSA is named but not exercised.** Signature migration appears in the
   policy; the shim currently only models key encapsulation.
