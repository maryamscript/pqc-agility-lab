# Threat Model

## 1. Scope

Two separate questions:

1. **The threat the project addresses**: quantum attacks on public-key
   cryptography (section 2).
2. **Threats to the tool itself**: what an attacker could do to the scanners,
   API and shim (sections 3 to 5).

## 2. The threat being addressed

| Item | Description |
|---|---|
| Adversary | A well-resourced party that records encrypted traffic and stored data now and attacks it once a cryptographically relevant quantum computer (CRQC) exists. |
| Asset | Data protected by RSA / ECC key exchange or signatures that must stay confidential or authentic for years. |
| Attack | Harvest now, decrypt later; forged signatures on long-lived artefacts. |
| Not covered | Symmetric ciphers and hashes (only weakened, not broken), side channels, implementation bugs in PQC libraries. |

The tool reduces this risk by locating the affected code (scanners), ranking
it (risk model) and enabling a policy-driven switch to hybrid PQC (shim).

## 3. Assets and trust boundaries (the tool)

| Asset | Why it matters |
|---|---|
| The host running the backend | The API accepts arbitrary text from the network. |
| Submitted source code | May be proprietary; the API does not store it. |
| The generated CBOM and policy | A tampered policy could weaken the crypto an application selects. |

Trust boundaries: browser -> API (untrusted input), CLI -> filesystem (local,
trusted user), policy file -> shim (must be integrity-protected by the
deployer).

## 4. Threats and mitigations

| # | Threat | Category | Mitigation in this repo | Residual risk |
|---|---|---|---|---|
| T1 | Submitted code is executed on the server | Elevation of privilege | Python is parsed with `ast.parse` and walked, never run or imported; C/C++ is matched with regexes only. | None known. |
| T2 | Oversized input exhausts memory or CPU | Denial of service | `source_code` is capped at 100,000 characters and `filename` at 255 on every endpoint. A Python input near the cap scans in about 60 ms (see `benchmarking.md`). | No rate limiting; a flood of requests is not blocked. |
| T3 | Deeply nested Python makes the scanner hit Python's recursion limit | Denial of service | `/cbom` and `/simulation` catch it and return HTTP 400 (tests in `test_routes_cbom_simulation.py`). Deeply nested parentheses are rejected by Python's parser as a syntax error. | **`/scan` is not covered**: a long operator chain such as `x = 1+1+1+...` (about 40,000 terms) returns HTTP 500 there. The server stays up, but the response is an unhandled error. Fix: catch `RecursionError` around `ast.parse` and `scanner.visit` in `routes/scanner.py`, as `dispatch.py` does. |
| T4 | Crafted C/C++ text makes a regex backtrack (ReDoS) | Denial of service | `patterns.py` bounds the first-argument match (`FIRST_ARG`, at most 200 characters, cannot start with a space). A regression test checks that 90,000 spaces after a call scans in under a second (measured: 0.01 s). | **The basic analyzer (`cpp_analyzer.py`, used by `/scan` and the CLI) is affected**: 90,000 spaces after `RSA_generate_key_ex(` took about 3 seconds, and repeated starts about 3.5 seconds. The pattern `\(\s*[^,]+,` backtracks quadratically. A request at the size cap therefore blocks one worker for several seconds. Fix: use the bounded form from `patterns.py`. |
| T5 | Malicious web page calls the local API | Spoofing / CSRF | The API has no authentication; it is meant for localhost. The UI is served through the Vite proxy, so the browser makes same-origin requests. | Any local process, and any page that can reach the API's address, can call it. Add CORS restrictions and authentication before exposing it. |
| T6 | Data leaks through the API | Information disclosure | Endpoints are stateless: nothing is written to disk by `/scan`, `/cbom`, `/simulation` or `/benchmark`. | Request bodies may appear in server or proxy logs if the deployer enables them. |
| T7 | Attacker alters `config.yaml` to force classical-only | Tampering | The generated policy sets `fallback: false`; hybrid mode in the shim refuses to start if `classical.enabled` is false. | The shim does not verify file integrity: protect the file with OS permissions or signing. |
| T8 | Scanner is evaded, giving false assurance | False negative | `benchmark_accuracy` lists known misses (section 5) so they are visible. | A clean scan does **not** prove the code is quantum-safe. |
| T9 | Toy shim mistaken for real cryptography | Misuse | Warnings in `pqc_shim.hpp`, the demo output and `pqc-design.md`; providers are named `Toy*`. | Developers must replace them before any real use. |

## 5. What the scanners do not detect

These are real gaps. The first three are confirmed by the benchmark's
`known_limitations`; the rest follow from how the scanners work.

- **Directly imported functions**: `from Crypto.PublicKey.RSA import generate`
  then `generate(2048)`.
- **Key sizes held in variables or wrapper functions**: the key is found only
  if the call is visible, and the size is reported as unknown.
- **Positional arguments to `rsa.generate_private_key(65537, 2048)`**: the first
  integer (the exponent) is read as the key size.
- **Languages other than Python and C/C++**, and libraries other than
  PyCryptodome, `cryptography` and OpenSSL.
- **Diffie-Hellman** (`DH_generate_parameters_ex` and similar) and **DSA**.
- **Cryptography reached through macros, wrappers or dynamic loading** in C/C++.
- **Certificates, TLS configuration and keys loaded from files**: the tool
  finds key *generation*, not every use of a weak key.
- **The basic C++ analyzer** finds only 2 of the 9 OpenSSL patterns the
  extended rules cover; use `/cbom` for broader C/C++ coverage.

## 6. Assumptions

- The API is run on a trusted machine or private network, **without
  authentication**: it is a lab tool, not an internet-facing service.
- Python 3.12 or later and an up-to-date `fastapi` / `pydantic` are used.
- The policy file is delivered to the shim by a trusted process.
