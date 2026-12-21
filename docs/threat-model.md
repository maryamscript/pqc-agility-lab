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
| T1 | Submitted code is executed on the server | Elevation of privilege | Python is parsed with `ast.parse` and walked, never run or imported; C/C++ is parsed by tree-sitter, never compiled or run. | None known. |
| T2 | Oversized input exhausts memory or CPU | Denial of service | `source_code` is capped at 100,000 characters and `filename` at 255 on every endpoint. A Python input near the cap scans in about 60 ms (see `benchmarking.md`). | No rate limiting; a flood of requests is not blocked. |
| T3 | Deeply nested Python makes the scanner hit Python's recursion limit | Denial of service | Every Python endpoint catches `RecursionError` around `ast.parse` and the AST walk and returns HTTP 400 (tests in `test_api.py` and `test_routes_cbom_simulation.py`). Deeply nested parentheses are rejected by Python's parser as a syntax error. | None known; the server stays up when the limit is hit. |
| T4 | Crafted C/C++ text makes the scanner very slow | Denial of service | The scanner walks the syntax tree without recursion, remembers each answer, and limits how far values are followed. Tests cover long runs of spaces, deep nesting and thousands of calls. | Inputs near the 100,000-character cap still use some CPU. |
| T5 | Malicious web page calls the local API | Spoofing / CSRF | The API has no authentication; it is meant for localhost. The UI is served through the Vite proxy, so the browser makes same-origin requests. | Any local process, and any page that can reach the API's address, can call it. Add CORS restrictions and authentication before exposing it. |
| T6 | Data leaks through the API | Information disclosure | Endpoints are stateless: nothing is written to disk by `/scan`, `/cbom`, `/simulation` or `/benchmark`. | Request bodies may appear in server or proxy logs if the deployer enables them. |
| T7 | Attacker alters `config.yaml` to force classical-only | Tampering | The generated policy sets `fallback: false`; hybrid mode in the shim refuses to start if `classical.enabled` is false. | The shim does not verify file integrity: protect the file with OS permissions or signing. |
| T8 | Scanner is evaded, giving false assurance | False negative | `benchmark_accuracy` lists known misses (section 5) so they are visible. | A clean scan does **not** prove the code is quantum-safe. |
| T9 | Prototype shim mistaken for reviewed cryptography | Misuse | Warnings in `pqc_shim.hpp`, the website, the README and `pqc-design.md`. | It uses OpenSSL, but this project's own combination of algorithms needs expert review before real use. |

## 5. What the scanners do not detect

These are real gaps. The first three are checked by the benchmark's
`known_limitations`, so this list cannot quietly go out of date.

- **Sizes passed into a helper function.** The key is found; its size is
  reported as unknown.
- **The algorithm inside a key file.** Loading is reported as `UNKNOWN`; a
  person must check the key.
- **OpenSSL calls hidden in C/C++ macros.** The preprocessor is not run.
- **A key passed between functions or files.** `EVP_PKEY_sign(ctx, ...)` is
  reported only if the same function shows what `ctx` is. This is a common
  cause of misses in libssh2.
- **A project's own wrappers**, such as `algorithm.sign(...)`.
- **Other libraries** (mbedTLS, wolfSSL, WinCrypt, libgcrypt, PyNaCl and more)
  and other languages.
- **Files that are not UTF-8** are skipped, and listed as skipped.
- **Certificates and TLS settings**, except private keys given to OpenSSL.

Measured on real projects, including what it missed:
[`evaluation/README.md`](../evaluation/README.md).

## 6. Assumptions

- The API is run on a trusted machine or private network, **without
  authentication**: it is a lab tool, not an internet-facing service.
- Python 3.12 or later and an up-to-date `fastapi` / `pydantic` are used.
- The policy file is delivered to the shim by a trusted process.
