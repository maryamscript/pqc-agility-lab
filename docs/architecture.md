# Architecture

PQC-Agility-Lab helps a team find quantum-vulnerable cryptography in source
code, rank it by risk, and drive a migration to post-quantum algorithms
through a policy file instead of code changes.

## 1. System overview

```mermaid
flowchart LR
    SRC[Source code<br/>Python or C/C++] --> SCAN[Scanners<br/>python_ast.py / cpp_ast.py]
    SCAN -->|CryptoFinding list| RISK[Risk scoring<br/>scoring.py]
    RISK --> CBOM[CBOM builder<br/>cbom.py]
    CBOM -->|summary| POLICY[Policy generator<br/>create_policy]
    CBOM --> SIM[Migration simulation<br/>simulation.py]
    POLICY -->|config.yaml| SHIM[C++ shim<br/>policy -> KEM provider]
    API[FastAPI<br/>/scan /cbom /simulation /benchmark] --- SCAN
    API --- CBOM
    API --- SIM
    UI[React UI] -->|HTTP /api| API
```

The pipeline is: **Source -> Scanner -> Findings -> Risk -> CBOM -> Policy ->
Shim**. Each stage takes the previous stage's output, so any stage can be
tested or replaced alone.

## 2. Components

| Component | Location | Responsibility |
|---|---|---|
| Python scanner | `backend/app/scanner/python_ast.py` | Reads the Python syntax tree. Follows imports, aliases and variables to decide which library a call belongs to and which key it uses. Never runs the code. |
| C/C++ scanner | `backend/app/scanner/cpp_ast.py` | Reads the syntax tree built by tree-sitter. Knows OpenSSL calls and follows sizes, curves and key contexts through variables and constants. |
| C/C++ library list | `backend/app/scanner/cpp_libraries.py` | Says what each function of the other C libraries does. Adding a library means adding lines here. |
| Hardcoded keys | `backend/app/scanner/pem.py` | Recognises private keys pasted into strings. Never outputs the key. |
| Dispatcher | `backend/app/scanner/dispatch.py` | One `scan_text(source, filename, language)` entry point for the API, CLI and benchmark. |
| Folder scan | `backend/app/scanner/paths.py` | Scans a file or a whole folder and lists the Python and C/C++ files it could not read and the folders it left out. |
| Old C/C++ RegEx | `cpp_analyzer.py`, `patterns.py` | The first two versions, kept only so the benchmark can compare. |
| Risk rules | `backend/app/risk/rules.yaml`, `rules.py` | Decide how sensitive and exposed a file is from its path. |
| Risk model | `backend/app/risk/scoring.py` | Computes `Risk = (S_crypto x W_alg) + (V_data x W_exp)` and classifies it. |
| CBOM + policy | `backend/app/risk/cbom.py` | Builds the Cryptography Bill of Materials and the crypto-agility policy; saves both as JSON / YAML. |
| Simulation | `backend/app/risk/simulation.py` | Orders findings by risk into a yearly migration plan and applies Mosca's inequality. |
| Benchmarks | `backend/app/benchmark/runner.py` | Scanner accuracy, throughput, and key-generation timings. |
| REST API | `backend/app/main.py`, `routes/` | Exposes the pipeline over HTTP. |
| CLI | `backend/app/scanner/run_scan.py` | Scans a file or folder and writes `generated/cbom.json` and `config.yaml`. |
| Web UI | `frontend/` | Paste code, see findings and the policy, check migration timing. |
| C++ shim | `shim/` | Reads the policy and returns a key-encapsulation provider (classical, hybrid or post-quantum only). Cryptography comes from OpenSSL 3.5. |

## 3. API

| Method and path | Purpose |
|---|---|
| `GET /health` | Liveness check. |
| `POST /scan` | Python or C/C++ source -> CBOM + policy. Body: `source_code`, `language` (`python` or `cpp`), `filename`. |
| `POST /cbom` | Same scanner as `/scan`; the risk inputs `data_value` (0 to 100) and `exposure_weight` (0 to 10) can be set. Left out, the risk rules decide. |
| `POST /simulation` | Migration plan and Mosca assessment, from source code or a component count. |
| `GET /benchmark` | Scanner accuracy and throughput (`include_crypto=true` adds RSA/ECC timings). |

Interactive documentation is served at `/docs` (Swagger UI) when the backend
runs.

`backend/tests/test_integration.py` and the system simulation check that
`/scan`, `/cbom` and the CLI return the same findings.

### Libraries the scanner knows

| Language | Libraries |
|---|---|
| Python | `cryptography`, PyCryptodome, pyOpenSSL, PyNaCl, `rsa`, `ecdsa`, PyJWT, python-jose, Authlib, joserfc, josepy, paramiko keys, signedjson, and keys given to `ssl` |
| C/C++ | OpenSSL and BoringSSL, mbedTLS and PSA, GnuTLS, wolfSSL, libgcrypt, NSS, Windows CNG and CryptoAPI, libsodium, libfido2, and PKCS#11 smart cards |

Only the public-key functions that quantum computers threaten are listed, and
for some libraries only the common ones.

## 4. Data model

`CryptoFinding` (scanner output, shared by every scanner):

| Field | Meaning |
|---|---|
| `file`, `line`, `column` | Where the code is. |
| `primitive` | `RSA`, `ECC`, `DH`, `DSA`, or `UNKNOWN` when a key is loaded or used but the code does not show its algorithm. |
| `library` | The library behind the call, such as `OpenSSL` or `cryptography`. |
| `key_size`, `curve` | Known size or curve, otherwise `null`. |
| `quantum_vulnerable` | `true` for every finding today. |
| `usage` | `key_generation`, `key_loading`, `signing`, `key_exchange`, `encryption` or `hardcoded_key`. |
| `purpose` | `key_establishment` (replace with ML-KEM), `signature` (ML-DSA) or `unknown`. |
| `evidence` | The call that triggered the finding. |

A CBOM component is a finding plus `asset_id`, `risk: {score, level}`,
`oman_data_classification`, `exposure` and `recommended_pqc_replacement`. The
CBOM also has a `summary` with counts and, from the command line, `scanned`
(files and lines), `skipped_files` and `left_out_folders`.
Real examples are in [`sample-output/`](sample-output/).

## 5. Key design decisions

- **Static analysis only.** Code is parsed, never run, so
  scanning untrusted code is safe (see the threat model).
- **One finding format for every scanner.** All scanners return the same
  `CryptoFinding` objects, so risk, CBOM, policy and simulation needed no
  language-specific code.
- **Report only what the code shows.** `key.sign(...)` is reported only when the
  file shows that `key` is a public-key key. When it could be any algorithm, the
  finding says `UNKNOWN` instead of guessing.
- **Read only what matters.** A file or function without a name the scanner
  knows is passed over, and large folders are shared between processor cores.
  In a folder scan such a Python file is not parsed at all, so a mistake in its
  grammar is not reported. The findings are the same.
- **Policy-driven agility.** The application asks the shim for a provider; the
  policy file decides which algorithm that is. Migrating means editing
  `config.yaml`, not changing application logic.
- **Hybrid first.** The generated policy selects `PQC_HYBRID` (classical +
  ML-KEM-768) with `fallback: false`, so a downgrade to classical-only is not
  silently allowed.

## 6. Repository layout

```
backend/    FastAPI app, scanners, risk model, benchmarks, tests
frontend/   React + TypeScript (Vite) web UI
shim/       C++17 crypto-agility library, demo and tests (CMake)
examples/   Vulnerable sample programs and an example policy
evaluation/ Accuracy study on real open-source projects
system_simulation/  End-to-end check on a sample project
docs/       This documentation and sample outputs
generated/  Output folder for the CLI
```

## 7. Limitations

See [threat-model.md](threat-model.md) section 5 for what the scanners miss,
and [pqc-design.md](pqc-design.md) section 7 for the limits of the risk model
and of the shim.
