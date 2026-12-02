# Architecture

PQC-Agility-Lab helps a team find quantum-vulnerable cryptography in source
code, rank it by risk, and drive a migration to post-quantum algorithms
through a policy file instead of code changes.

## 1. System overview

```mermaid
flowchart LR
    SRC[Source code<br/>Python or C/C++] --> SCAN[Scanners<br/>python_ast.py / cpp_analyzer.py / patterns.py]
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
| Python scanner | `backend/app/scanner/python_ast.py` | Walks the Python AST and reports RSA / ECC key generation (PyCryptodome, `cryptography`). Never executes the code. |
| C/C++ analyzer (basic) | `backend/app/scanner/cpp_analyzer.py` | Masks comments and string literals, then matches `RSA_generate_key_ex` and `EC_KEY_new_by_curve_name`. Used by `/scan` and the CLI. |
| C/C++ rules (extended) | `backend/app/scanner/patterns.py` | A superset: nine OpenSSL key-generation patterns, multi-line calls, key sizes and curves read from following lines. Reuses the basic analyzer's masking. Used by `/cbom`, `/simulation` and the benchmark. |
| Dispatcher | `backend/app/scanner/dispatch.py` | One `scan_text(source, filename, language)` entry point for the new routes; turns pathologically nested Python into a clear error. |
| Risk model | `backend/app/risk/scoring.py` | Computes `Risk = (S_crypto x W_alg) + (V_data x W_exp)` and classifies it. |
| CBOM + policy | `backend/app/risk/cbom.py` | Builds the Cryptography Bill of Materials and the crypto-agility policy; saves both as JSON / YAML. |
| Simulation | `backend/app/risk/simulation.py` | Orders findings by risk into a yearly migration plan and applies Mosca's inequality. |
| Benchmarks | `backend/app/benchmark/runner.py` | Scanner accuracy, throughput, and key-generation timings. |
| REST API | `backend/app/main.py`, `routes/` | Exposes the pipeline over HTTP. |
| CLI | `backend/app/scanner/run_scan.py` | Scans a file (language from extension) and writes `generated/cbom.json` and `config.yaml`. |
| Web UI | `frontend/` | Paste code, see findings and the policy, check migration timing. |
| C++ shim | `shim/` | Reads the policy and returns a key-encapsulation provider (classical or hybrid). |

## 3. API

| Method and path | Purpose |
|---|---|
| `GET /health` | Liveness check. |
| `POST /scan` | Python or C/C++ source -> CBOM + policy (basic C++ analyzer). Body: `source_code`, `language` (`python` or `cpp`), `filename`. |
| `POST /cbom` | Same as `/scan`, but C/C++ uses the **extended** rules and the risk inputs `data_value` and `exposure_weight` can be set. |
| `POST /simulation` | Migration plan and Mosca assessment, from source code or a component count. |
| `GET /benchmark` | Scanner accuracy and throughput (`include_crypto=true` adds RSA/ECC timings). |

Interactive documentation is served at `/docs` (Swagger UI) when the backend
runs.

### Registering the routers

`/cbom`, `/simulation` and `/benchmark` live in `backend/app/routes/` but must
be registered in `backend/app/main.py`. Add:

```python
from app.routes.benchmark import router as benchmark_router
from app.routes.cbom import router as cbom_router
from app.routes.simulation import router as simulation_router

app.include_router(cbom_router)
app.include_router(simulation_router)
app.include_router(benchmark_router)
```

The web UI needs `/scan` (already registered) and `/simulation`. Until the
routers are registered, the "Check exposure" button reports an error and the
rest of the UI works.

To check whether the wiring is done, run `python -m pytest`: the test
`test_main_app_registers_the_new_routes` is **skipped** (with a message naming
the missing routes) until the routers are added, and **passes** afterwards.

### How the new code fits the existing code

`backend/tests/test_integration.py` enforces that the new and existing parts
agree: `/scan`, `/cbom` and the CLI return identical findings, scores and
policy for everything the team's scanners handle, and `/cbom` may only *add*
findings (extra OpenSSL calls), never change or drop one.

## 4. Data model

`CryptoFinding` (scanner output, shared by every scanner):

| Field | Meaning |
|---|---|
| `file`, `line`, `column` | Where the key is created. |
| `primitive` | `RSA` or `ECC`. |
| `library` | `PyCryptodome`, `cryptography` or `OpenSSL`. |
| `key_size`, `curve` | Known size or curve, otherwise `null`. |
| `quantum_vulnerable` | `true` for every RSA / ECC finding. |
| `evidence` | The call that triggered the finding. |

A CBOM component is a finding plus `risk: {score, level}`. The CBOM also has
`cbom_version`, `generated_at` and a `summary` with counts. Real examples are
in [`sample-output/`](sample-output/).

## 5. Key design decisions

- **Static analysis only.** Code is parsed or pattern-matched, never run, so
  scanning untrusted code is safe (see the threat model).
- **One finding format for every scanner.** All scanners return the same
  `CryptoFinding` objects, so risk, CBOM, policy and simulation needed no
  language-specific code.
- **Basic and extended C++ rules side by side.** The basic analyzer is small
  and easy to read; the extended rules add coverage. The benchmark compares
  them, so the improvement is measured, not claimed.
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
docs/       This documentation and sample outputs
generated/  Output folder for the CLI
```

## 7. Limitations

See [threat-model.md](threat-model.md) section 5 for what the scanners miss,
and [pqc-design.md](pqc-design.md) section 7 for the limits of the risk model
and of the shim.
