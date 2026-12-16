# PQC-Agility-Lab

A post-quantum **crypto-agility** toolkit. It finds RSA and elliptic-curve
cryptography in source code, ranks it by risk, produces a Cryptography Bill of
Materials (CBOM) and a migration policy, and shows how a policy file can
switch an application to hybrid post-quantum key exchange.

```
Source code -> Scanner -> Findings -> Risk score -> CBOM -> Policy -> C++ shim
```

> **Status:** a working prototype for a senior project. The C++ shim uses
> **toy, non-secure** algorithms to demonstrate the policy mechanism; see
> [Limitations](#limitations).

## What it does

- **Scans** Python (AST) and C/C++ (OpenSSL patterns) for RSA, ECC and X25519 /
  Ed25519 key generation, without running the code.
- **Scores** each finding with `Risk = (S_crypto x W_alg) + (V_data x W_exp)`.
- **Builds** a CBOM (JSON) and a crypto-agility policy (YAML).
- **Simulates** migration time and "harvest now, decrypt later" exposure
  (Mosca's inequality).
- **Benchmarks** scanner accuracy and speed, and RSA/ECC key generation.
- **Serves** all of it through a REST API and a small web UI.

## Quick start

Requires Python 3.10+ (3.12+ recommended), Node 18+, and a C++17 compiler with
CMake (only for the shim).

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload        # http://127.0.0.1:8000/docs
```

`/cbom`, `/simulation` and `/benchmark` must be registered in
`backend/app/main.py` before they appear; see
[docs/architecture.md](docs/architecture.md#registering-the-routers).
`python -m pytest` tells you whether this has been done.

### Scan from the command line

```bash
cd backend
python -m app.scanner.run_scan ../examples/vulnerable_app.py
python -m app.scanner.run_scan ../examples/vulnerable_app.cpp
# writes generated/cbom.json and generated/config.yaml
```

### Web UI

```bash
cd frontend
npm install
npm run dev                          # http://localhost:5173 (backend must be running)
```

### C++ shim

```bash
cd shim
cmake -S . -B build && cmake --build build
(cd build && ctest)                  # run the tests
./build/pqc_shim_demo ../examples/config.yaml
```

### Tests and benchmarks

```bash
cd backend
python -m pytest
python -m app.benchmark.runner --output ../generated/benchmark.json
```

## API

| Method and path | Purpose |
|---|---|
| `GET /health` | Liveness check |
| `POST /scan` | Python or C/C++ source -> CBOM + policy |
| `POST /cbom` | Same, with the extended C/C++ rules and adjustable risk inputs |
| `POST /simulation` | Migration plan and Mosca assessment |
| `GET /benchmark` | Scanner accuracy and throughput |

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"language":"cpp","source_code":"RSA_generate_key_ex(rsa, 2048, e, nullptr);"}'
```

## Repository layout

```
backend/    FastAPI app, scanners, risk model, benchmarks, tests
frontend/   React + TypeScript (Vite) web UI
shim/       C++17 crypto-agility library, demo and tests
examples/   Vulnerable sample programs and an example policy
docs/       Architecture, PQC design, threat model, benchmarking, sample outputs
```

Start with [docs/architecture.md](docs/architecture.md).

## Limitations

- **The shim is a demonstration.** Its "classical" and "ML-KEM-768" providers
  use a toy hash and are **not secure**. Real use needs OpenSSL and liboqs
  behind the same `KemProvider` interface.
- **The scanners find key *generation* only**, and miss wrapped, aliased or
  variable-driven calls. A clean scan does not prove code is quantum-safe. See
  [docs/threat-model.md](docs/threat-model.md).
- **With default settings every finding scores CRITICAL**, and the key-size
  weights rank migration priority rather than quantum resistance. See
  [docs/pqc-design.md](docs/pqc-design.md).
- **The API has no authentication.** Run it locally or on a private network.
- **The C/C++ rules bound the first call argument to 200 characters**, so a
  call with a longer first argument is not detected. See
  [docs/threat-model.md](docs/threat-model.md) (T4).
- **Benchmark accuracy is measured on a small hand-written corpus**; treat it
  as a regression check, not a real-world accuracy claim.
