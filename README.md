# PQC-Agility-Lab

A post-quantum **crypto-agility** toolkit. It finds public-key cryptography
that quantum computers will break (RSA, elliptic curves, Diffie-Hellman, DSA),
ranks it by risk, writes an inventory (CBOM) and a policy file, and shows how
that policy file switches an application to post-quantum key exchange.

```
Source code -> Scanner -> Findings -> Risk score -> CBOM -> Policy -> C++ shim
```

> **Status:** a working prototype for a senior project, not a product. The
> shim uses real ML-KEM-768 from OpenSSL, but nobody has security reviewed it;
> see [Limitations](#limitations).

## What it does

- **Scans** Python and C/C++ by reading the syntax tree, without running the
  code. It reports keys being created, loaded, used or written into the source.
- **Scores** each finding from 0 to 10 with
  `Risk = (S_crypto x W_alg) + (V_data x W_exp)`.
- **Builds** a CBOM (JSON) and a crypto-agility policy (YAML).
- **Simulates** migration time and "harvest now, decrypt later" exposure
  (Mosca's inequality).
- **Measures** itself on six real open-source projects; see [evaluation/](evaluation/README.md).
- **Serves** all of it through a REST API and a small web UI.

## Quick start

Requires Python 3.12+ and Node 18+. The shim needs Docker Desktop, or a C++17
compiler, CMake and OpenSSL 3.5 or later.

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload        # http://127.0.0.1:8000/docs
```

### Scan from the command line

```bash
cd backend
python -m app.scanner.run_scan ../examples/vulnerable_app.py
python -m app.scanner.run_scan ../examples/vulnerable_app.cpp
python -m app.scanner.run_scan path/to/a/project     # a whole folder
# writes generated/cbom.json and generated/config.yaml
```

### Web UI

```bash
cd frontend
npm install
npm run dev                          # http://localhost:5173 (backend must be running)
```

### C++ shim (Docker)

```bash
docker compose build                 # once; needs the internet
docker compose run --rm tests        # every test, including NIST test vectors
docker compose run --rm demo         # one program, three policies
docker compose run --rm bench        # timings
```

After the build, these run with no network connection.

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
| `POST /cbom` | Same scanner, with adjustable risk inputs |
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
evaluation/ Accuracy study on real open-source projects
system_simulation/  End-to-end check on a sample project
docs/       Architecture, PQC design, threat model, benchmarking, sample outputs
```

Start with [docs/architecture.md](docs/architecture.md).

## Limitations

- **The shim is a student prototype.** ML-KEM, ECDH and HKDF come from OpenSSL,
  but the way this project combines them has not been independently reviewed.
- **The scanner misses things.** It knows OpenSSL, `cryptography` and
  PyCryptodome. On two unseen projects it found 9 of 15 sampled uses with no
  false alarms, while a plain text search found 13 with 3 false alarms. A clean
  scan does not prove code is quantum-safe.
- **Those accuracy figures are provisional** until a person has checked the
  labels.
- **The risk weights and data labels are this project's own**, not an Omani
  regulation or an industry standard. Edit `backend/app/risk/rules.yaml`.
- **Key size ranks migration order, not quantum resistance.** RSA-4096 falls to
  a quantum computer too.
- **The API has no authentication.** Run it locally or on a private network.
