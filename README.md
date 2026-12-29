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
- **Measures** itself on 50 real open-source projects, 14 million lines of code;
  see [evaluation/](evaluation/README.md) and the [list of projects](evaluation/REPOS.md).
- **Serves** all of it through a REST API and a small web UI.

## Quick start

Requires Python 3.12+ and Node 18+. The shim needs Docker Desktop, or a C++17
compiler, CMake and OpenSSL 3.5 or later.

The website needs **two terminals open at the same time**: one for the backend
and one for the website. Leave both running.

### Backend (terminal 1)

Windows (PowerShell):

```powershell
cd backend
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app
```

Mac or Linux:

```bash
cd backend
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m uvicorn app.main:app
```

It is ready when it prints `Uvicorn running on http://127.0.0.1:8000`. The API
can be tried in a browser at http://127.0.0.1:8000/docs. Creating
`.venv` and installing (lines 2 and 3) are needed only once.

### Scan from the command line

In the commands below, `python` means the one inside `backend/.venv`: use
`.\.venv\Scripts\python.exe` on Windows and `.venv/bin/python` elsewhere.

```bash
cd backend
python -m app.scanner.run_scan ../examples/vulnerable_app.py
python -m app.scanner.run_scan ../examples/vulnerable_app.cpp
python -m app.scanner.run_scan path/to/a/project     # a whole folder
# writes generated/cbom.json and generated/config.yaml
```

### Website (terminal 2)

```bash
cd frontend
npm install
npm run dev                          # http://localhost:5173 (backend must be running)
```

If PowerShell says `npm.ps1 cannot be loaded`, type `npm.cmd` instead of `npm`.

### C++ shim (Docker)

```bash
docker compose build                 # once; needs the internet
docker compose run --rm tests        # every test, including NIST test vectors
docker compose run --rm demo         # one program, three policies, then RSA
docker compose run --rm bench        # timings of the algorithms alone
docker compose run --rm bench-modes  # timings of the three policy modes
```

After the build, these run with no network connection.

### Tests and benchmarks

```bash
cd backend
python -m pytest
python -m app.benchmark.runner --output ../generated/benchmark.json
```

GitHub runs every test after each upload: the scanner on Linux and Windows, the
website, and the C++ shim in Docker. See the **Actions** tab; the setup is in
`.github/workflows/tests.yml`.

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

The same in PowerShell:

```powershell
$body = @{language="cpp"; source_code="RSA_generate_key_ex(rsa, 2048, e, nullptr);"} | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8000/scan -Method Post -ContentType application/json -Body $body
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

- **The shim is a student prototype.** ML-KEM, ECDH, RSA and HKDF come from OpenSSL,
  but the way this project combines them has not been independently reviewed.
- **The scanner misses things.** On 18 projects it had never seen it found 55 of
  73 sampled uses (75%; the true figure could be 64% to 84%) with 5 false alarms.
  A plain text search found 42 with 45 false alarms. It only knows the libraries
  [listed here](docs/architecture.md#libraries-the-scanner-knows). A clean scan does not prove code is
  quantum-safe.
- **It often cannot tell the key size.** On the 50 projects the size or curve was
  known for 521 of 2,660 findings; the rest get a cautious default score. For 948
  of them even the algorithm is unknown, and a person has to look.
- **Those accuracy figures are provisional** until a person has checked the
  labels. Two AI assistants labelled the 338 samples separately and agreed on 332.
- **The risk weights and data labels are this project's own**, not an Omani
  regulation or an industry standard. The data and exposure values are in
  `backend/app/risk/rules.yaml`; the algorithm weights are in `scoring.py`.
- **Unused Python code is still reported**, for example a call under `if False:`.
- **Only C and C++ programs can use the shim.** There is no Python version yet.
- **Key size ranks migration order, not quantum resistance.** RSA-4096 falls to
  a quantum computer too.
- **The API has no authentication.** Run it locally or on a private network.
