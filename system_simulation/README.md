# System simulation

Answers one question: **does the system we built actually work, end to end?**

It takes a fictional company codebase, "Acme Secure Messenger"
(`sample_project/`), whose cryptography is known in advance, pushes it through
every part of PQC-Agility-Lab, and compares each result with the truth.

## Run it

From the repository root, with the backend dependencies installed
(`pip install -r backend/requirements-dev.txt`):

```bash
python system_simulation/run_simulation.py
```

No server needs to be running: the simulation calls the real FastAPI app
directly. It takes a few seconds. A report is written to
`system_simulation/output/report.md` (and `report.json`).

| Option | What it does |
|---|---|
| `--live http://127.0.0.1:8000` | Test a running server over HTTP instead. One check that needs the planner's internals is skipped. |
| `--with-frontend` | Also run `npm install` and `npm run build`. |
| `--skip-shim` | Do not compile or run the C++ shim. |
| `--skip-stress` | Skip the robustness stage. |
| `--strict` | Exit with an error when robustness checks fail too. |
| `--quiet` | Print only the summary. |

The same functional checks also run inside `python -m pytest`
(`backend/tests/test_system_simulation.py`).

## What it checks

| Stage | Question | How |
|---|---|---|
| 0. Environment | Is the API up and fully wired? | `/health` and the list of registered routes. |
| 1. Discovery | Are the right keys found and nothing else? | 9 keys are planted in the sample project; markers in the code give the ground truth. Both `/scan` and `/cbom` are scored for missed keys and false positives, and must agree with each other. Symmetric-only code must give zero findings. |
| 2. Risk and CBOM | Are scores, summaries and the policy consistent? | Larger RSA keys must not score higher when the data and purpose are the same; the levels must spread out; custom risk inputs must change scores; the policy must be `PQC_HYBRID` for RSA/ECC code and `CLASSICAL` otherwise. |
| 3. CLI vs API | Do the command line and API agree? | The CLI is run on a Python and a C++ file and compared with `/scan`. |
| 4. Policy to shim | Does the policy actually change behaviour? | Skipped where the shim cannot be built or run; `docker compose run --rm tests` always runs it. The generated policies are fed to the compiled C++ shim: hybrid and classical providers are built, a key exchange succeeds, and tampered, unknown or missing policies are refused. |
| 5. Migration | Is the plan right, and does reality match it? | Mosca's inequality is compared with a hand-computed formula. Then the plan is carried out on a copy of the project, year by year: each fix is applied, the project is rescanned, and the result must match the plan's prediction exactly. |
| 6. Robustness | Can bad input crash it? | Invalid, empty, oversized, null-byte, deeply nested and crafted input, plus 4,000 findings in one file. |
| 7. Benchmark | Does the built-in benchmark agree? | `/benchmark` accuracy must still be exact on its corpus. |
| 8. Frontend | Does the UI build? | Only with `--with-frontend`. |

## Reading the result

* **Functional** checks decide whether the system works. Any failure there
  means the exit code is 1.
* **Robustness** checks report weaknesses on purpose-built input. They cover
  the issues previously tracked as T3 and T4 in `docs/threat-model.md`
  (deeply nested Python and crafted C++ input); both now pass and the checks
  catch any regression.
* **Notes** are observations, not pass/fail: what the scanner cannot see, and
  design limits worth mentioning in the report.

## What a passing run does and does not prove

It proves the parts work together on one realistic project. It does **not**
prove the scanner is accurate on arbitrary real-world code, because the sample
project was written by the same team as the scanner. The shim stage
proves the *policy mechanism*; the shim's own tests check the cryptography. For
accuracy on real projects, see [`evaluation/`](../evaluation/README.md).

To make the simulation tougher, add more planted keys or decoys (see below).

## Adding a planted key

Put a marker comment on the line **above** the statement:

```python
# @plant RSA 2048            # found by every scanner
# @plant ECC SECP256R1
```
```cpp
// @plant-ext ECC X25519     // the original C++ scanner missed this one
// @blind direct-import      // hard case for a scanner: reported, not scored
```

Add the call on the next line, and the simulation picks it up automatically.
If the call is one the migration step cannot rewrite (stage 5), extend
`PY_CALL` in `run_simulation.py`.

## Trust check

The simulation itself was tested by deliberately breaking the system five ways
(a scanner that ignores keys, a policy generator that always says CLASSICAL, a
planner that sorts backwards, an off-by-one in Mosca's inequality, and a shim
that accepts tampered policies). Each break made the simulation fail at the
right stage.
