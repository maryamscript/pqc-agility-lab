# Benchmarking

All benchmarks live in `backend/app/benchmark/runner.py` and can be run three
ways.

```bash
cd backend
python -m app.benchmark.runner --output ../generated/benchmark.json   # everything
python -m app.benchmark.runner --no-crypto                            # skip RSA/ECC/ML-KEM timing
curl "http://127.0.0.1:8000/benchmark?repeats=3"                      # via the API (router must be registered)
```

The report is JSON. A real run is saved at
[`sample-output/benchmark.json`](sample-output/benchmark.json).

## 1. What is measured

| Benchmark | Question | Method |
|---|---|---|
| **Accuracy** | Does each scanner find the real keys and nothing else? | 14 labelled snippets (7 Python and 7 C/C++, including cases with no keys at all; see `CORPUS`). Each expected key is a `(primitive, key_size, curve)` triple. A match is a true positive; extras are false positives; misses are false negatives. Three scanners are scored: `python`, `cpp_extended` (`patterns.py`) and `cpp_basic` (`cpp_analyzer.py`). |
| **Known limitations** | Which cases does the scanner get wrong? | 3 cases in `KNOWN_LIMITS`, reported separately and not counted as errors. A test fails if one starts passing, so the list cannot go stale. |
| **Throughput** | How does scan time grow with input size? | Generates files with N key-generation calls mixed with filler code; reports the median of several runs for each scanner. |
| **Crypto primitives** | How long do the algorithms take? | RSA-2048/3072, ECDH P-256 and X25519 key generation via `cryptography`; ML-KEM-768 via `liboqs-python` **only if installed**. Missing libraries are reported as `skipped`, never estimated. |

## 2. Results from the reference run

Machine: 1 virtual CPU, Linux x86_64, Python 3.12.3. **Re-run on your own
computer and report your numbers**, because timings depend on the hardware and
vary between runs.

### Accuracy

| Scanner | Cases | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| `python` | 7 | 6 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| `cpp_extended` | 7 | 5 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| `cpp_basic` | 7 | 2 | 0 | 3 | 1.0 | 0.4 | 0.571 |

`cpp_basic` misses 3 of the 5 C/C++ keys because it implements only two
patterns (`RSA_generate_key_ex`, `EC_KEY_new_by_curve_name`). It reports **no
false positives**. Its low recall reflects *coverage*, not wrong answers: the
corpus was written to include the extra OpenSSL calls that `cpp_extended`
handles, so the comparison favours `cpp_extended` by design.

Three further cases (direct function import, size in a variable, positional
arguments) are **known to fail**; they are listed in `known_limitations`.

**Read this carefully:** a score of 1.0 on a few snippets *written by the same
people who wrote the scanners* is a regression check, not evidence of
real-world accuracy. For a stronger claim, scan real open-source projects and
check the results by hand.

### Scan throughput (median of 5 runs)

| Scanner | Keys | Lines | Median time | Throughput |
|---|---|---|---|---|
| `python` | 10 | 62 | 0.34 ms | about 183,000 lines/s |
| `python` | 100 | 602 | 3.72 ms | about 162,000 lines/s |
| `python` | 1,000 | 6,002 | 59.51 ms | about 101,000 lines/s |
| `python` | 5,000 | 30,002 | 287.47 ms | about 104,000 lines/s |
| `cpp_extended` | 10 | 50 | 0.11 ms | about 476,000 lines/s |
| `cpp_extended` | 100 | 500 | 0.97 ms | about 515,000 lines/s |
| `cpp_extended` | 1,000 | 5,000 | 10.00 ms | about 500,000 lines/s |
| `cpp_extended` | 5,000 | 25,000 | 57.85 ms | about 432,000 lines/s |
| `cpp_basic` | 10 | 50 | 0.03 ms | about 1,700,000 lines/s |
| `cpp_basic` | 100 | 500 | 0.48 ms | about 1,036,000 lines/s |
| `cpp_basic` | 1,000 | 5,000 | 23.57 ms | about 212,000 lines/s |
| `cpp_basic` | 5,000 | 25,000 | 464.62 ms | about 54,000 lines/s |

`python` and `cpp_extended` scale roughly linearly with input size.
`cpp_basic` is fastest on small files but slows down sharply on large ones
(about 20 times slower for 5 times the input): it finds each match's line
number by counting newlines from the start of the file, which grows
quadratically with the number of matches. `patterns.py` precomputes a line
index instead. This does not matter at the API's 100,000-character limit, but
it would on large code bases.

### Cryptographic primitives (median)

| Operation | Median | Runs |
|---|---|---|
| RSA-2048 key generation | 42.1 ms | 3 |
| RSA-3072 key generation | 215.8 ms | 3 |
| ECDH P-256 key generation | 0.012 ms | 20 |
| X25519 key generation | 0.026 ms | 20 |
| ML-KEM-768 | not measured | `liboqs-python` not installed |

RSA key generation is randomised (it searches for primes), so its timing varies
a lot between runs (RSA-2048 measured between 22 ms and 59 ms across our
runs); three runs are too few for a precise figure. ML-KEM-768 is not in this
table because the library was not available. The ML-KEM timing code in
`runner.py` is **untested**, for the same reason; check it against the
`liboqs-python` documentation (algorithm names differ between liboqs
versions). To add it, install `liboqs` and `liboqs-python`, then re-run: the
benchmark will include it automatically. Do not copy ML-KEM numbers from
papers into this table without saying where they came from.

## 3. Interpreting for the report

- **Scanner overhead is negligible** next to the cost of the migration itself:
  scanning a 30,000-line Python file takes about a third of a second.
- **RSA key generation is much slower than ECC**, which matters when comparing
  with PQC key generation. Any such comparison must use *your measured*
  ML-KEM numbers.
- **Accuracy numbers are only as good as the corpus.** State the corpus size
  and who wrote it whenever you quote them.
- **Performance is not the same as safety.** These tables measure only
  well-formed inputs; hostile input is covered by the regression tests for the
  issues in the threat model (T3, T4), not by the benchmark.

## 4. Adding a benchmark case

Append a dict to `CORPUS` in `runner.py` with `name`, `language`, `source` and
`expected` (a list of `(primitive, key_size, curve)`); `test_benchmark.py`
will then check it automatically.
