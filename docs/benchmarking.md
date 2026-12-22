# Benchmarking

There are three separate measurements:

1. **Accuracy on real projects**, in [`evaluation/`](../evaluation/README.md).
   Use these numbers for claims about the scanner.
2. **The built-in benchmark** below: small snippets and speed. A regression
   check.
3. **The cryptography benchmarks** in Docker. `docker compose run --rm bench`
   times OpenSSL's algorithms directly, with the keys already loaded.
   `docker compose run --rm bench-modes` times the three policy modes through
   the C++ shim, which is what an application would see.

The built-in benchmark lives in `backend/app/benchmark/runner.py`.

```bash
cd backend
python -m app.benchmark.runner --output ../generated/benchmark.json   # everything
python -m app.benchmark.runner --no-crypto                            # skip RSA/ECC timing
curl "http://127.0.0.1:8000/benchmark?repeats=3"                      # via the API
```

The report is JSON. A real run is saved at
[`sample-output/benchmark.json`](sample-output/benchmark.json).

## 1. What is measured

| Benchmark | Question | Method |
|---|---|---|
| **Accuracy** | Does each scanner find the real keys and nothing else? | 21 labelled snippets (see `CORPUS`). Each expected key is a `(primitive, key_size, curve)` triple. Extras are false positives; misses are false negatives. The two old RegEx versions are scored for comparison. |
| **Known limitations** | Which cases does the scanner get wrong? | 3 cases in `KNOWN_LIMITS`, reported separately and not counted as errors. A test fails if one starts passing, so the list cannot go stale. |
| **Throughput** | How does scan time grow with input size? | Generates files with N key-generation calls mixed with filler code; reports the median of several runs for each scanner. |
| **Crypto primitives** | How long do the algorithms take? | RSA-2048/3072, ECDH P-256 and X25519 key generation via `cryptography`. ML-KEM-768 is not timed here (it is reported as `skipped`, never estimated); the Docker benchmarks time it. |

## 2. Results from the reference run

Machine: Windows-11-10.0.26300-SP0, Python 3.12.10. **Re-run on your own computer
and report your numbers.**

### Accuracy

| Scanner | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Python scanner (`python`) | 9 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| C/C++ scanner (`cpp_ast`) | 8 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| Old RegEx, nine patterns (`cpp_extended`) | 5 | 2 | 3 | 0.714 | 0.625 | 0.667 |
| Old RegEx, two patterns (`cpp_basic`) | 2 | 1 | 6 | 0.667 | 0.25 | 0.364 |

**Read this carefully:** the same team wrote the snippets and the scanners, and
several snippets were added because the old scanners fail on them. A score of
1.0 here is a regression check, not evidence of real-world accuracy. On real
projects the new scanner does miss things.

### Scan speed (median)

| Scanner | Keys | Lines | Median time |
|---|---|---|---|
| `python` | 10 | 62 | 0.46 ms |
| `python` | 100 | 602 | 3.82 ms |
| `python` | 1,000 | 6,002 | 42.48 ms |
| `python` | 5,000 | 30,002 | 284.11 ms |
| `cpp_ast` | 10 | 50 | 0.42 ms |
| `cpp_ast` | 100 | 500 | 5.21 ms |
| `cpp_ast` | 1,000 | 5,000 | 49.52 ms |
| `cpp_ast` | 5,000 | 25,000 | 291.57 ms |
| `cpp_extended` | 10 | 50 | 0.17 ms |
| `cpp_extended` | 100 | 500 | 1.77 ms |
| `cpp_extended` | 1,000 | 5,000 | 18.57 ms |
| `cpp_extended` | 5,000 | 25,000 | 101.29 ms |
| `cpp_basic` | 10 | 50 | 0.05 ms |
| `cpp_basic` | 100 | 500 | 0.62 ms |
| `cpp_basic` | 1,000 | 5,000 | 22.13 ms |
| `cpp_basic` | 5,000 | 25,000 | 495.19 ms |

The syntax-tree scanner is slower than RegEx on the same file but grows in
step with its size.

### Key generation (median)

| Operation | Median | Runs |
|---|---|---|
| RSA-2048 keygen | 34.186 ms | 3 |
| RSA-3072 keygen | 48.264 ms | 3 |
| ECDH P-256 keygen | 0.016 ms | 20 |
| X25519 keygen | 0.034 ms | 20 |

RSA key generation searches for random primes, so three runs are too few for a
precise figure. ML-KEM is measured by the cryptography benchmark in Docker, not
here. Never copy ML-KEM numbers from papers into these tables.

## 3. Results of the cryptography benchmarks

### The algorithms alone, inside OpenSSL

Seven runs in Docker on an i7-13620H laptop; full table in
[`shim/bench/results/summary.md`](../shim/bench/results/summary.md), raw runs
beside it. Middle run, fastest and slowest in brackets:

| Algorithm | Agree on a secret (encapsulate + decapsulate) | Sent in total | Working memory |
|---|---|---|---|
| ML-KEM-768 | 0.059 ms (0.047 to 0.064) | 2,272 bytes | 8.7 KB |
| ECDH-P256 | 0.126 ms (0.104 to 0.135) | 130 bytes | 6.6 KB |
| RSA-3072 | 1.44 ms (1.27 to 1.64) | 782 bytes | 28.6 KB |

- ML-KEM took about half the time of ECDH-P256 here, in every run. This leaves
  out making the receiver's key and loading keys; with key generation added
  (0.096 against 0.140 ms) it is about two thirds. Its cost is size: about 17
  times more data.
- Single runs differed by up to 50%, so always quote the middle of several.
- These are one laptop, one library and one ECDH construction (each exchange
  makes a new key). X25519 was not measured and may be faster than P-256.
- CPU cycles could not be measured inside Docker on Windows. The table in
  `summary.md` gives timestamp ticks, which are elapsed time, not cycles.

### The policy modes, through the shim

Seven runs, from [`shim/bench/results/modes.md`](../shim/bench/results/modes.md):

| Policy mode | Agree on a secret | Sent in total |
|---|---|---|
| `CLASSICAL` (ECDH-P256) | 0.120 ms (0.117 to 0.121) | 130 bytes |
| `PQC_ONLY` (ML-KEM-768) | 0.120 ms (0.116 to 0.122) | 2,272 bytes |
| `PQC_HYBRID` (ECDH-P256 and ML-KEM-768) | 0.249 ms (0.245 to 0.255) | 2,418 bytes |
| `CLASSICAL` with RSA-3072 | 1.744 ms (1.683 to 1.766) | 768 bytes |
| `PQC_HYBRID` with RSA-3072 | 1.875 ms (1.832 to 1.901) | 3,056 bytes |

**Quote this table for the project's own speed.** The shim loads the key on
every call, which costs ML-KEM more, so here it is about as fast as ECDH, not
twice as fast. Hybrid does both and takes about twice as long: roughly 0.13 ms
extra for each exchange.

RSA-3072 takes about 14 times as long as ECDH-P256, and making one of its keys
takes about 0.1 seconds. That is why ECDH-P256 is the default.

## 4. Interpreting for the report

- **Scanner overhead is negligible** next to the cost of the migration itself:
  scanning a 30,000-line Python file takes about a third of a second.
- **Accuracy numbers are only as good as the corpus.** State the corpus size
  and who wrote it whenever you quote them.
- **Performance is not the same as safety.** These tables measure only
  well-formed inputs; hostile input is covered by the regression tests for the
  issues in the threat model (T3, T4), not by the benchmark.

## 5. Adding a benchmark case

Append a dict to `CORPUS` in `runner.py` with `name`, `language`, `source` and
`expected` (a list of `(primitive, key_size, curve)`); `test_benchmark.py`
will then check it automatically.
