# The three policy modes, timed through the shim

7 runs in Docker. Middle run, fastest and slowest in brackets. Milliseconds.
ML-KEM is slower here than in `summary.md`, because the shim imports the key on every call.

| Policy mode | Key generation | Encapsulate + decapsulate | Sent in total |
|---|---|---|---|
| CLASSICAL | 0.016 (0.015 to 0.018) | 0.128 (0.121 to 0.137) | 130 B |
| PQC_ONLY | 0.034 (0.031 to 0.036) | 0.125 (0.121 to 0.139) | 2,272 B |
| PQC_HYBRID | 0.052 (0.048 to 0.060) | 0.267 (0.252 to 0.315) | 2,418 B |
