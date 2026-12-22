# The three policy modes, timed through the shim

7 runs in Docker. Middle run, fastest and slowest in brackets. Milliseconds.
ML-KEM is slower here than in `summary.md`, because the shim imports the key on every call.
The classical part is ECDH-P256 unless the row says RSA-3072. RSA key generation is timed only
20 times in each run and varies a lot.

| Policy mode | Key generation | Encapsulate + decapsulate | Sent in total |
|---|---|---|---|
| CLASSICAL | 0.015 (0.015 to 0.015) | 0.120 (0.117 to 0.121) | 130 B |
| PQC_ONLY | 0.032 (0.031 to 0.033) | 0.120 (0.116 to 0.122) | 2,272 B |
| PQC_HYBRID | 0.050 (0.048 to 0.065) | 0.249 (0.245 to 0.255) | 2,418 B |
| CLASSICAL (RSA-3072) | 99.551 (83.003 to 124.738) | 1.744 (1.683 to 1.766) | 768 B |
| PQC_HYBRID (RSA-3072) | 100.965 (69.169 to 115.012) | 1.875 (1.832 to 1.901) | 3,056 B |
