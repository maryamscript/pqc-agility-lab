# Results

Label status: **PROVISIONAL, AI-proposed labels: 0 of 174 rows checked by a person**. 4 unsure rows are left out.

Brackets are 95% intervals. TP, FP and FN count sampled statements.

## Scan summary

| Scanner | Repo | Files | Lines | Findings | Known size or curve | Skipped | Median seconds |
|---|---|---|---|---|---|---|---|
| regex | paramiko | 70 | 27711 | 32 | 0 | 0 | 0.0925 |
| regex | pyjwt | 26 | 9479 | 83 | 0 | 0 | 0.0319 |
| regex | libssh2 | 138 | 61237 | 53 | 0 | 0 | 0.2281 |
| regex | mosquitto | 1041 | 154462 | 6 | 0 | 0 | 0.4785 |
| old | paramiko | 70 | 27711 | 3 | 0 | 0 | 0.1312 |
| old | pyjwt | 26 | 9479 | 4 | 4 | 0 | 0.0544 |
| old | libssh2 | 138 | 61237 | 8 | 1 | 0 | 0.3457 |
| old | mosquitto | 1041 | 154462 | 0 | 0 | 2 | 0.8099 |
| old_basic | paramiko | 70 | 27711 | 3 | 0 | 0 | 0.1347 |
| old_basic | pyjwt | 26 | 9479 | 4 | 4 | 0 | 0.0563 |
| old_basic | libssh2 | 138 | 61237 | 2 | 0 | 0 | 0.105 |
| old_basic | mosquitto | 1041 | 154462 | 0 | 0 | 2 | 0.419 |

## Accuracy: all

Counts every kind of use, any library.

| Scanner | Repo | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| regex | paramiko | 12 | 0 | 7 | 1.00 (0.76-1.00) | 0.63 (0.41-0.81) | 0.77 (0.58-0.92) |
| regex | pyjwt | 7 | 16 | 0 | 0.30 (0.16-0.51) | 1.00 (0.65-1.00) | 0.47 (0.21-0.67) |
| regex | libssh2 | 8 | 3 | 13 | 0.73 (0.43-0.90) | 0.38 (0.21-0.59) | 0.50 (0.27-0.68) |
| regex | mosquitto | 6 | 0 | 10 | 1.00 (0.61-1.00) | 0.38 (0.18-0.61) | 0.55 (0.25-0.77) |
| regex | ALL | 33 | 19 | 30 | 0.64 (0.50-0.75) | 0.52 (0.40-0.64) | 0.57 (0.46-0.67) |
| old | paramiko | 0 | 0 | 19 | n/a | 0.00 (0.00-0.17) | 0.00 |
| old | pyjwt | 1 | 0 | 6 | 1.00 (0.21-1.00) | 0.14 (0.03-0.51) | 0.25 (0.00-0.67) |
| old | libssh2 | 0 | 0 | 21 | n/a | 0.00 (0.00-0.15) | 0.00 |
| old | mosquitto | 0 | 0 | 16 | n/a | 0.00 (0.00-0.19) | 0.00 |
| old | ALL | 1 | 0 | 62 | 1.00 (0.21-1.00) | 0.02 (0.00-0.09) | 0.03 (0.00-0.10) |
| old_basic | paramiko | 0 | 0 | 19 | n/a | 0.00 (0.00-0.17) | 0.00 |
| old_basic | pyjwt | 1 | 0 | 6 | 1.00 (0.21-1.00) | 0.14 (0.03-0.51) | 0.25 (0.00-0.67) |
| old_basic | libssh2 | 0 | 0 | 21 | n/a | 0.00 (0.00-0.15) | 0.00 |
| old_basic | mosquitto | 0 | 0 | 16 | n/a | 0.00 (0.00-0.19) | 0.00 |
| old_basic | ALL | 1 | 0 | 62 | 1.00 (0.21-1.00) | 0.02 (0.00-0.09) | 0.03 (0.00-0.10) |

## Accuracy: supported

Counts every kind of use, only OpenSSL, cryptography and PyCryptodome (plus hardcoded keys).

| Scanner | Repo | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| regex | paramiko | 12 | 0 | 3 | 1.00 (0.76-1.00) | 0.80 (0.55-0.93) | 0.89 (0.72-1.00) |
| regex | pyjwt | 7 | 16 | 0 | 0.30 (0.16-0.51) | 1.00 (0.65-1.00) | 0.47 (0.21-0.67) |
| regex | libssh2 | 8 | 3 | 4 | 0.73 (0.43-0.90) | 0.67 (0.39-0.86) | 0.70 (0.42-0.88) |
| regex | mosquitto | 6 | 0 | 2 | 1.00 (0.61-1.00) | 0.75 (0.41-0.93) | 0.86 (0.60-1.00) |
| regex | ALL | 33 | 19 | 9 | 0.64 (0.50-0.75) | 0.79 (0.64-0.88) | 0.70 (0.59-0.80) |
| old | paramiko | 0 | 0 | 15 | n/a | 0.00 (0.00-0.20) | 0.00 |
| old | pyjwt | 1 | 0 | 6 | 1.00 (0.21-1.00) | 0.14 (0.03-0.51) | 0.25 (0.00-0.67) |
| old | libssh2 | 0 | 0 | 12 | n/a | 0.00 (0.00-0.24) | 0.00 |
| old | mosquitto | 0 | 0 | 8 | n/a | 0.00 (0.00-0.32) | 0.00 |
| old | ALL | 1 | 0 | 41 | 1.00 (0.21-1.00) | 0.02 (0.00-0.12) | 0.05 (0.00-0.15) |
| old_basic | paramiko | 0 | 0 | 15 | n/a | 0.00 (0.00-0.20) | 0.00 |
| old_basic | pyjwt | 1 | 0 | 6 | 1.00 (0.21-1.00) | 0.14 (0.03-0.51) | 0.25 (0.00-0.67) |
| old_basic | libssh2 | 0 | 0 | 12 | n/a | 0.00 (0.00-0.24) | 0.00 |
| old_basic | mosquitto | 0 | 0 | 8 | n/a | 0.00 (0.00-0.32) | 0.00 |
| old_basic | ALL | 1 | 0 | 41 | 1.00 (0.21-1.00) | 0.02 (0.00-0.12) | 0.05 (0.00-0.15) |

## Accuracy: keygen

Counts key generation only, any library.

| Scanner | Repo | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| regex | paramiko | 2 | 0 | 2 | 1.00 (0.34-1.00) | 0.50 (0.15-0.85) | 0.67 (0.00-1.00) |
| regex | pyjwt | 1 | 0 | 0 | 1.00 (0.21-1.00) | 1.00 (0.21-1.00) | 1.00 |
| regex | libssh2 | 1 | 0 | 1 | 1.00 (0.21-1.00) | 0.50 (0.10-0.91) | 0.67 (0.00-1.00) |
| regex | mosquitto | 0 | 0 | 0 | n/a | n/a | n/a |
| regex | ALL | 4 | 0 | 3 | 1.00 (0.51-1.00) | 0.57 (0.25-0.84) | 0.73 (0.25-1.00) |
| old | paramiko | 0 | 0 | 4 | n/a | 0.00 (0.00-0.49) | 0.00 |
| old | pyjwt | 1 | 0 | 0 | 1.00 (0.21-1.00) | 1.00 (0.21-1.00) | 1.00 |
| old | libssh2 | 0 | 0 | 2 | n/a | 0.00 (0.00-0.66) | 0.00 |
| old | mosquitto | 0 | 0 | 0 | n/a | n/a | n/a |
| old | ALL | 1 | 0 | 6 | 1.00 (0.21-1.00) | 0.14 (0.03-0.51) | 0.25 (0.00-0.67) |
| old_basic | paramiko | 0 | 0 | 4 | n/a | 0.00 (0.00-0.49) | 0.00 |
| old_basic | pyjwt | 1 | 0 | 0 | 1.00 (0.21-1.00) | 1.00 (0.21-1.00) | 1.00 |
| old_basic | libssh2 | 0 | 0 | 2 | n/a | 0.00 (0.00-0.66) | 0.00 |
| old_basic | mosquitto | 0 | 0 | 0 | n/a | n/a | n/a |
| old_basic | ALL | 1 | 0 | 6 | 1.00 (0.21-1.00) | 0.14 (0.03-0.51) | 0.25 (0.00-0.67) |
