# Results on 18 unseen projects

Label status: **PROVISIONAL, AI-proposed labels: 0 of 338 rows checked by a person**. 0 unsure rows are left out.

Brackets are 95% intervals. The rows of one project are not independent, so the
real uncertainty is somewhat larger.

## Every kind of use, any library

| Tool | Found | Missed | False alarms | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Plain text search | 42 | 31 | 45 | 0.48 (0.38-0.59) | 0.57 (0.46-0.68) | 0.53 (0.42-0.62) |
| Scanner before (18ef486) | 35 | 38 | 2 | 0.95 (0.82-0.98) | 0.48 (0.37-0.59) | 0.64 (0.52-0.73) |
| Scanner now | 55 | 18 | 5 | 0.92 (0.82-0.96) | 0.75 (0.64-0.84) | 0.83 (0.75-0.89) |

## Only OpenSSL, cryptography and PyCryptodome, plus pasted keys

| Tool | Found | Missed | False alarms | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Plain text search | 42 | 20 | 45 | 0.48 (0.38-0.59) | 0.68 (0.55-0.78) | 0.56 (0.47-0.65) |
| Scanner before (18ef486) | 35 | 27 | 2 | 0.95 (0.82-0.98) | 0.56 (0.44-0.68) | 0.71 (0.60-0.80) |
| Scanner now | 48 | 14 | 5 | 0.91 (0.80-0.96) | 0.77 (0.66-0.86) | 0.83 (0.75-0.90) |

## By project (any library)

Found / missed / false alarms.

| Project | Real uses | Plain text search | Before | Now |
|---|---|---|---|---|
| squid | 7 | 1 / 6 / 0 | 4 / 3 / 0 | 5 / 2 / 0 |
| unbound | 7 | 5 / 2 / 0 | 2 / 5 / 0 | 4 / 3 / 0 |
| softhsm | 3 | 1 / 2 / 0 | 0 / 3 / 0 | 0 / 3 / 0 |
| yubico-piv-tool | 2 | 2 / 0 / 0 | 1 / 1 / 0 | 2 / 0 / 2 |
| coturn | 3 | 0 / 3 / 0 | 0 / 3 / 1 | 1 / 2 / 1 |
| strongswan | 5 | 2 / 3 / 0 | 0 / 5 / 0 | 1 / 4 / 0 |
| nmap | 5 | 2 / 3 / 0 | 2 / 3 / 0 | 5 / 0 / 0 |
| stunnel | 8 | 5 / 3 / 0 | 5 / 3 / 0 | 8 / 0 / 0 |
| git | 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| twisted | 3 | 2 / 1 / 6 | 2 / 1 / 1 | 2 / 1 / 1 |
| salt | 2 | 1 / 1 / 2 | 1 / 1 / 0 | 1 / 1 / 0 |
| sigstore-python | 6 | 5 / 1 / 6 | 5 / 1 / 0 | 5 / 1 / 0 |
| securesystemslib | 5 | 4 / 1 / 4 | 4 / 1 / 0 | 4 / 1 / 0 |
| josepy | 1 | 0 / 1 / 9 | 1 / 0 / 0 | 1 / 0 / 0 |
| community.crypto | 6 | 6 / 0 / 2 | 3 / 3 / 0 | 6 / 0 / 1 |
| google-auth | 9 | 6 / 3 / 3 | 5 / 4 / 0 | 9 / 0 / 0 |
| pysaml2 | 1 | 0 / 1 / 12 | 0 / 1 / 0 | 1 / 0 / 0 |
| pandas | 0 | 0 / 0 / 1 | 0 / 0 / 0 | 0 / 0 / 0 |

## By library (scanner now)

| Library | Real uses | Found |
|---|---|---|
| openssl | 34 | 22 |
| cryptography | 27 | 25 |
| pyopenssl (new) | 4 | 4 |
| nettle (new) | 2 | 0 |
| other (new) | 2 | 0 |
| wincrypt (new) | 2 | 2 |
| none (new) | 1 | 1 |
| wolfssl (new) | 1 | 1 |
