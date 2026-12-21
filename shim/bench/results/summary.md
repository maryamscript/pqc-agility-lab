# Cryptography benchmark

7 runs in Docker on 13th Gen Intel(R) Core(TM) i7-13620H, OpenSSL 3.5.10 1 Dec 2026.
Middle run, with the fastest and slowest run in brackets. Milliseconds.

| Algorithm | Key generation | Encapsulate | Decapsulate | Encapsulate + decapsulate |
|---|---|---|---|---|
| ML-KEM-768 | 0.0372 (0.0299 to 0.0402) | 0.0232 (0.0184 to 0.0252) | 0.0353 (0.0283 to 0.0382) | 0.0585 (0.0473 to 0.0635) |
| ECDH-P256 | 0.0137 (0.0112 to 0.0144) | 0.0696 (0.0579 to 0.0737) | 0.0565 (0.0465 to 0.0611) | 0.126 (0.104 to 0.135) |
| RSA-3072 | 92.6 (85.6 to 124) | 0.0349 (0.0299 to 0.0401) | 1.4 (1.24 to 1.61) | 1.44 (1.27 to 1.64) |

| Algorithm | Public key | Ciphertext | Sent in total | Working memory | Reference ticks, encapsulate + decapsulate |
|---|---|---|---|---|---|
| ML-KEM-768 | 1184 B | 1088 B | 2272 B | 8.7 KB | 170,430 |
| ECDH-P256 | 65 B | 65 B | 130 B | 6.6 KB | 367,773 |
| RSA-3072 | 398 B | 384 B | 782 B | 28.6 KB | 4,194,954 |

Ticks: timestamp-counter ticks: they pass at a fixed rate, so they are elapsed time in another unit, NOT true CPU cycles; the hardware counter is unavailable here.

Memory: peak_rss_kb is the whole process, mostly OpenSSL itself; working_memory_kb is the extra OpenSSL heap one full exchange needs.
