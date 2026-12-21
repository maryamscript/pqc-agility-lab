# Labelling rules

These rules were written before any row was labelled and before any scanner
output was looked at.

A row is one statement (`line` to `end_line`). Open the file and read the code
around it. Ask: **does this statement, when it runs, make a cryptography
library do RSA, elliptic-curve, Diffie-Hellman or DSA work, or load such a
key?**

| Label | Use it when the statement... |
|---|---|
| `key_generation` | creates a key pair, or selects the algorithm or curve that a key is about to be generated with |
| `key_loading` | turns bytes, a file or numbers into a private or public key object, including giving TLS a private key |
| `signing` | signs or verifies, or starts a sign/verify operation |
| `key_exchange` | computes or sets up a shared secret (DH, ECDH, X25519) |
| `encryption` | encrypts or decrypts with RSA |
| `hardcoded_key` | contains private key material in the source |
| `not_use` | does none of these |
| `unsure` | cannot be decided from the code; it is left out of the scores and counted |

Details that need one fixed answer:

1. Comments, documentation, strings, imports, type names, declarations and
   disabled code (`#if 0`) are `not_use`. Code under a build option that can be
   switched on is live code.
2. Freeing, copying, comparing, printing, exporting or reading fields of an
   existing key is `not_use`. So are certificates, except their private keys.
3. A call to the project's **own** wrapper is `not_use`; the library call inside
   the wrapper is the use. Test code counts the same as product code.
4. Generic calls (such as `EVP_PKEY_sign` or `key.sign`) count if the key can
   be RSA, EC, DH or DSA. HMAC and AES keys do not count.
5. Setting an option on an operation context counts only if it picks the key
   size or curve for generation (`key_generation`). Padding and digest options
   are `not_use` unless they are arguments inside a statement that does the work.
6. If a statement does two things, use the first one in the table that applies.
7. Any library counts. `library` records which: `openssl`, `cryptography`,
   `pycryptodome` or `other`. The project supports only the first three, so
   scores are given for all libraries and for supported ones alone. Leave it
   as `none` for `not_use`.
