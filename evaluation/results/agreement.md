# Do two independent passes give the same labels?

Both passes were made by an AI assistant. **No person has checked these labels.**
The second pass did not see the first, but the same kind of assistant can repeat
the same mistake, so agreement is weaker evidence than a check by a person.

| Question | Same answer | Cohen's kappa |
|---|---|---|
| Exact label | 267 of 274 (97.4%) | 0.95 |
| Use or not a use | 269 of 274 (98.2%) | 0.96 |

## Would the scores change?

Supported libraries only. Same scanner results, scored with each set of labels.

| Projects | Scanner | Labels | Found | Missed | False alarms |
|---|---|---|---|---|---|
| development | regex | first | 33 | 9 | 19 |
| development | regex | second | 33 | 12 | 19 |
| development | new | first | 36 | 6 | 0 |
| development | new | second | 36 | 9 | 1 |
| holdout | regex | first | 13 | 2 | 3 |
| holdout | regex | second | 13 | 3 | 3 |
| holdout | new | first | 9 | 6 | 0 |
| holdout | new | second | 9 | 7 | 0 |

## Rows where the passes differ

A person should decide these first.

| Row | Place | First | Second | Why the second pass said so |
|---|---|---|---|---|
| paramiko-14 | `paramiko/kex_ecdh_nist.py:23` | unsure | key_generation | Class attribute selecting curve P-256, which _generate_key_pair later passes to ec.generate_private_key. |
| paramiko-17 | `paramiko/kex_gex.py:201` | key_generation | key_exchange | Computes the client's DH public value e = g^x mod p with Python's built-in pow, not a crypto library. |
| paramiko-18 | `paramiko/kex_group14.py:58` | key_generation | key_exchange | Computes the server's DH public value f = g^x mod p with Python's built-in pow, not a crypto library. |
| libssh2-09 | `src/openssl.c:275` | unsure | not_use | Creates an RSA-type context that the following EVP_PKEY_fromdata call uses; the statement itself loads, generates and signs nothing. |
| mosquitto-01 | `lib/net_mosq.c:746` | unsure | key_exchange | Turns on automatic DH parameters for DHE ciphers in the TLS context; this is a client context, where OpenSSL normally takes the parameters from the server. |
| mosquitto-06 | `src/net.c:477` | unsure | key_exchange | Turns on automatic DH parameters for ephemeral DH key exchange in the server listener TLS context. |
| openvpn-15 | `src/openvpn/ssl_openssl.c:902` | not_use | key_loading | Takes the private key object (EVP_PKEY) out of the item just loaded from the key URI, so load_pkey_from_uri can return it. |
