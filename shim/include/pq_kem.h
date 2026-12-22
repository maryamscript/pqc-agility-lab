/* The four PQ_KEM_* functions from the project design, callable from C or C++.
 *
 * The design shows PQ_KEM_encapsulate(pk, ss, ct).  Each buffer here also has
 * a length: key sizes change with the policy, and without lengths a caller
 * could overflow a buffer after nothing more than a config change.
 *
 * Output lengths work both ways: set *len to the buffer's capacity before the
 * call; it holds the number of bytes written afterwards.  If the buffer is too
 * small, nothing is written, *len is set to the size needed and
 * PQ_KEM_ERR_BUFFER is returned.  PQ_KEM_get_sizes gives all sizes up front.
 *
 * PQ_KEM_ERR_CRYPTO wipes every output buffer and sets its length to 0.  After
 * PQ_KEM_ERR_ARGUMENT the buffers may be wiped or untouched, and the lengths
 * may have changed.  Always check the return code before using either.
 */
#ifndef PQ_KEM_H
#define PQ_KEM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    PQ_KEM_OK = 0,
    /* Success, but post-quantum crypto was unavailable and the policy allowed
     * classical instead.  Tell the user; PQ_KEM_last_error() says why. */
    PQ_KEM_OK_FALLBACK = 1,

    PQ_KEM_ERR_NOT_INITIALIZED = -1,
    PQ_KEM_ERR_POLICY = -2,
    PQ_KEM_ERR_ARGUMENT = -3,
    PQ_KEM_ERR_BUFFER = -4,
    PQ_KEM_ERR_CRYPTO = -5
};

typedef struct {
    size_t public_key;
    size_t secret_key;
    size_t ciphertext;
    size_t shared_secret;
} PQ_KEM_sizes;

/* Load the policy and select the algorithm.  May be called again to reload;
 * if a reload fails, the library is left uninitialized (it never carries on
 * with an old policy).  Keys made under one policy do not work under another. */
int PQ_KEM_init(const char *config_path);

int PQ_KEM_generate_keypair(uint8_t *pk, size_t *pk_len, uint8_t *sk, size_t *sk_len);

int PQ_KEM_encapsulate(const uint8_t *pk, size_t pk_len,
                       uint8_t *ss, size_t *ss_len,
                       uint8_t *ct, size_t *ct_len);

/* A tampered ciphertext can still return PQ_KEM_OK with a DIFFERENT secret
 * (required by FIPS 203).  Use the secret with authenticated encryption. */
int PQ_KEM_decapsulate(const uint8_t *sk, size_t sk_len,
                       const uint8_t *ct, size_t ct_len,
                       uint8_t *ss, size_t *ss_len);

int PQ_KEM_get_sizes(PQ_KEM_sizes *sizes);

/* Copy the active algorithm's name, e.g. "hybrid(ECDH-P256 + ML-KEM-768)". */
int PQ_KEM_algorithm(char *name, size_t capacity);

/* Reason for this thread's last error or fallback; "" if there was none.
 * Valid until this thread's next PQ_KEM_* call. */
const char *PQ_KEM_last_error(void);

/* Forget the policy. */
void PQ_KEM_cleanup(void);

#ifdef __cplusplus
}
#endif

#endif
