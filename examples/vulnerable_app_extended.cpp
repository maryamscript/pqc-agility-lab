// Extra C++ example for the extended scanner (app/scanner/patterns.py).
// The team's basic analyzer finds only 2 of these 5 keys;
// the extended scanner (POST /cbom) finds all of them.
//
//   - RSA 2048   (RSA_generate_key_ex)
//   - RSA 3072   (EVP_RSA_gen)
//   - ECC        (EC_KEY_new_by_curve_name, NID_X9_62_prime256v1)
//   - RSA 4096   (EVP_PKEY_CTX_new_id + set_rsa_keygen_bits)
//   - ECC        (X25519)
// The commented-out calls and the symmetric/hash code must NOT be reported.

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

void legacy_rsa(RSA *rsa, BIGNUM *e) {
    RSA_generate_key_ex(rsa, 2048, e, nullptr);
}

EVP_PKEY *modern_rsa() {
    return EVP_RSA_gen(3072);
}

EC_KEY *ecdsa_key() {
    return EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
}

EVP_PKEY *rsa_with_context() {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096);
    EVP_PKEY *key = nullptr;
    EVP_PKEY_keygen(ctx, &key);
    return key;
}

EVP_PKEY_CTX *key_agreement() {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
}

// Not quantum-vulnerable public-key crypto: must be ignored.
const EVP_CIPHER *symmetric() { return EVP_aes_256_gcm(); }
const EVP_MD *digest() { return EVP_sha256(); }

// RSA_generate_key_ex(rsa, 1024, e, nullptr);   <- commented out, ignored
/* EVP_RSA_gen(1024); */
