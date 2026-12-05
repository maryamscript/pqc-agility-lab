// Session handling for Acme Secure Messenger (fictional demo project).
#include <openssl/evp.h>
#include <openssl/rsa.h>

EVP_PKEY_CTX *start_key_agreement() {
    // @plant-ext ECC X25519
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
}

RSA *make_session_rsa(BIGNUM *e) {
    RSA *rsa = RSA_new();
    // @plant RSA 2048
    RSA_generate_key_ex(
        rsa,
        2048,
        e, nullptr);
    return rsa;
}
