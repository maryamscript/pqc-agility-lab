// Transport setup for Acme Secure Messenger (fictional demo project).
// "@plant" markers sit on the line above the statement they describe.
// "@plant-ext" marks calls only the EXTENDED C++ rules (POST /cbom) detect.
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

static RSA *make_server_rsa(BIGNUM *e) {
    RSA *rsa = RSA_new();
    // @plant RSA 2048
    RSA_generate_key_ex(rsa, 2048, e, nullptr);
    return rsa;
}

static EC_KEY *make_ecdsa_key() {
    // @plant ECC NID_secp384r1
    return EC_KEY_new_by_curve_name(NID_secp384r1);
}

static EVP_PKEY *make_backup_key() {
    // @plant-ext RSA 3072
    return EVP_RSA_gen(3072);
}

// Symmetric and hash code: must not be reported.
static const EVP_CIPHER *record_cipher() { return EVP_aes_256_gcm(); }
static const EVP_MD *record_digest() { return EVP_sha256(); }

// Old code, removed: RSA_generate_key_ex(rsa, 1024, e, nullptr);
static const char *kNote = "do not call EVP_RSA_gen(512)";
