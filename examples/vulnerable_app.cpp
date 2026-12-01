
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/bn.h>

int main() {

    // RSA key generation
    RSA* rsa = RSA_new();

    BIGNUM* exponent = BN_new();
    BN_set_word(exponent, RSA_F4);

    RSA_generate_key_ex(rsa, 2048, exponent, nullptr);

    // Elliptic curve key generation
    EC_KEY* ec_key = EC_KEY_new_by_curve_name(
        NID_X9_62_prime256v1
    );

    EC_KEY_generate_key(ec_key);

    // Release resources
    RSA_free(rsa);
    BN_free(exponent);
    EC_KEY_free(ec_key);

    return 0;
}
