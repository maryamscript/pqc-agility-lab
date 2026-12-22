#include "pqc_shim.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <set>
#include <sstream>
#include <utility>

namespace pqc_shim {

namespace {

// ------------------------------------------------------- OpenSSL ownership
template <typename T, void (*Free)(T*)>
struct Deleter {
    void operator()(T* p) const { Free(p); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY, EVP_PKEY_free>>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, Deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>>;
using KemPtr = std::unique_ptr<EVP_KEM, Deleter<EVP_KEM, EVP_KEM_free>>;
using KdfPtr = std::unique_ptr<EVP_KDF, Deleter<EVP_KDF, EVP_KDF_free>>;
using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, Deleter<EVP_KDF_CTX, EVP_KDF_CTX_free>>;
using BnPtr = std::unique_ptr<BIGNUM, Deleter<BIGNUM, BN_free>>;
using SecretBnPtr = std::unique_ptr<BIGNUM, Deleter<BIGNUM, BN_clear_free>>;
using ParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, Deleter<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free>>;
using ParamsPtr = std::unique_ptr<OSSL_PARAM, Deleter<OSSL_PARAM, OSSL_PARAM_free>>;

[[noreturn]] void fail(const std::string& what) {
    std::string message = "OpenSSL: " + what + " failed";
    if (unsigned long code = ERR_get_error()) {
        char text[256];
        ERR_error_string_n(code, text, sizeof text);
        message += std::string(" (") + text + ")";
    }
    ERR_clear_error();
    throw CryptoError(message);
}

// Most OpenSSL calls return 1 for success and 0 or a negative on failure.
void check(int result, const char* what) {
    if (result != 1) fail(what);
}
template <typename Ptr>
Ptr check_ptr(Ptr pointer, const char* what) {
    if (!pointer) fail(what);
    return pointer;
}

template <typename Buffer>
void require_size(const Buffer& data, std::size_t expected, const char* what) {
    if (data.size() != expected) {
        throw std::invalid_argument(std::string(what) + " has the wrong length: expected " +
                                    std::to_string(expected) + " bytes, got " +
                                    std::to_string(data.size()));
    }
}

// ------------------------------------------------------- length-prefixing
// Each part is stored as a 4-byte length and then its bytes, so two different
// pairs can never produce the same joined blob.
template <typename Out, typename In>
void append_part(Out& out, const In& part) {
    const auto n = static_cast<std::uint32_t>(part.size());
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(n >> (8 * i)));
    out.insert(out.end(), part.begin(), part.end());
}

template <typename Buffer>
Buffer join_pair(const Buffer& a, const Buffer& b) {
    Buffer out;
    out.reserve(8 + a.size() + b.size());
    append_part(out, a);
    append_part(out, b);
    return out;
}

// Undo join_pair.  Lengths must be exactly the expected ones.
template <typename Buffer>
std::pair<Buffer, Buffer> split_pair(const Buffer& blob, std::size_t first,
                                     std::size_t second, const char* what) {
    require_size(blob, 8 + first + second, what);
    auto stored_length = [&](std::size_t at) {
        std::uint32_t n = 0;
        for (int i = 0; i < 4; ++i) n |= static_cast<std::uint32_t>(blob[at + i]) << (8 * i);
        return static_cast<std::size_t>(n);
    };
    if (stored_length(0) != first || stored_length(4 + first) != second) {
        throw std::invalid_argument(std::string(what) + " is malformed");
    }
    const auto a = blob.begin() + 4;
    const auto b = a + static_cast<std::ptrdiff_t>(first) + 4;
    return {Buffer(a, a + static_cast<std::ptrdiff_t>(first)),
            Buffer(b, b + static_cast<std::ptrdiff_t>(second))};
}

// ------------------------------------------------------------------- HKDF
// HKDF-SHA256 (RFC 5869) with no salt, producing 32 bytes.
SecretBytes hkdf_sha256(const SecretBytes& input, const Bytes& info) {
    KdfPtr kdf(check_ptr(EVP_KDF_fetch(nullptr, "HKDF", nullptr), "EVP_KDF_fetch(HKDF)"));
    KdfCtxPtr ctx(check_ptr(EVP_KDF_CTX_new(kdf.get()), "EVP_KDF_CTX_new"));

    char digest[] = "SHA256";
    // OSSL_PARAM takes non-const pointers but only reads from them.
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_KEY, const_cast<std::uint8_t*>(input.data()), input.size()),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, const_cast<std::uint8_t*>(info.data()), info.size()),
        OSSL_PARAM_construct_end()};

    SecretBytes out(32);
    check(EVP_KDF_derive(ctx.get(), out.data(), out.size(), params), "HKDF");
    return out;
}

Bytes label(const std::string& text) { return Bytes(text.begin(), text.end()); }

// --------------------------------------------------------- P-256 helpers
constexpr std::size_t kP256Point = 65;   // 0x04 || X || Y
constexpr std::size_t kP256Scalar = 32;

PkeyPtr p256_generate() {
    return PkeyPtr(check_ptr(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"),
                             "P-256 key generation"));
}

Bytes p256_public_bytes(EVP_PKEY* key) {
    Bytes out(kP256Point);
    std::size_t written = 0;
    check(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, out.data(),
                                          out.size(), &written),
          "reading the P-256 public key");
    if (written != kP256Point || out[0] != 0x04) fail("P-256 public key format");
    return out;
}

PkeyPtr p256_import(const Bytes& point, const SecretBytes* scalar) {
    ParamBldPtr builder(check_ptr(OSSL_PARAM_BLD_new(), "OSSL_PARAM_BLD_new"));
    check(OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0),
          "setting the group");
    check(OSSL_PARAM_BLD_push_octet_string(builder.get(), OSSL_PKEY_PARAM_PUB_KEY,
                                           point.data(), point.size()),
          "setting the public key");
    SecretBnPtr number;  // must outlive OSSL_PARAM_BLD_to_param
    if (scalar) {
        number.reset(check_ptr(BN_secure_new(), "BN_secure_new"));
        if (!BN_bin2bn(scalar->data(), static_cast<int>(scalar->size()), number.get())) {
            fail("reading the private key");
        }
        check(OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_PRIV_KEY, number.get()),
              "setting the private key");
    }
    ParamsPtr params(check_ptr(OSSL_PARAM_BLD_to_param(builder.get()), "OSSL_PARAM_BLD_to_param"));

    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr),
                             "EVP_PKEY_CTX_new_from_name(EC)"));
    check(EVP_PKEY_fromdata_init(ctx.get()), "EVP_PKEY_fromdata_init");
    EVP_PKEY* raw = nullptr;
    // Rejects points that are not on the curve.
    check(EVP_PKEY_fromdata(ctx.get(), &raw, scalar ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                            params.get()),
          "importing the P-256 key");
    return PkeyPtr(raw);
}

SecretBytes p256_ecdh(EVP_PKEY* own, EVP_PKEY* peer) {
    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr),
                             "EVP_PKEY_CTX_new_from_pkey"));
    check(EVP_PKEY_derive_init(ctx.get()), "EVP_PKEY_derive_init");
    // Validates the peer's public key as well.
    check(EVP_PKEY_derive_set_peer(ctx.get(), peer), "EVP_PKEY_derive_set_peer");
    std::size_t size = 32;
    SecretBytes out(size);
    check(EVP_PKEY_derive(ctx.get(), out.data(), &size), "EVP_PKEY_derive");
    if (size != out.size()) fail("ECDH output size");
    return out;
}

SecretBytes p256_secret(const SecretBytes& ecdh, const Bytes& ephemeral, const Bytes& recipient) {
    Bytes info = label("PQC-Agility-Lab v1 ECDH-P256 KEM");
    append_part(info, ephemeral);
    append_part(info, recipient);
    return hkdf_sha256(ecdh, info);
}

// ----------------------------------------------------------- RSA helpers
constexpr std::size_t kRsaBits = 3072;
constexpr std::size_t kRsaModulus = kRsaBits / 8;
constexpr std::size_t kRsaPrime = kRsaModulus / 2;

// The secret key is the modulus followed by these numbers, in this order.
struct RsaNumber {
    const char* name;
    std::size_t size;
};
constexpr RsaNumber kRsaSecretNumbers[] = {
    {OSSL_PKEY_PARAM_RSA_D, kRsaModulus},           // d
    {OSSL_PKEY_PARAM_RSA_FACTOR1, kRsaPrime},       // p
    {OSSL_PKEY_PARAM_RSA_FACTOR2, kRsaPrime},       // q
    {OSSL_PKEY_PARAM_RSA_EXPONENT1, kRsaPrime},     // d mod p-1
    {OSSL_PKEY_PARAM_RSA_EXPONENT2, kRsaPrime},     // d mod q-1
    {OSSL_PKEY_PARAM_RSA_COEFFICIENT1, kRsaPrime},  // 1/q mod p
};

BnPtr public_number(const Bytes& bytes) {
    return BnPtr(check_ptr(BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), nullptr),
                           "BN_bin2bn"));
}

// Pass secret_key as well to import the whole key pair.
//
// EVP_PKEY_public_check is not called: it takes far longer than the
// encapsulation itself, and someone able to swap the public key could simply
// put in a good one of their own.
PkeyPtr rsa_import(const Bytes& modulus, const SecretBytes* secret_key) {
    const BnPtr n = public_number(modulus);
    if (BN_num_bits(n.get()) != static_cast<int>(kRsaBits) || !BN_is_odd(n.get())) {
        throw CryptoError("the RSA modulus is not an odd 3072-bit number");
    }
    const BnPtr e(check_ptr(BN_new(), "BN_new"));
    check(BN_set_word(e.get(), RSA_F4), "BN_set_word");  // 65537

    ParamBldPtr builder(check_ptr(OSSL_PARAM_BLD_new(), "OSSL_PARAM_BLD_new"));
    check(OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_N, n.get()),
          "setting the modulus");
    check(OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_E, e.get()),
          "setting the exponent");
    std::vector<SecretBnPtr> numbers;  // must outlive OSSL_PARAM_BLD_to_param
    if (secret_key) {
        const std::uint8_t* at = secret_key->data() + kRsaModulus;
        for (const RsaNumber& part : kRsaSecretNumbers) {
            numbers.emplace_back(check_ptr(BN_secure_new(), "BN_secure_new"));
            BIGNUM* number = numbers.back().get();
            if (!BN_bin2bn(at, static_cast<int>(part.size), number)) {
                fail("reading the private key");
            }
            check(OSSL_PARAM_BLD_push_BN(builder.get(), part.name, number),
                  "setting the private key");
            at += part.size;
        }
    }
    ParamsPtr params(check_ptr(OSSL_PARAM_BLD_to_param(builder.get()), "OSSL_PARAM_BLD_to_param"));

    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr),
                             "EVP_PKEY_CTX_new_from_name(RSA)"));
    check(EVP_PKEY_fromdata_init(ctx.get()), "EVP_PKEY_fromdata_init");
    EVP_PKEY* raw = nullptr;
    check(EVP_PKEY_fromdata(ctx.get(), &raw, secret_key ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                            params.get()),
          "importing the RSA key");
    return PkeyPtr(raw);
}

// SP 800-56B: the ciphertext c must satisfy 1 < c < n-1.  The numbers left
// out (0, 1 and n-1) decrypt to themselves, so they would hide nothing.
void rsa_check_ciphertext(const Bytes& modulus, const Bytes& ciphertext) {
    const BnPtr c = public_number(ciphertext);
    const BnPtr limit = public_number(modulus);
    check(BN_sub_word(limit.get(), 1), "BN_sub_word");
    if (BN_cmp(c.get(), BN_value_one()) <= 0 || BN_cmp(c.get(), limit.get()) >= 0) {
        throw CryptoError("the RSA ciphertext is out of range");
    }
}

// Encrypts the recovered number again and compares.  This always matches for
// a good key.  OpenSSL notices when p, q and the numbers made from them are
// wrong and uses d instead, but it does not check the answer d gives.
void rsa_check_recovered(EVP_PKEY* key, const SecretBytes& number, const Bytes& ciphertext) {
    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr),
                             "EVP_PKEY_CTX_new_from_pkey"));
    check(EVP_PKEY_encrypt_init(ctx.get()), "EVP_PKEY_encrypt_init");
    check(EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_NO_PADDING), "turning padding off");
    std::size_t size = kRsaModulus;
    Bytes again(size);
    check(EVP_PKEY_encrypt(ctx.get(), again.data(), &size, number.data(), number.size()),
          "checking the RSA result");
    if (size != again.size() || again != ciphertext) {
        throw CryptoError("the RSA secret key is damaged");
    }
}

SecretBytes rsa_secret(const SecretBytes& number, const Bytes& ciphertext, const Bytes& recipient) {
    Bytes info = label("PQC-Agility-Lab v1 RSA-3072 KEM");
    append_part(info, ciphertext);
    append_part(info, recipient);
    return hkdf_sha256(number, info);
}

// --------------------------------------------------------------- parsing
std::string trim(const std::string& s) {
    std::size_t begin = 0, end = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

bool parse_bool(const std::string& key, const std::string& value) {
    std::string lower = value;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "true" || lower == "yes" || lower == "1") return true;
    if (lower == "false" || lower == "no" || lower == "0") return false;
    throw PolicyError("classical." + key + " must be true or false, got: " + value);
}

// The only place that turns the name of a classical algorithm into code.
std::unique_ptr<KemProvider> make_classical(const std::string& algorithm) {
    if (algorithm == "ECDH-P256") return std::make_unique<EcdhP256Kem>();
    if (algorithm == "RSA-3072") return std::make_unique<Rsa3072Kem>();
    throw PolicyError("unknown classical.algorithm: " + algorithm);
}

}  // namespace

// ------------------------------------------------------------------ policy
std::string to_string(Mode mode) {
    switch (mode) {
        case Mode::PqcHybrid: return "PQC_HYBRID";
        case Mode::PqcOnly: return "PQC_ONLY";
        case Mode::Classical: break;
    }
    return "CLASSICAL";
}

Policy parse_policy(const std::string& yaml_text) {
    Policy policy;
    std::set<std::string> seen;  // settings already given
    std::string section;         // current top-level key with nested values
    std::size_t section_indent = 0;

    // Some Windows editors put an invisible mark in front of UTF-8 text.
    const bool marked = yaml_text.compare(0, 3, "\xEF\xBB\xBF") == 0;
    std::istringstream stream(marked ? yaml_text.substr(3) : yaml_text);
    std::string raw;
    while (std::getline(stream, raw)) {
        if (raw.find('#') != std::string::npos) raw = raw.substr(0, raw.find('#'));
        if (trim(raw).empty()) continue;

        const bool indented = std::isspace(static_cast<unsigned char>(raw[0])) != 0;
        if (indented && section == "policy") continue;  // advice for people, not for the shim
        if (trim(raw) == "---" && seen.empty()) continue;  // start of a YAML file
        // Anything else we do not understand is an error: a setting that is
        // quietly ignored would leave the user with the wrong protection.
        const std::size_t colon = raw.find(':');
        if (colon == std::string::npos) throw PolicyError("cannot read policy line: " + trim(raw));

        const std::string key = trim(raw.substr(0, colon));
        const std::string value = trim(raw.substr(colon + 1));
        const std::string name = indented && !section.empty() ? section + "." + key : key;
        // Two values for one setting: we cannot know which one was meant.
        if (!seen.insert(name).second) throw PolicyError(name + " is given twice");

        if (indented) {
            const std::size_t indent = raw.find_first_not_of(" \t");
            if (section_indent == 0) section_indent = indent;
            if (indent != section_indent) {
                throw PolicyError(name + " is not lined up with the setting above it");
            }
        }

        if (!indented) {
            section = value.empty() ? key : "";
            section_indent = 0;
            if (key == "crypto_mode") {
                if (value == "PQC_HYBRID") policy.mode = Mode::PqcHybrid;
                else if (value == "PQC_ONLY") policy.mode = Mode::PqcOnly;
                else if (value == "CLASSICAL") policy.mode = Mode::Classical;
                else throw PolicyError("unknown crypto_mode: " + value);
            } else if (key == "pqc" || key == "classical") {
                if (!value.empty()) throw PolicyError(key + ": put each setting on its own line");
            } else if (key == "version") {
                if (value != "1") throw PolicyError("unknown policy version: " + value);
            } else if (key != "policy") {
                throw PolicyError("unknown policy setting: " + key);
            }
        } else if (section == "pqc" && key == "algorithm") {
            // A typo must be an error, not a reason to fall back to classical.
            if (value != "ML-KEM-768") throw PolicyError("unknown pqc.algorithm: " + value);
            policy.pqc_algorithm = value;
        } else if (section == "classical" && key == "enabled") {
            policy.classical_enabled = parse_bool(key, value);
        } else if (section == "classical" && key == "fallback") {
            policy.fallback = parse_bool(key, value);
        } else if (section == "classical" && key == "algorithm") {
            make_classical(value);  // refuses a name it does not know
            policy.classical_algorithm = value;
        } else {
            throw PolicyError("unknown policy setting: " + name);
        }
    }

    if (seen.count("crypto_mode") == 0) throw PolicyError("policy has no crypto_mode");
    return policy;
}

Policy load_policy(const std::string& path) {
    std::ifstream file(path);
    if (!file) throw PolicyError("cannot read policy file: " + path);
    std::stringstream buffer;
    buffer << file.rdbuf();
    return parse_policy(buffer.str());
}

// -------------------------------------------------------------- ECDH P-256
// secret_key = private number (32 bytes) || own public key (65 bytes); the
// public key is needed again when deriving the secret.
KeyPair EcdhP256Kem::generate_keypair() {
    PkeyPtr key = p256_generate();
    KeyPair pair;
    pair.public_key = p256_public_bytes(key.get());

    BIGNUM* raw = nullptr;
    check(EVP_PKEY_get_bn_param(key.get(), OSSL_PKEY_PARAM_PRIV_KEY, &raw),
          "reading the P-256 private key");
    SecretBnPtr number(raw);
    pair.secret_key.resize(kP256Scalar);
    if (BN_bn2binpad(number.get(), pair.secret_key.data(), static_cast<int>(kP256Scalar)) !=
        static_cast<int>(kP256Scalar)) {
        fail("BN_bn2binpad");
    }
    pair.secret_key.insert(pair.secret_key.end(), pair.public_key.begin(), pair.public_key.end());
    return pair;
}

Encapsulation EcdhP256Kem::encapsulate(const Bytes& public_key) {
    require_size(public_key, kP256Point, "ECDH-P256 public key");
    PkeyPtr recipient = p256_import(public_key, nullptr);
    PkeyPtr ephemeral = p256_generate();
    Encapsulation result;
    result.ciphertext = p256_public_bytes(ephemeral.get());
    result.shared_secret =
        p256_secret(p256_ecdh(ephemeral.get(), recipient.get()), result.ciphertext, public_key);
    return result;
}

SecretBytes EcdhP256Kem::decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) {
    require_size(secret_key, kP256Scalar + kP256Point, "ECDH-P256 secret key");
    require_size(ciphertext, kP256Point, "ECDH-P256 ciphertext");
    const auto middle = secret_key.begin() + static_cast<std::ptrdiff_t>(kP256Scalar);
    const SecretBytes scalar(secret_key.begin(), middle);
    const Bytes public_key(middle, secret_key.end());
    PkeyPtr own = p256_import(public_key, &scalar);
    PkeyPtr ephemeral = p256_import(ciphertext, nullptr);
    return p256_secret(p256_ecdh(own.get(), ephemeral.get()), ciphertext, public_key);
}

// ---------------------------------------------------------------- RSA-3072
KeyPair Rsa3072Kem::generate_keypair() {
    // OpenSSL uses the public exponent 65537 unless told otherwise.
    PkeyPtr key(check_ptr(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", kRsaBits),
                          "RSA-3072 key generation"));
    const auto read = [&key](const RsaNumber& part, std::uint8_t* to) {
        BIGNUM* raw = nullptr;
        check(EVP_PKEY_get_bn_param(key.get(), part.name, &raw), "reading the RSA key");
        const SecretBnPtr number(raw);
        const int size = static_cast<int>(part.size);
        if (BN_bn2binpad(number.get(), to, size) != size) fail("BN_bn2binpad");
    };

    KeyPair pair;
    pair.public_key.resize(sizes().public_key);
    read({OSSL_PKEY_PARAM_RSA_N, kRsaModulus}, pair.public_key.data());

    pair.secret_key.resize(sizes().secret_key);
    std::copy(pair.public_key.begin(), pair.public_key.end(), pair.secret_key.begin());
    std::uint8_t* at = pair.secret_key.data() + kRsaModulus;
    for (const RsaNumber& part : kRsaSecretNumbers) {
        read(part, at);
        at += part.size;
    }
    return pair;
}

Encapsulation Rsa3072Kem::encapsulate(const Bytes& public_key) {
    require_size(public_key, sizes().public_key, "RSA-3072 public key");
    PkeyPtr key = rsa_import(public_key, nullptr);
    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
                             "EVP_PKEY_CTX_new_from_pkey"));
    check(EVP_PKEY_encapsulate_init(ctx.get(), nullptr), "EVP_PKEY_encapsulate_init");
    check(EVP_PKEY_CTX_set_kem_op(ctx.get(), "RSASVE"), "choosing RSASVE");

    Encapsulation result;
    std::size_t ct_size = sizes().ciphertext, number_size = kRsaModulus;
    result.ciphertext.resize(ct_size);
    SecretBytes number(number_size);  // the random number that was encrypted
    check(EVP_PKEY_encapsulate(ctx.get(), result.ciphertext.data(), &ct_size, number.data(),
                               &number_size),
          "RSA-3072 encapsulation");
    if (ct_size != result.ciphertext.size() || number_size != number.size()) {
        fail("RSA-3072 output size");
    }
    result.shared_secret = rsa_secret(number, result.ciphertext, public_key);
    return result;
}

SecretBytes Rsa3072Kem::decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) {
    require_size(secret_key, sizes().secret_key, "RSA-3072 secret key");
    require_size(ciphertext, sizes().ciphertext, "RSA-3072 ciphertext");
    const Bytes public_key(secret_key.begin(),
                           secret_key.begin() + static_cast<std::ptrdiff_t>(kRsaModulus));
    PkeyPtr key = rsa_import(public_key, &secret_key);
    rsa_check_ciphertext(public_key, ciphertext);

    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
                             "EVP_PKEY_CTX_new_from_pkey"));
    check(EVP_PKEY_decapsulate_init(ctx.get(), nullptr), "EVP_PKEY_decapsulate_init");
    check(EVP_PKEY_CTX_set_kem_op(ctx.get(), "RSASVE"), "choosing RSASVE");
    std::size_t size = kRsaModulus;
    SecretBytes number(size);
    check(EVP_PKEY_decapsulate(ctx.get(), number.data(), &size, ciphertext.data(),
                               ciphertext.size()),
          "RSA-3072 decapsulation");
    if (size != number.size()) fail("RSA-3072 output size");
    rsa_check_recovered(key.get(), number, ciphertext);
    return rsa_secret(number, ciphertext, public_key);
}

// -------------------------------------------------------------- ML-KEM-768
bool MlKem768::available() {
    KemPtr kem(EVP_KEM_fetch(nullptr, "ML-KEM-768", nullptr));
    ERR_clear_error();
    return kem != nullptr;
}

KeyPair MlKem768::generate_keypair() {
    PkeyPtr key(check_ptr(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768"),
                          "ML-KEM-768 key generation"));
    KeyPair pair;
    std::size_t size = sizes().public_key;
    pair.public_key.resize(size);
    check(EVP_PKEY_get_raw_public_key(key.get(), pair.public_key.data(), &size),
          "reading the ML-KEM-768 public key");
    if (size != pair.public_key.size()) fail("ML-KEM-768 public key size");

    size = sizes().secret_key;
    pair.secret_key.resize(size);
    check(EVP_PKEY_get_raw_private_key(key.get(), pair.secret_key.data(), &size),
          "reading the ML-KEM-768 secret key");
    if (size != pair.secret_key.size()) fail("ML-KEM-768 secret key size");
    return pair;
}

Encapsulation MlKem768::encapsulate(const Bytes& public_key) {
    require_size(public_key, sizes().public_key, "ML-KEM-768 public key");
    PkeyPtr key(check_ptr(EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-768", nullptr,
                                                         public_key.data(), public_key.size()),
                          "importing the ML-KEM-768 public key"));
    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
                             "EVP_PKEY_CTX_new_from_pkey"));
    check(EVP_PKEY_encapsulate_init(ctx.get(), nullptr), "EVP_PKEY_encapsulate_init");

    Encapsulation result;
    std::size_t ct_size = sizes().ciphertext, ss_size = sizes().shared_secret;
    result.ciphertext.resize(ct_size);
    result.shared_secret.resize(ss_size);
    check(EVP_PKEY_encapsulate(ctx.get(), result.ciphertext.data(), &ct_size,
                               result.shared_secret.data(), &ss_size),
          "ML-KEM-768 encapsulation");
    if (ct_size != result.ciphertext.size() || ss_size != result.shared_secret.size()) {
        fail("ML-KEM-768 output size");
    }
    return result;
}

SecretBytes MlKem768::decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) {
    require_size(secret_key, sizes().secret_key, "ML-KEM-768 secret key");
    require_size(ciphertext, sizes().ciphertext, "ML-KEM-768 ciphertext");
    PkeyPtr key(check_ptr(EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-KEM-768", nullptr,
                                                          secret_key.data(), secret_key.size()),
                          "importing the ML-KEM-768 secret key"));
    PkeyCtxPtr ctx(check_ptr(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr),
                             "EVP_PKEY_CTX_new_from_pkey"));
    check(EVP_PKEY_decapsulate_init(ctx.get(), nullptr), "EVP_PKEY_decapsulate_init");
    std::size_t size = sizes().shared_secret;
    SecretBytes out(size);
    check(EVP_PKEY_decapsulate(ctx.get(), out.data(), &size, ciphertext.data(), ciphertext.size()),
          "ML-KEM-768 decapsulation");
    if (size != out.size()) fail("ML-KEM-768 secret size");
    return out;
}

// ---------------------------------------------------------------- hybrid
HybridKem::HybridKem(std::unique_ptr<KemProvider> classical, std::unique_ptr<KemProvider> pqc)
    : classical_(std::move(classical)), pqc_(std::move(pqc)) {}

std::string HybridKem::name() const {
    return "hybrid(" + classical_->name() + " + " + pqc_->name() + ")";
}

KemSizes HybridKem::sizes() const {
    const KemSizes a = classical_->sizes(), b = pqc_->sizes();
    // 8 = two 4-byte length prefixes.
    return {8 + a.public_key + b.public_key, 8 + a.secret_key + b.secret_key,
            8 + a.ciphertext + b.ciphertext, 32};
}

SecretBytes HybridKem::combine(const SecretBytes& classical_secret, const SecretBytes& pqc_secret,
                               const Bytes& ciphertext) const {
    Bytes info = label("PQC-Agility-Lab v1 hybrid KEM");
    append_part(info, name());
    append_part(info, ciphertext);
    return hkdf_sha256(join_pair(classical_secret, pqc_secret), info);
}

KeyPair HybridKem::generate_keypair() {
    const KeyPair a = classical_->generate_keypair();
    const KeyPair b = pqc_->generate_keypair();
    return {join_pair(a.public_key, b.public_key), join_pair(a.secret_key, b.secret_key)};
}

Encapsulation HybridKem::encapsulate(const Bytes& public_key) {
    const auto [classical_pk, pqc_pk] = split_pair(
        public_key, classical_->sizes().public_key, pqc_->sizes().public_key, "hybrid public key");
    const Encapsulation a = classical_->encapsulate(classical_pk);
    const Encapsulation b = pqc_->encapsulate(pqc_pk);
    Encapsulation result;
    result.ciphertext = join_pair(a.ciphertext, b.ciphertext);
    result.shared_secret = combine(a.shared_secret, b.shared_secret, result.ciphertext);
    return result;
}

SecretBytes HybridKem::decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) {
    const auto [classical_sk, pqc_sk] = split_pair(
        secret_key, classical_->sizes().secret_key, pqc_->sizes().secret_key, "hybrid secret key");
    const auto [classical_ct, pqc_ct] = split_pair(
        ciphertext, classical_->sizes().ciphertext, pqc_->sizes().ciphertext, "hybrid ciphertext");
    return combine(classical_->decapsulate(classical_sk, classical_ct),
                   pqc_->decapsulate(pqc_sk, pqc_ct), ciphertext);
}

// --------------------------------------------------------------- selection
std::unique_ptr<KemProvider> default_pqc_factory(const std::string& algorithm) {
    if (algorithm == "ML-KEM-768" && MlKem768::available()) return std::make_unique<MlKem768>();
    return nullptr;
}

Selection select_provider(const Policy& policy, const PqcFactory& pqc) {
    const std::string mode = to_string(policy.mode);
    if (policy.mode != Mode::PqcOnly && !policy.classical_enabled) {
        throw PolicyError(mode + " needs classical.enabled: true");
    }

    Selection chosen;
    if (policy.mode == Mode::Classical) {
        chosen.provider = make_classical(policy.classical_algorithm);
        return chosen;
    }

    std::unique_ptr<KemProvider> post_quantum = pqc(policy.pqc_algorithm);
    if (!post_quantum) {
        const std::string reason = policy.pqc_algorithm + " is not available in this OpenSSL";
        if (!policy.fallback) {
            throw PolicyError(reason + " and classical.fallback is false; refusing to start");
        }
        if (!policy.classical_enabled) {
            throw PolicyError(reason + " and classical.enabled is false; nothing to fall back to");
        }
        chosen.provider = make_classical(policy.classical_algorithm);
        chosen.fell_back = true;
        chosen.notice = reason + "; using classical " + chosen.provider->name() +
                        ", which is NOT quantum-safe";
        return chosen;
    }

    if (policy.mode == Mode::PqcOnly) {
        chosen.provider = std::move(post_quantum);
    } else {
        chosen.provider = std::make_unique<HybridKem>(make_classical(policy.classical_algorithm),
                                                      std::move(post_quantum));
    }
    return chosen;
}

}  // namespace pqc_shim
