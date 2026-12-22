// Tests with no framework: build with CMake and run `ctest`.
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

#include "pq_kem.h"
#include "pqc_shim.hpp"

using namespace pqc_shim;

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            std::cerr << "FAILED " << __FILE__ << ":" << __LINE__ << "  "     \
                      << #condition << "\n";                                  \
            ++failures;                                                       \
        }                                                                     \
    } while (0)

template <typename Expected, typename F>
static bool throws(F&& f) {
    try { f(); } catch (const Expected&) { return true; } catch (...) { return false; }
    return false;
}

static std::string policy_text(const std::string& mode, const std::string& enabled = "true",
                               const std::string& fallback = "false",
                               const std::string& classical = "") {
    return "version: 1\ncrypto_mode: " + mode + "\npqc:\n  algorithm: ML-KEM-768\nclassical:\n"
           "  enabled: " + enabled + "\n  fallback: " + fallback + "\n" +
           (classical.empty() ? "" : "  algorithm: " + classical + "\n") +
           "policy:\n  RSA:\n    action: review_and_migrate\n    key_establishment: ML-KEM-768\n";
}

static std::string rsa_policy(const std::string& mode, const std::string& fallback = "false") {
    return policy_text(mode, "true", fallback, "RSA-3072");
}

static std::unique_ptr<KemProvider> no_pqc(const std::string&) { return nullptr; }

// ------------------------------------------------------------------ policy
static void test_parse_policy() {
    const Policy p = parse_policy(policy_text("PQC_HYBRID"));
    CHECK(p.mode == Mode::PqcHybrid);
    CHECK(p.pqc_algorithm == "ML-KEM-768");
    CHECK(p.classical_enabled);
    CHECK(!p.fallback);
    CHECK(parse_policy(policy_text("PQC_ONLY")).mode == Mode::PqcOnly);
    CHECK(parse_policy("crypto_mode: CLASSICAL  # comment\r\n").mode == Mode::Classical);
    CHECK(parse_policy(policy_text("PQC_HYBRID", "true", "true")).fallback);

    // Policies written before classical.algorithm existed must keep working.
    CHECK(p.classical_algorithm == "ECDH-P256");
    CHECK(parse_policy("crypto_mode: CLASSICAL\n").classical_algorithm == "ECDH-P256");
    CHECK(parse_policy(policy_text("CLASSICAL", "true", "false", "ECDH-P256")).classical_algorithm ==
          "ECDH-P256");
    CHECK(parse_policy(rsa_policy("CLASSICAL")).classical_algorithm == "RSA-3072");
    // The two "algorithm" settings are separate.
    CHECK(parse_policy(rsa_policy("PQC_HYBRID")).pqc_algorithm == "ML-KEM-768");
}

static void test_bad_policies_throw() {
    CHECK(throws<PolicyError>([] { parse_policy(""); }));
    CHECK(throws<PolicyError>([] { parse_policy("version: 1\n"); }));
    CHECK(throws<PolicyError>([] { parse_policy("crypto_mode: QUANTUM_MAGIC\n"); }));
    CHECK(throws<PolicyError>([] { parse_policy("crypto_mode: PQC_ONLY\ncrypto_mode: CLASSICAL\n"); }));
    CHECK(throws<PolicyError>([] { parse_policy(policy_text("PQC_HYBRID", "maybe")); }));
    CHECK(throws<PolicyError>([] {
        parse_policy("crypto_mode: PQC_ONLY\npqc:\n  algorithm: ML-KEM-786\n");  // typo
    }));
    CHECK(throws<PolicyError>([] { load_policy("/definitely/not/here.yaml"); }));

    // The invisible mark that some Windows editors add.
    CHECK(parse_policy("\xEF\xBB\xBF" + policy_text("PQC_HYBRID")).mode == Mode::PqcHybrid);

    // Two values for one setting, bad alignment, a second document.
    for (const std::string extra : {"classical:\n  fallback: true\n", "version: 1\nversion: 1\n",
                                    "---\n", "pqc:\n"}) {
        CHECK(throws<PolicyError>([&] { parse_policy(policy_text("PQC_HYBRID") + extra); }));
    }
    for (const std::string body : {"  fallback: false\n  fallback: true\n",
                                   "  enabled: true\n    fallback: true\n",
                                   "  algorithm: RSA-3072\n  algorithm: ECDH-P256\n",
                                   "  algorithm: RSA-3072\n  algorithm: RSA-3072\n",
                                   "  enabled: true\n    algorithm: RSA-3072\n"}) {
        CHECK(throws<PolicyError>(
            [&] { parse_policy("crypto_mode: PQC_HYBRID\nclassical:\n" + body); }));
    }
    // Only the two exact names are known, even in a mode that does not use them.
    for (const std::string name : {"RSA-3027", "RSA", "RSA-2048", "rsa-3072", "ML-KEM-768"}) {
        for (const char* mode : {"CLASSICAL", "PQC_HYBRID", "PQC_ONLY"}) {
            CHECK(throws<PolicyError>(
                [&] { parse_policy(policy_text(mode, "true", "false", name)); }));
        }
    }
    CHECK(throws<PolicyError>(
        [] { parse_policy("crypto_mode: CLASSICAL\nclassical:\n  algorithm:\n"); }));
    CHECK(throws<PolicyError>([] { parse_policy("version: 99\ncrypto_mode: PQC_ONLY\n"); }));

    // Settings the parser cannot apply must be refused, never quietly ignored.
    for (const char* text : {
             "crypto_mode: PQC_ONLY\npqc: {algorithm: ML-KEM-1024}\n",
             "crypto_mode: PQC_HYBRID\nclassical: {enabled: false}\n",
             "crypto_mode: PQC_ONLY\npqc:\n  algoritm: ML-KEM-1024\n",
             "crypto_mode: PQC_ONLY\nclassical:\n  fallbck: true\n",
             "crypto_mode: PQC_ONLY\nclasical:\n  enabled: false\n",
             "crypto_mode: PQC_ONLY\nclassical:\n  fallback true\n",
             "crypto_mode: PQC_ONLY\n  fallback: true\n",
         }) {
        CHECK(throws<PolicyError>([&] { parse_policy(text); }));
    }
    // The advice section is free-form, in either YAML style.
    CHECK(parse_policy("---\ncrypto_mode: PQC_ONLY\npolicy:\n  RSA: {action: x}\n  - note\n").mode ==
          Mode::PqcOnly);
}

static void test_policy_selects_the_algorithm() {
    const auto name = [](const std::string& mode) {
        return select_provider(parse_policy(policy_text(mode))).provider->name();
    };
    CHECK(name("CLASSICAL") == "ECDH-P256");
    CHECK(name("PQC_ONLY") == "ML-KEM-768");
    CHECK(name("PQC_HYBRID") == "hybrid(ECDH-P256 + ML-KEM-768)");

    const auto rsa_name = [](const std::string& mode) {
        return select_provider(parse_policy(rsa_policy(mode))).provider->name();
    };
    CHECK(rsa_name("CLASSICAL") == "RSA-3072");
    CHECK(rsa_name("PQC_ONLY") == "ML-KEM-768");  // no classical part to choose
    CHECK(rsa_name("PQC_HYBRID") == "hybrid(RSA-3072 + ML-KEM-768)");

    // A policy built in code instead of read from a file is checked as well.
    Policy unknown;
    unknown.classical_algorithm = "RSA-1024";
    CHECK(throws<PolicyError>([&] { select_provider(unknown); }));
}

static void test_contradictory_policy_is_refused() {
    CHECK(throws<PolicyError>([] { select_provider(parse_policy(policy_text("PQC_HYBRID", "false"))); }));
    CHECK(throws<PolicyError>([] { select_provider(parse_policy(policy_text("CLASSICAL", "false"))); }));
    CHECK(select_provider(parse_policy(policy_text("PQC_ONLY", "false"))).provider != nullptr);
}

static void test_fallback() {
    for (const char* mode : {"PQC_HYBRID", "PQC_ONLY"}) {
        // fallback: false -> refuse to start
        CHECK(throws<PolicyError>([&] {
            select_provider(parse_policy(policy_text(mode, "true", "false")), no_pqc);
        }));
        // fallback: true -> classical, and it says so
        const Selection s = select_provider(parse_policy(policy_text(mode, "true", "true")), no_pqc);
        CHECK(s.fell_back);
        CHECK(s.notice.find("ECDH-P256") != std::string::npos);
        CHECK(s.provider->name() == "ECDH-P256");
        // The policy's own classical algorithm is used, and the notice names it.
        const Selection rsa = select_provider(parse_policy(rsa_policy(mode, "true")), no_pqc);
        CHECK(rsa.fell_back);
        CHECK(rsa.notice.find("RSA-3072") != std::string::npos);
        CHECK(rsa.notice.find("ECDH") == std::string::npos);
        CHECK(rsa.provider->name() == "RSA-3072");
        CHECK(throws<PolicyError>([&] { select_provider(parse_policy(rsa_policy(mode)), no_pqc); }));
        // ML-KEM present -> fallback is not used even though it is allowed
        const Selection normal = select_provider(parse_policy(policy_text(mode, "true", "true")));
        CHECK(!normal.fell_back);
        CHECK(normal.notice.empty());
        CHECK(normal.provider->name() != "ECDH-P256");
    }
    // Falling back to a disabled algorithm is not allowed.
    CHECK(throws<PolicyError>([] {
        select_provider(parse_policy(policy_text("PQC_ONLY", "false", "true")), no_pqc);
    }));
}

// --------------------------------------------------------------- providers
// The wrong secret key must not give the right secret.  RSA may refuse
// instead: the ciphertext can be too large for the other key.
static bool cannot_open(KemProvider& kem, const SecretBytes& secret_key, const Encapsulation& sent) {
    try {
        return kem.decapsulate(secret_key, sent.ciphertext) != sent.shared_secret;
    } catch (const CryptoError&) {
        return true;
    }
}

static void check_provider(KemProvider& kem) {
    const KemSizes size = kem.sizes();
    const KeyPair keys = kem.generate_keypair();
    const KeyPair other = kem.generate_keypair();
    const Encapsulation sent = kem.encapsulate(keys.public_key);

    CHECK(keys.public_key.size() == size.public_key);
    CHECK(keys.secret_key.size() == size.secret_key);
    CHECK(sent.ciphertext.size() == size.ciphertext);
    CHECK(sent.shared_secret.size() == size.shared_secret);

    CHECK(kem.decapsulate(keys.secret_key, sent.ciphertext) == sent.shared_secret);
    CHECK(keys.public_key != other.public_key);
    CHECK(kem.encapsulate(keys.public_key).shared_secret != sent.shared_secret);
    CHECK(cannot_open(kem, other.secret_key, sent));

    // Flip one bit in several places: an error or a different secret is fine,
    // the original secret is not.
    for (std::size_t at : {std::size_t{0}, sent.ciphertext.size() / 2, sent.ciphertext.size() - 1}) {
        Bytes tampered = sent.ciphertext;
        tampered[at] ^= 1;
        bool noticed = false;
        try {
            noticed = kem.decapsulate(keys.secret_key, tampered) != sent.shared_secret;
        } catch (const std::exception&) {
            noticed = true;
        }
        CHECK(noticed);
    }

    // Wrong lengths, including empty, must be rejected cleanly.
    const Bytes short_ct(sent.ciphertext.begin(), sent.ciphertext.end() - 1);
    const Bytes short_pk(keys.public_key.begin(), keys.public_key.end() - 1);
    const SecretBytes short_sk(keys.secret_key.begin(), keys.secret_key.end() - 1);
    Bytes long_ct = sent.ciphertext;
    long_ct.push_back(0);
    CHECK(throws<std::invalid_argument>([&] { kem.decapsulate(keys.secret_key, short_ct); }));
    CHECK(throws<std::invalid_argument>([&] { kem.decapsulate(keys.secret_key, long_ct); }));
    CHECK(throws<std::invalid_argument>([&] { kem.decapsulate(keys.secret_key, Bytes{}); }));
    CHECK(throws<std::invalid_argument>([&] { kem.decapsulate(short_sk, sent.ciphertext); }));
    CHECK(throws<std::invalid_argument>([&] { kem.encapsulate(short_pk); }));
    CHECK(throws<std::invalid_argument>([&] { kem.encapsulate(Bytes{}); }));
}

static void test_ecdh() {
    EcdhP256Kem kem;
    check_provider(kem);
    Bytes off_curve(65, 0x01);  // right length, not a point on the curve
    off_curve[0] = 0x04;
    CHECK(throws<CryptoError>([&] { kem.encapsulate(off_curve); }));
}

// ---- numbers as big-endian bytes, worked out here without the shim
struct FreeBn {
    void operator()(BIGNUM* p) const { BN_free(p); }
};
using Bn = std::unique_ptr<BIGNUM, FreeBn>;

template <typename Iterator>
static Bn number(Iterator begin, Iterator end) {
    const Bytes bytes(begin, end);
    return Bn(BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), nullptr));
}

static Bytes to_bytes(const BIGNUM* value) {
    Bytes out(384);
    CHECK(BN_bn2binpad(value, out.data(), 384) == 384);
    return out;
}

static Bytes hmac_sha256(const Bytes& key, const Bytes& data) {
    Bytes out(32);
    unsigned int size = 0;
    CHECK(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(), data.size(),
               out.data(), &size) != nullptr);
    CHECK(size == 32);
    return out;
}

// What the RSA secret should be, from the textbook formula z = c^d mod n and
// then HKDF written out as its two HMAC steps (RFC 5869).
static SecretBytes expected_rsa_secret(const SecretBytes& secret_key, const Bytes& ciphertext) {
    const auto n_end = secret_key.begin() + 384;
    const Bn n = number(secret_key.begin(), n_end), d = number(n_end, n_end + 384);
    const Bn c = number(ciphertext.begin(), ciphertext.end()), z(BN_new());
    const std::unique_ptr<BN_CTX, void (*)(BN_CTX*)> ctx(BN_CTX_new(), BN_CTX_free);
    CHECK(BN_mod_exp(z.get(), c.get(), d.get(), n.get(), ctx.get()) == 1);

    const std::string label = "PQC-Agility-Lab v1 RSA-3072 KEM";
    const Bytes length = {0x80, 0x01, 0x00, 0x00};  // 384, lowest byte first
    Bytes info(label.begin(), label.end());
    info.insert(info.end(), length.begin(), length.end());
    info.insert(info.end(), ciphertext.begin(), ciphertext.end());
    info.insert(info.end(), length.begin(), length.end());
    info.insert(info.end(), secret_key.begin(), n_end);
    info.push_back(1);  // HKDF's block counter

    const Bytes secret = hmac_sha256(hmac_sha256(Bytes(32), to_bytes(z.get())), info);
    return SecretBytes(secret.begin(), secret.end());
}

static void test_rsa() {
    Rsa3072Kem kem;
    CHECK(kem.name() == "RSA-3072");
    CHECK(kem.sizes().public_key == 384 && kem.sizes().secret_key == 1728);
    CHECK(kem.sizes().ciphertext == 384 && kem.sizes().shared_secret == 32);
    check_provider(kem);

    const KeyPair keys = kem.generate_keypair();
    const Encapsulation sent = kem.encapsulate(keys.public_key);
    CHECK(std::equal(keys.public_key.begin(), keys.public_key.end(), keys.secret_key.begin()));
    const SecretBytes expected = expected_rsa_secret(keys.secret_key, sent.ciphertext);
    CHECK(sent.shared_secret == expected);
    CHECK(kem.decapsulate(keys.secret_key, sent.ciphertext) == expected);
}

// The reason given for refusing, or "" if nothing was refused. OpenSSL would
// refuse some of these too; the reason shows that the shim's own check did.
template <typename F>
static std::string refusal(F&& f) {
    try {
        f();
    } catch (const CryptoError& e) {
        return e.what();
    }
    return "";
}

static void test_rsa_bad_public_keys() {
    Rsa3072Kem kem;
    const KeyPair keys = kem.generate_keypair();
    const Encapsulation sent = kem.encapsulate(keys.public_key);

    Bytes short_modulus = keys.public_key;  // 3071 bits
    short_modulus[0] = static_cast<std::uint8_t>((short_modulus[0] & 0x3F) | 0x40);
    Bytes even_modulus = keys.public_key;
    even_modulus.back() &= 0xFE;
    // A real but smaller RSA key, padded with zeros to the right length.
    const std::unique_ptr<EVP_PKEY, void (*)(EVP_PKEY*)> small(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", std::size_t{2048}), EVP_PKEY_free);
    BIGNUM* small_n = nullptr;
    CHECK(small && EVP_PKEY_get_bn_param(small.get(), "n", &small_n) == 1);
    const Bytes padded = to_bytes(Bn(small_n).get());

    for (const Bytes& modulus : {short_modulus, even_modulus, padded, Bytes(384)}) {
        const std::string reason = "the RSA modulus is not an odd 3072-bit number";
        CHECK(refusal([&] { kem.encapsulate(modulus); }) == reason);
        SecretBytes secret_key = keys.secret_key;
        std::copy(modulus.begin(), modulus.end(), secret_key.begin());
        CHECK(refusal([&] { kem.decapsulate(secret_key, sent.ciphertext); }) == reason);
    }
}

static void test_rsa_bad_ciphertexts() {
    Rsa3072Kem kem;
    const KeyPair keys = kem.generate_keypair();
    const Bn n = number(keys.public_key.begin(), keys.public_key.end());
    const auto near_n = [&](unsigned long below) {
        const Bn value(BN_dup(n.get()));
        CHECK(BN_sub_word(value.get(), below) == 1);
        return to_bytes(value.get());
    };
    Bytes one(384), two(384);
    one.back() = 1;
    two.back() = 2;
    for (const Bytes& ciphertext : {Bytes(384), one, near_n(1), near_n(0), Bytes(384, 0xFF)}) {
        CHECK(refusal([&] { kem.decapsulate(keys.secret_key, ciphertext); }) ==
              "the RSA ciphertext is out of range");
    }
    // The smallest and largest allowed ones work.
    CHECK(kem.decapsulate(keys.secret_key, two) == expected_rsa_secret(keys.secret_key, two));
    CHECK(kem.decapsulate(keys.secret_key, near_n(2)) ==
          expected_rsa_secret(keys.secret_key, near_n(2)));
}

static void test_rsa_damaged_secret_key() {
    Rsa3072Kem kem;
    const KeyPair keys = kem.generate_keypair();
    const Encapsulation sent = kem.encapsulate(keys.public_key);
    const auto damage = [](SecretBytes key, std::size_t at, std::size_t size, int how) {
        for (std::size_t i = at; i < at + size; ++i) {
            if (how == 0) key[i] = 0;
            if (how == 1) key[i] = 0xFF;
            if (how == 2) key[i] ^= 0x5A;
        }
        if (how == 3) key[at + size - 1] ^= 2;  // one bit
        return key;
    };
    const std::size_t d = 384;
    for (int how = 0; how < 4; ++how) {
        // One number wrong: the others may still give the right secret, but a
        // wrong secret must never come back as a success.
        for (const std::size_t at : {768, 960, 1152, 1344, 1536}) {  // p, q and the rest
            const SecretBytes bad = damage(keys.secret_key, at, 192, how);
            try {
                CHECK(kem.decapsulate(bad, sent.ciphertext) == sent.shared_secret);
            } catch (const CryptoError&) {
            }
            // With d wrong too there is nothing left to work with.
            CHECK(throws<CryptoError>(
                [&] { kem.decapsulate(damage(bad, d, 384, how), sent.ciphertext); }));
        }
        CHECK(throws<CryptoError>(
            [&] { kem.decapsulate(damage(keys.secret_key, 0, 384, how), sent.ciphertext); }));
        if (how == 3) continue;
        CHECK(throws<CryptoError>(  // everything wrong
            [&] { kem.decapsulate(damage(keys.secret_key, 0, 1728, how), sent.ciphertext); }));
    }
}

static void test_mlkem() {
    MlKem768 kem;
    check_provider(kem);
    // FIPS 203: a public key holding numbers above the modulus is invalid.
    CHECK(throws<CryptoError>([&] { kem.encapsulate(Bytes(1184, 0xFF)); }));
}

static void check_hybrid(std::unique_ptr<KemProvider> classical) {
    const KemSizes size = classical->sizes();
    HybridKem kem(std::move(classical), std::make_unique<MlKem768>());
    check_provider(kem);
    CHECK(kem.sizes().public_key == 8 + size.public_key + 1184);
    CHECK(kem.sizes().ciphertext == 8 + size.ciphertext + 1088);

    // The secret must depend on BOTH halves: swap in another key's classical
    // half, then its post-quantum half, and the result must change each time.
    const KeyPair a = kem.generate_keypair(), b = kem.generate_keypair();
    const Encapsulation sent = kem.encapsulate(a.public_key);
    const auto classical_part = static_cast<std::ptrdiff_t>(4 + size.secret_key);
    SecretBytes other_classical = a.secret_key, other_pqc = a.secret_key;
    std::copy(b.secret_key.begin(), b.secret_key.begin() + classical_part, other_classical.begin());
    std::copy(b.secret_key.begin() + classical_part, b.secret_key.end(),
              other_pqc.begin() + classical_part);
    CHECK(cannot_open(kem, other_classical, sent));
    CHECK(kem.decapsulate(other_pqc, sent.ciphertext) != sent.shared_secret);

    Bytes bad_prefix = sent.ciphertext;
    bad_prefix[0] ^= 0xFF;
    CHECK(throws<std::invalid_argument>([&] { kem.decapsulate(a.secret_key, bad_prefix); }));
}

static void test_hybrid() { check_hybrid(std::make_unique<EcdhP256Kem>()); }
static void test_hybrid_rsa() { check_hybrid(std::make_unique<Rsa3072Kem>()); }

// ------------------------------------------------------------------- C API
static std::string write_policy(const std::string& text) {
    const std::string path = "pq_kem_test_policy.yaml";
    std::ofstream(path) << text;
    return path;
}

static std::string c_api_algorithm() {
    char name[64];
    CHECK(PQ_KEM_algorithm(name, sizeof name) == PQ_KEM_OK);
    return name;
}

static void check_c_api_roundtrip(const std::string& policy, const std::string& algorithm) {
    const std::string path = write_policy(policy);
    CHECK(PQ_KEM_init(path.c_str()) == PQ_KEM_OK);
    std::remove(path.c_str());
    CHECK(c_api_algorithm() == algorithm);
    PQ_KEM_sizes size{};
    CHECK(PQ_KEM_get_sizes(&size) == PQ_KEM_OK);
    Bytes pk(size.public_key), sk(size.secret_key), ct(size.ciphertext);
    Bytes ss1(size.shared_secret), ss2(size.shared_secret);
    std::size_t pk_len = pk.size(), sk_len = sk.size(), ct_len = ct.size();
    std::size_t ss1_len = ss1.size(), ss2_len = ss2.size();
    CHECK(PQ_KEM_generate_keypair(pk.data(), &pk_len, sk.data(), &sk_len) == PQ_KEM_OK);
    CHECK(PQ_KEM_encapsulate(pk.data(), pk_len, ss1.data(), &ss1_len, ct.data(), &ct_len) ==
          PQ_KEM_OK);
    CHECK(PQ_KEM_decapsulate(sk.data(), sk_len, ct.data(), ct_len, ss2.data(), &ss2_len) ==
          PQ_KEM_OK);
    CHECK(ss1 == ss2);
    CHECK(ss1 != Bytes(size.shared_secret));
}

static void test_c_api_roundtrip() {
    check_c_api_roundtrip(rsa_policy("CLASSICAL"), "RSA-3072");
    check_c_api_roundtrip(rsa_policy("PQC_HYBRID"), "hybrid(RSA-3072 + ML-KEM-768)");
    check_c_api_roundtrip(policy_text("CLASSICAL"), "ECDH-P256");
    check_c_api_roundtrip(policy_text("PQC_ONLY"), "ML-KEM-768");
    check_c_api_roundtrip(policy_text("PQC_HYBRID"), "hybrid(ECDH-P256 + ML-KEM-768)");
    char name[5];
    CHECK(PQ_KEM_algorithm(name, sizeof name) == PQ_KEM_ERR_BUFFER);
    PQ_KEM_cleanup();
}

static void test_c_api_errors() {
    std::uint8_t small[64] = {7};
    std::size_t a = sizeof small, b = sizeof small;
    PQ_KEM_cleanup();
    CHECK(PQ_KEM_generate_keypair(small, &a, small, &b) == PQ_KEM_ERR_NOT_INITIALIZED);
    CHECK(PQ_KEM_init(nullptr) == PQ_KEM_ERR_ARGUMENT);

    // Without ML-KEM: refuse when fallback is false, warn when it is true.
    char active[128];
    CHECK(init_simulating_no_pqc(write_policy(policy_text("PQC_HYBRID")).c_str()) ==
          PQ_KEM_ERR_POLICY);
    CHECK(std::string(PQ_KEM_last_error()).find("refusing to start") != std::string::npos);
    CHECK(PQ_KEM_algorithm(active, sizeof(active)) == PQ_KEM_ERR_NOT_INITIALIZED);
    CHECK(init_simulating_no_pqc(
              write_policy(policy_text("PQC_HYBRID", "true", "true")).c_str()) ==
          PQ_KEM_OK_FALLBACK);
    CHECK(PQ_KEM_last_error()[0] != '\0');
    CHECK(PQ_KEM_algorithm(active, sizeof(active)) == PQ_KEM_OK);
    CHECK(std::string(active) == "ECDH-P256");
    CHECK(PQ_KEM_init("/definitely/not/here.yaml") == PQ_KEM_ERR_POLICY);
    CHECK(std::string(PQ_KEM_last_error()).find("cannot read") != std::string::npos);

    CHECK(PQ_KEM_init(write_policy(policy_text("PQC_ONLY")).c_str()) == PQ_KEM_OK);
    // Too small: nothing is written, and the needed sizes come back.
    CHECK(PQ_KEM_generate_keypair(small, &a, small, &b) == PQ_KEM_ERR_BUFFER);
    CHECK(a == 1184 && b == 2400);
    CHECK(small[0] == 7);
    CHECK(PQ_KEM_generate_keypair(nullptr, &a, nullptr, &b) == PQ_KEM_ERR_ARGUMENT);
    CHECK(PQ_KEM_generate_keypair(small, nullptr, small, &b) == PQ_KEM_ERR_ARGUMENT);
    CHECK(PQ_KEM_encapsulate(small, sizeof small, small, &a, small, &b) == PQ_KEM_ERR_ARGUMENT);

    // An invalid key fails, and the outputs are wiped.
    const Bytes bad_pk(1184, 0xFF);
    Bytes ct(1088, 7), ss(32, 7);
    std::size_t ct_len = ct.size(), ss_len = ss.size();
    CHECK(PQ_KEM_encapsulate(bad_pk.data(), bad_pk.size(), ss.data(), &ss_len, ct.data(),
                             &ct_len) == PQ_KEM_ERR_CRYPTO);
    CHECK(ss == Bytes(32) && ct == Bytes(1088));
    CHECK(ss_len == 0 && ct_len == 0);

    // A failed reload must not leave the old policy in force.
    const std::string path = write_policy("crypto_mode: QUANTUM_MAGIC\n");
    CHECK(PQ_KEM_init(path.c_str()) == PQ_KEM_ERR_POLICY);
    std::remove(path.c_str());
    PQ_KEM_sizes size{};
    CHECK(PQ_KEM_get_sizes(&size) == PQ_KEM_ERR_NOT_INITIALIZED);
}

int main() {
    const struct {
        const char* name;
        void (*run)();
    } tests[] = {
        {"parse policy", test_parse_policy},
        {"bad policies throw", test_bad_policies_throw},
        {"policy selects the algorithm", test_policy_selects_the_algorithm},
        {"contradictory policy is refused", test_contradictory_policy_is_refused},
        {"fallback", test_fallback},
        {"ECDH P-256", test_ecdh},
        {"RSA-3072", test_rsa},
        {"RSA-3072 bad public keys", test_rsa_bad_public_keys},
        {"RSA-3072 bad ciphertexts", test_rsa_bad_ciphertexts},
        {"RSA-3072 damaged secret key", test_rsa_damaged_secret_key},
        {"ML-KEM-768", test_mlkem},
        {"hybrid", test_hybrid},
        {"hybrid with RSA-3072", test_hybrid_rsa},
        {"C API round trip", test_c_api_roundtrip},
        {"C API errors", test_c_api_errors},
    };
    int passed = 0, total = 0;
    for (const auto& test : tests) {
        const int before = failures;
        try {
            test.run();
        } catch (const std::exception& e) {
            std::cerr << "FAILED " << test.name << ": unexpected " << e.what() << "\n";
            ++failures;
        }
        const bool ok = failures == before;
        std::cout << (ok ? "ok      " : "FAILED  ") << test.name << "\n";
        if (ok) ++passed;
        ++total;
    }
    std::cout << passed << " of " << total << " shim tests passed\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
