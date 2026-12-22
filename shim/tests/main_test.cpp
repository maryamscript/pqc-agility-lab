// Tests with no framework: build with CMake and run `ctest`.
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
                               const std::string& fallback = "false") {
    return "version: 1\ncrypto_mode: " + mode + "\npqc:\n  algorithm: ML-KEM-768\nclassical:\n"
           "  enabled: " + enabled + "\n  fallback: " + fallback + "\n"
           "policy:\n  RSA:\n    action: review_and_migrate\n    key_establishment: ML-KEM-768\n";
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
                                   "  enabled: true\n    fallback: true\n"}) {
        CHECK(throws<PolicyError>(
            [&] { parse_policy("crypto_mode: PQC_HYBRID\nclassical:\n" + body); }));
    }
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
        CHECK(!s.notice.empty());
        CHECK(s.provider->name() == "ECDH-P256");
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
    CHECK(kem.decapsulate(other.secret_key, sent.ciphertext) != sent.shared_secret);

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

static void test_mlkem() {
    MlKem768 kem;
    check_provider(kem);
    // FIPS 203: a public key holding numbers above the modulus is invalid.
    CHECK(throws<CryptoError>([&] { kem.encapsulate(Bytes(1184, 0xFF)); }));
}

static void test_hybrid() {
    HybridKem kem(std::make_unique<EcdhP256Kem>(), std::make_unique<MlKem768>());
    check_provider(kem);
    CHECK(kem.sizes().public_key == 8 + 65 + 1184);
    CHECK(kem.sizes().ciphertext == 8 + 65 + 1088);

    // The secret must depend on BOTH halves: swap in another key's classical
    // half, then its post-quantum half, and the result must change each time.
    const KeyPair a = kem.generate_keypair(), b = kem.generate_keypair();
    const Encapsulation sent = kem.encapsulate(a.public_key);
    const std::ptrdiff_t classical_part = 4 + 97;
    SecretBytes other_classical = a.secret_key, other_pqc = a.secret_key;
    std::copy(b.secret_key.begin(), b.secret_key.begin() + classical_part, other_classical.begin());
    std::copy(b.secret_key.begin() + classical_part, b.secret_key.end(),
              other_pqc.begin() + classical_part);
    CHECK(kem.decapsulate(other_classical, sent.ciphertext) != sent.shared_secret);
    CHECK(kem.decapsulate(other_pqc, sent.ciphertext) != sent.shared_secret);

    Bytes bad_prefix = sent.ciphertext;
    bad_prefix[0] ^= 0xFF;
    CHECK(throws<std::invalid_argument>([&] { kem.decapsulate(a.secret_key, bad_prefix); }));
}

// ------------------------------------------------------------------- C API
static std::string write_policy(const std::string& text) {
    const std::string path = "pq_kem_test_policy.yaml";
    std::ofstream(path) << text;
    return path;
}

static void test_c_api_roundtrip() {
    for (const char* mode : {"CLASSICAL", "PQC_ONLY", "PQC_HYBRID"}) {
        const std::string path = write_policy(policy_text(mode));
        CHECK(PQ_KEM_init(path.c_str()) == PQ_KEM_OK);
        std::remove(path.c_str());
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
    char name[64];
    CHECK(PQ_KEM_algorithm(name, sizeof name) == PQ_KEM_OK);
    CHECK(std::string(name) == "hybrid(ECDH-P256 + ML-KEM-768)");
    CHECK(PQ_KEM_algorithm(name, 5) == PQ_KEM_ERR_BUFFER);
    PQ_KEM_cleanup();
}

static void test_c_api_errors() {
    std::uint8_t small[64] = {7};
    std::size_t a = sizeof small, b = sizeof small;
    PQ_KEM_cleanup();
    CHECK(PQ_KEM_generate_keypair(small, &a, small, &b) == PQ_KEM_ERR_NOT_INITIALIZED);
    CHECK(PQ_KEM_init(nullptr) == PQ_KEM_ERR_ARGUMENT);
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
        {"ML-KEM-768", test_mlkem},
        {"hybrid", test_hybrid},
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
