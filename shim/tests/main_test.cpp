// Dependency-free tests: build with CMake and run `ctest`.
#include <cstdlib>
#include <iostream>
#include <string>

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

template <typename F>
static bool throws_policy_error(F&& f) {
    try { f(); } catch (const PolicyError&) { return true; }
    return false;
}

static const char* kHybridYaml =
    "version: 1\n"
    "crypto_mode: PQC_HYBRID\n"
    "pqc:\n"
    "  algorithm: ML-KEM-768\n"
    "classical:\n"
    "  enabled: true\n"
    "  fallback: false\n"
    "policy:\n"
    "  RSA:\n"
    "    action: review_and_migrate\n";

static void test_parse_hybrid_policy() {
    Policy p = parse_policy(kHybridYaml);
    CHECK(p.mode == Mode::PqcHybrid);
    CHECK(p.pqc_algorithm == "ML-KEM-768");
    CHECK(p.classical_enabled);
    CHECK(!p.fallback);
}

static void test_parse_classical_policy_and_comments() {
    Policy p = parse_policy("crypto_mode: CLASSICAL  # no PQC needed\n");
    CHECK(p.mode == Mode::Classical);
}

static void test_bad_policies_throw() {
    CHECK(throws_policy_error([] { parse_policy("version: 1\n"); }));
    CHECK(throws_policy_error([] { parse_policy("crypto_mode: QUANTUM_MAGIC\n"); }));
    CHECK(throws_policy_error([] { load_policy("/definitely/not/here.yaml"); }));
}

static void test_provider_selection() {
    CHECK(make_provider(parse_policy("crypto_mode: CLASSICAL\n"))->name() == "toy-classical");
    auto hybrid = make_provider(parse_policy(kHybridYaml));
    CHECK(hybrid->name() == "hybrid(toy-classical + toy-ML-KEM-768)");
}

static void test_hybrid_needs_classical_half() {
    Policy p = parse_policy(kHybridYaml);
    p.classical_enabled = false;
    CHECK(throws_policy_error([&] { make_provider(p); }));
}

static void roundtrip(KemProvider& kem) {
    KeyPair keys = kem.generate_keypair();
    Encapsulation sent = kem.encapsulate(keys.public_key);
    Bytes received = kem.decapsulate(keys.secret_key, sent.ciphertext);
    CHECK(!sent.shared_secret.empty());
    CHECK(sent.shared_secret == received);
}

static void test_roundtrips() {
    ToyClassicalKem classical;
    ToyPqcKem pqc;
    HybridKem hybrid(std::make_unique<ToyClassicalKem>(), std::make_unique<ToyPqcKem>());
    roundtrip(classical);
    roundtrip(pqc);
    roundtrip(hybrid);
}

static void test_wrong_secret_key_gives_different_secret() {
    ToyClassicalKem kem;
    KeyPair a = kem.generate_keypair();
    KeyPair b = kem.generate_keypair();
    Encapsulation sent = kem.encapsulate(a.public_key);
    CHECK(kem.decapsulate(b.secret_key, sent.ciphertext) != sent.shared_secret);
}

static void test_hybrid_sizes() {
    HybridKem hybrid(std::make_unique<ToyClassicalKem>(), std::make_unique<ToyPqcKem>());
    KeyPair keys = hybrid.generate_keypair();
    Encapsulation sent = hybrid.encapsulate(keys.public_key);
    CHECK(sent.shared_secret.size() == 32);
    // Hybrid keys are two keys glued together, so they are larger than one.
    CHECK(keys.public_key.size() > 32);
}

static void test_truncated_hybrid_input_is_rejected() {
    HybridKem hybrid(std::make_unique<ToyClassicalKem>(), std::make_unique<ToyPqcKem>());
    bool rejected = false;
    try { hybrid.encapsulate(Bytes{1, 2, 3}); } catch (const std::invalid_argument&) { rejected = true; }
    CHECK(rejected);
}

int main() {
    test_parse_hybrid_policy();
    test_parse_classical_policy_and_comments();
    test_bad_policies_throw();
    test_provider_selection();
    test_hybrid_needs_classical_half();
    test_roundtrips();
    test_wrong_secret_key_gives_different_secret();
    test_hybrid_sizes();
    test_truncated_hybrid_input_is_rejected();

    if (failures == 0) {
        std::cout << "All shim tests passed\n";
        return EXIT_SUCCESS;
    }
    std::cerr << failures << " check(s) failed\n";
    return EXIT_FAILURE;
}
