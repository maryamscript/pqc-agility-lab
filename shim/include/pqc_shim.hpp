// PQC-Agility-Lab shim: a crypto-agility layer driven by a policy file.
//
// The Python side (backend/) scans code and writes a policy such as
//
//     crypto_mode: PQC_HYBRID
//     pqc:
//       algorithm: ML-KEM-768
//     classical:
//       enabled: true
//       fallback: false
//
// This library reads that policy and hands the application a KEM provider,
// so the application never names an algorithm itself.  Changing the policy
// file changes the algorithm; no application code changes.
//
// !!! WARNING - DEMONSTRATION ONLY !!!
// The providers in this file (ToyClassicalKem, ToyPqcKem) are NOT secure.
// They use a toy hash so the project builds with no dependencies and the
// agility logic (policy -> provider -> hybrid combination) can be tested.
// For real use, implement KemProvider on top of OpenSSL (classical) and
// liboqs (ML-KEM-768); the rest of the shim does not need to change.
#pragma once

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace pqc_shim {

using Bytes = std::vector<std::uint8_t>;

enum class Mode { Classical, PqcHybrid };

struct Policy {
    Mode mode = Mode::Classical;
    std::string pqc_algorithm = "ML-KEM-768";
    bool classical_enabled = true;
    bool fallback = false;
};

class PolicyError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Parse the small YAML subset written by the backend. Throws PolicyError on
// an unknown crypto_mode or when crypto_mode is missing.
Policy parse_policy(const std::string& yaml_text);

// Read and parse a policy file. Throws PolicyError if it cannot be read.
Policy load_policy(const std::string& path);

std::string to_string(Mode mode);

struct KeyPair {
    Bytes public_key;
    Bytes secret_key;
};

struct Encapsulation {
    Bytes ciphertext;
    Bytes shared_secret;
};

// Key-encapsulation interface every algorithm implements.
class KemProvider {
public:
    virtual ~KemProvider() = default;
    virtual std::string name() const = 0;
    virtual KeyPair generate_keypair() = 0;
    virtual Encapsulation encapsulate(const Bytes& public_key) = 0;
    virtual Bytes decapsulate(const Bytes& secret_key, const Bytes& ciphertext) = 0;
};

// Stand-ins for a classical KEM (e.g. ECDH) and ML-KEM-768. NOT SECURE.
class ToyClassicalKem : public KemProvider {
public:
    std::string name() const override { return "toy-classical"; }
    KeyPair generate_keypair() override;
    Encapsulation encapsulate(const Bytes& public_key) override;
    Bytes decapsulate(const Bytes& secret_key, const Bytes& ciphertext) override;
};

class ToyPqcKem : public KemProvider {
public:
    explicit ToyPqcKem(std::string algorithm = "ML-KEM-768")
        : algorithm_(std::move(algorithm)) {}
    std::string name() const override { return "toy-" + algorithm_; }
    KeyPair generate_keypair() override;
    Encapsulation encapsulate(const Bytes& public_key) override;
    Bytes decapsulate(const Bytes& secret_key, const Bytes& ciphertext) override;

private:
    std::string algorithm_;
};

// Runs both KEMs and combines the two shared secrets, so the result stays
// safe as long as EITHER algorithm is unbroken.
class HybridKem : public KemProvider {
public:
    HybridKem(std::unique_ptr<KemProvider> classical,
              std::unique_ptr<KemProvider> pqc);
    std::string name() const override;
    KeyPair generate_keypair() override;
    Encapsulation encapsulate(const Bytes& public_key) override;
    Bytes decapsulate(const Bytes& secret_key, const Bytes& ciphertext) override;

private:
    std::unique_ptr<KemProvider> classical_;
    std::unique_ptr<KemProvider> pqc_;
};

// Choose a provider from the policy: Classical -> classical KEM,
// PqcHybrid -> hybrid KEM. Throws PolicyError if the policy disables the
// classical algorithm in hybrid mode (a hybrid needs both halves).
std::unique_ptr<KemProvider> make_provider(const Policy& policy);

}  // namespace pqc_shim
