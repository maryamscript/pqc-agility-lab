// PQC-Agility-Lab shim: a crypto-agility layer driven by a policy file.
//
// The Python side (backend/) scans code and writes a policy such as
//
//     crypto_mode: PQC_HYBRID      # or CLASSICAL, or PQC_ONLY
//     pqc:
//       algorithm: ML-KEM-768
//     classical:
//       enabled: true
//       fallback: false
//       algorithm: ECDH-P256       # optional; or RSA-3072
//
// This library reads that policy and hands the application a KEM provider,
// so the application never names an algorithm itself.  Changing the policy
// file changes the algorithm; no application code changes.
//
// All cryptography comes from OpenSSL 3.5 or later.  This is still a student
// project: the way it combines algorithms has not been independently reviewed.
//
// C callers and the PQ_KEM_* functions: see pq_kem.h.
#pragma once

#include <openssl/crypto.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace pqc_shim {

// Wipes memory before releasing it, so secrets do not linger on the heap.
template <typename T>
struct CleansingAllocator {
    using value_type = T;
    CleansingAllocator() = default;
    template <typename U>
    CleansingAllocator(const CleansingAllocator<U>&) noexcept {}
    T* allocate(std::size_t n) { return std::allocator<T>().allocate(n); }
    void deallocate(T* p, std::size_t n) noexcept {
        OPENSSL_cleanse(p, n * sizeof(T));
        std::allocator<T>().deallocate(p, n);
    }
};
template <typename T, typename U>
bool operator==(const CleansingAllocator<T>&, const CleansingAllocator<U>&) { return true; }
template <typename T, typename U>
bool operator!=(const CleansingAllocator<T>&, const CleansingAllocator<U>&) { return false; }

using Bytes = std::vector<std::uint8_t>;
using SecretBytes = std::vector<std::uint8_t, CleansingAllocator<std::uint8_t>>;

// ------------------------------------------------------------------ policy
enum class Mode { Classical, PqcHybrid, PqcOnly };

struct Policy {
    Mode mode = Mode::Classical;
    std::string pqc_algorithm = "ML-KEM-768";
    // The classical algorithm: "ECDH-P256" or "RSA-3072".  Used by CLASSICAL,
    // PQC_HYBRID and the fallback.  Neither one is quantum-safe.
    std::string classical_algorithm = "ECDH-P256";
    bool classical_enabled = true;
    // What to do when the post-quantum algorithm is NOT AVAILABLE on this
    // machine: true = use the classical one and say so, false = refuse to
    // start.  It is never used because an operation failed.
    bool fallback = false;
};

class PolicyError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// An OpenSSL call failed (for example, a malformed key).
class CryptoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Parse the small YAML subset written by the backend. Throws PolicyError on
// a missing or unknown crypto_mode, an unknown algorithm, or a bad boolean.
Policy parse_policy(const std::string& yaml_text);

// Read and parse a policy file. Throws PolicyError if it cannot be read.
Policy load_policy(const std::string& path);

std::string to_string(Mode mode);

// --------------------------------------------------------------------- KEM
struct KeyPair {
    Bytes public_key;
    SecretBytes secret_key;
};

struct Encapsulation {
    Bytes ciphertext;
    SecretBytes shared_secret;
};

struct KemSizes {
    std::size_t public_key;
    std::size_t secret_key;
    std::size_t ciphertext;
    std::size_t shared_secret;
};

// Key-encapsulation interface every algorithm implements.
//
// Inputs of the wrong length throw std::invalid_argument.  A ciphertext that
// was tampered with may throw CryptoError OR return a different secret:
// ML-KEM does the latter on purpose (FIPS 203 "implicit rejection"), so the
// application must use the secret with authenticated encryption to notice.
class KemProvider {
public:
    virtual ~KemProvider() = default;
    virtual std::string name() const = 0;
    virtual KemSizes sizes() const = 0;
    virtual KeyPair generate_keypair() = 0;
    virtual Encapsulation encapsulate(const Bytes& public_key) = 0;
    virtual SecretBytes decapsulate(const SecretBytes& secret_key,
                                    const Bytes& ciphertext) = 0;
};

// ECDH on P-256 used as a KEM: the "ciphertext" is a one-time public key.
// The secret is HKDF-SHA256 over the ECDH result, bound to both public keys.
class EcdhP256Kem : public KemProvider {
public:
    std::string name() const override { return "ECDH-P256"; }
    KemSizes sizes() const override { return {65, 32 + 65, 65, 32}; }
    KeyPair generate_keypair() override;
    Encapsulation encapsulate(const Bytes& public_key) override;
    SecretBytes decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) override;
};

// RSA with a 3072-bit key used as a KEM.  NOT quantum-safe.
//
// OpenSSL's RSASVE (NIST SP 800-56B) encrypts a random number as large as the
// key, with no padding.  The secret is HKDF-SHA256 over that number, bound to
// the ciphertext and the public key.  The HKDF step is this project's own, so
// this cannot talk to other RSA-KEM software.
//
// Every number is stored big-endian at a fixed width:
//   public key  n (384 bytes).  The exponent is always 65537, so it is not stored.
//   secret key  n (384), d (384), then p, q, d mod p-1, d mod q-1 and
//               1/q mod p (192 each)
//
// A modulus that is even or not exactly 3072 bits, or a ciphertext c outside
// 1 < c < n-1, throws CryptoError.  So does a damaged secret key, unless the
// spare numbers in it were enough to find the correct secret anyway.
class Rsa3072Kem : public KemProvider {
public:
    std::string name() const override { return "RSA-3072"; }
    KemSizes sizes() const override { return {384, 2 * 384 + 5 * 192, 384, 32}; }
    KeyPair generate_keypair() override;
    Encapsulation encapsulate(const Bytes& public_key) override;
    SecretBytes decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) override;
};

// ML-KEM-768 (NIST FIPS 203), implemented by OpenSSL.
class MlKem768 : public KemProvider {
public:
    std::string name() const override { return "ML-KEM-768"; }
    KemSizes sizes() const override { return {1184, 2400, 1088, 32}; }
    KeyPair generate_keypair() override;
    Encapsulation encapsulate(const Bytes& public_key) override;
    SecretBytes decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) override;

    // False when the installed OpenSSL has no ML-KEM (older than 3.5).
    static bool available();
};

// Runs both KEMs and derives one secret from the two, with the aim that it
// stays safe as long as EITHER algorithm is unbroken.
//
// NOTE: this combination is this project's own construction (HKDF-SHA256 over
// both secrets and both ciphertexts).  It is NOT the X25519MLKEM768 hybrid
// used in TLS and cannot talk to it.  Use the TLS one for network traffic.
class HybridKem : public KemProvider {
public:
    HybridKem(std::unique_ptr<KemProvider> classical, std::unique_ptr<KemProvider> pqc);
    std::string name() const override;
    KemSizes sizes() const override;
    KeyPair generate_keypair() override;
    Encapsulation encapsulate(const Bytes& public_key) override;
    SecretBytes decapsulate(const SecretBytes& secret_key, const Bytes& ciphertext) override;

private:
    SecretBytes combine(const SecretBytes& classical_secret, const SecretBytes& pqc_secret,
                        const Bytes& ciphertext) const;
    std::unique_ptr<KemProvider> classical_;
    std::unique_ptr<KemProvider> pqc_;
};

// --------------------------------------------------------------- selection
struct Selection {
    std::unique_ptr<KemProvider> provider;
    bool fell_back = false;   // true: policy wanted PQC but got classical
    std::string notice;       // non-empty when fell_back; show it to the user
};

// Makes the post-quantum provider, or returns nullptr if it is unavailable.
using PqcFactory = std::function<std::unique_ptr<KemProvider>(const std::string& algorithm)>;
std::unique_ptr<KemProvider> default_pqc_factory(const std::string& algorithm);

// Choose a provider from the policy.  Throws PolicyError when the policy
// contradicts itself, or when PQC is unavailable and fallback is false.
Selection select_provider(const Policy& policy, const PqcFactory& pqc = default_pqc_factory);

// For the demo and tests: PQ_KEM_init as it behaves on a machine without
// ML-KEM.  It can only remove ML-KEM, never add another algorithm.
int init_simulating_no_pqc(const char* config_path);

}  // namespace pqc_shim
