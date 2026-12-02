#include "pqc_shim.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <random>
#include <sstream>

namespace pqc_shim {

namespace {

constexpr std::size_t kKeySize = 32;

// ---------------------------------------------------------------- toy hash
// 64-bit FNV-1a expanded to 32 bytes. NOT a cryptographic hash.
Bytes toy_hash(const Bytes& input, std::uint8_t domain) {
    Bytes out(kKeySize);
    std::uint64_t state = 1469598103934665603ULL ^ domain;
    for (std::size_t block = 0; block < kKeySize / 8; ++block) {
        for (std::uint8_t byte : input) {
            state ^= byte;
            state *= 1099511628211ULL;
        }
        state ^= block + 1;
        state *= 1099511628211ULL;
        for (int i = 0; i < 8; ++i) {
            out[block * 8 + i] = static_cast<std::uint8_t>(state >> (8 * i));
        }
    }
    return out;
}

Bytes random_bytes(std::size_t n) {
    static std::random_device device;
    Bytes out(n);
    for (auto& byte : out) byte = static_cast<std::uint8_t>(device());
    return out;
}

Bytes concat(const Bytes& a, const Bytes& b) {
    Bytes out(a);
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

// Shared by both toy KEMs; `domain` keeps their outputs different.
KeyPair toy_keypair(std::uint8_t domain) {
    KeyPair pair;
    pair.secret_key = random_bytes(kKeySize);
    pair.public_key = toy_hash(pair.secret_key, domain);
    return pair;
}

Encapsulation toy_encapsulate(const Bytes& public_key, std::uint8_t domain) {
    Encapsulation result;
    result.ciphertext = random_bytes(kKeySize);
    result.shared_secret = toy_hash(concat(public_key, result.ciphertext), domain + 100);
    return result;
}

Bytes toy_decapsulate(const Bytes& secret_key, const Bytes& ciphertext, std::uint8_t domain) {
    Bytes public_key = toy_hash(secret_key, domain);
    return toy_hash(concat(public_key, ciphertext), domain + 100);
}

// ---------------------------------------------------------------- parsing
std::string trim(const std::string& s) {
    std::size_t begin = 0, end = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

bool parse_bool(const std::string& value) {
    std::string lower = value;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return lower == "true" || lower == "yes" || lower == "1";
}

Bytes length_prefixed(const Bytes& data) {
    Bytes out;
    std::uint32_t n = static_cast<std::uint32_t>(data.size());
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(n >> (8 * i)));
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

std::uint32_t read_length(const Bytes& data, std::size_t offset) {
    if (offset + 4 > data.size()) throw std::invalid_argument("truncated hybrid blob");
    std::uint32_t n = 0;
    for (int i = 0; i < 4; ++i) n |= static_cast<std::uint32_t>(data[offset + i]) << (8 * i);
    return n;
}

// Split a blob made of two length-prefixed parts.
std::pair<Bytes, Bytes> split_pair(const Bytes& blob) {
    std::uint32_t first = read_length(blob, 0);
    if (4 + first > blob.size()) throw std::invalid_argument("truncated hybrid blob");
    Bytes a(blob.begin() + 4, blob.begin() + 4 + first);
    std::size_t offset = 4 + first;
    std::uint32_t second = read_length(blob, offset);
    if (offset + 4 + second > blob.size()) throw std::invalid_argument("truncated hybrid blob");
    Bytes b(blob.begin() + offset + 4, blob.begin() + offset + 4 + second);
    return {a, b};
}

Bytes join_pair(const Bytes& a, const Bytes& b) {
    return concat(length_prefixed(a), length_prefixed(b));
}

// Combine both shared secrets. Real hybrids use a proper KDF (e.g. HKDF).
Bytes combine_secrets(const Bytes& classical, const Bytes& pqc) {
    return toy_hash(join_pair(classical, pqc), 250);
}

}  // namespace

// ------------------------------------------------------------------ policy
std::string to_string(Mode mode) {
    return mode == Mode::PqcHybrid ? "PQC_HYBRID" : "CLASSICAL";
}

Policy parse_policy(const std::string& yaml_text) {
    Policy policy;
    bool mode_seen = false;
    std::string section;  // current top-level key with nested values

    std::istringstream stream(yaml_text);
    std::string raw;
    while (std::getline(stream, raw)) {
        if (raw.find('#') != std::string::npos) raw = raw.substr(0, raw.find('#'));
        if (trim(raw).empty()) continue;

        bool indented = std::isspace(static_cast<unsigned char>(raw[0]));
        std::size_t colon = raw.find(':');
        if (colon == std::string::npos) continue;

        std::string key = trim(raw.substr(0, colon));
        std::string value = trim(raw.substr(colon + 1));

        if (!indented) {
            section = value.empty() ? key : "";
            if (key == "crypto_mode") {
                if (value == "PQC_HYBRID") policy.mode = Mode::PqcHybrid;
                else if (value == "CLASSICAL") policy.mode = Mode::Classical;
                else throw PolicyError("unknown crypto_mode: " + value);
                mode_seen = true;
            }
        } else if (section == "pqc" && key == "algorithm") {
            policy.pqc_algorithm = value;
        } else if (section == "classical" && key == "enabled") {
            policy.classical_enabled = parse_bool(value);
        } else if (section == "classical" && key == "fallback") {
            policy.fallback = parse_bool(value);
        }
    }

    if (!mode_seen) throw PolicyError("policy has no crypto_mode");
    return policy;
}

Policy load_policy(const std::string& path) {
    std::ifstream file(path);
    if (!file) throw PolicyError("cannot read policy file: " + path);
    std::stringstream buffer;
    buffer << file.rdbuf();
    return parse_policy(buffer.str());
}

// -------------------------------------------------------------- toy KEMs
KeyPair ToyClassicalKem::generate_keypair() { return toy_keypair(1); }
Encapsulation ToyClassicalKem::encapsulate(const Bytes& pk) { return toy_encapsulate(pk, 1); }
Bytes ToyClassicalKem::decapsulate(const Bytes& sk, const Bytes& ct) { return toy_decapsulate(sk, ct, 1); }

KeyPair ToyPqcKem::generate_keypair() { return toy_keypair(2); }
Encapsulation ToyPqcKem::encapsulate(const Bytes& pk) { return toy_encapsulate(pk, 2); }
Bytes ToyPqcKem::decapsulate(const Bytes& sk, const Bytes& ct) { return toy_decapsulate(sk, ct, 2); }

// ---------------------------------------------------------------- hybrid
HybridKem::HybridKem(std::unique_ptr<KemProvider> classical,
                     std::unique_ptr<KemProvider> pqc)
    : classical_(std::move(classical)), pqc_(std::move(pqc)) {}

std::string HybridKem::name() const {
    return "hybrid(" + classical_->name() + " + " + pqc_->name() + ")";
}

KeyPair HybridKem::generate_keypair() {
    KeyPair a = classical_->generate_keypair();
    KeyPair b = pqc_->generate_keypair();
    return {join_pair(a.public_key, b.public_key), join_pair(a.secret_key, b.secret_key)};
}

Encapsulation HybridKem::encapsulate(const Bytes& public_key) {
    auto [classical_pk, pqc_pk] = split_pair(public_key);
    Encapsulation a = classical_->encapsulate(classical_pk);
    Encapsulation b = pqc_->encapsulate(pqc_pk);
    return {join_pair(a.ciphertext, b.ciphertext),
            combine_secrets(a.shared_secret, b.shared_secret)};
}

Bytes HybridKem::decapsulate(const Bytes& secret_key, const Bytes& ciphertext) {
    auto [classical_sk, pqc_sk] = split_pair(secret_key);
    auto [classical_ct, pqc_ct] = split_pair(ciphertext);
    return combine_secrets(classical_->decapsulate(classical_sk, classical_ct),
                           pqc_->decapsulate(pqc_sk, pqc_ct));
}

// --------------------------------------------------------------- factory
std::unique_ptr<KemProvider> make_provider(const Policy& policy) {
    if (policy.mode == Mode::Classical) {
        return std::make_unique<ToyClassicalKem>();
    }
    if (!policy.classical_enabled) {
        throw PolicyError("PQC_HYBRID needs classical.enabled: true");
    }
    return std::make_unique<HybridKem>(
        std::make_unique<ToyClassicalKem>(),
        std::make_unique<ToyPqcKem>(policy.pqc_algorithm));
}

}  // namespace pqc_shim
