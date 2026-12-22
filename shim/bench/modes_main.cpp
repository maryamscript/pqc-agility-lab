// Times each policy mode THROUGH THE SHIM, the way a program uses it. Every
// call takes keys as bytes, so importing the key is part of the time.
// (bench_main.cpp times OpenSSL alone, with keys already loaded.)
// CLASSICAL and PQC_HYBRID are timed again with RSA-3072 as the classical part.
// Making an RSA key is slow, so that is repeated far fewer times, and its
// median is less steady than the others.
// Prints one JSON object: {mode: {operation: median milliseconds}}.
#include <algorithm>
#include <chrono>
#include <iostream>
#include <vector>

#include "pqc_shim.hpp"

using namespace pqc_shim;

template <typename Work>
static double median_ms(int runs, Work&& work) {
    using Clock = std::chrono::steady_clock;
    for (int i = 0; i < runs / 10; ++i) work();  // warm-up, not counted
    std::vector<double> times;
    for (int i = 0; i < runs; ++i) {
        const auto start = Clock::now();
        work();
        times.push_back(std::chrono::duration<double, std::milli>(Clock::now() - start).count());
    }
    std::sort(times.begin(), times.end());
    return times[times.size() / 2];
}

int main() {
    const std::string rsa = "\nclassical:\n  algorithm: RSA-3072\n";
    const struct {
        const char* name;
        std::string policy;
        int keygen_runs;
        int other_runs;
    } rows[] = {
        {"CLASSICAL", "crypto_mode: CLASSICAL", 2000, 2000},
        {"PQC_ONLY", "crypto_mode: PQC_ONLY", 2000, 2000},
        {"PQC_HYBRID", "crypto_mode: PQC_HYBRID", 2000, 2000},
        {"CLASSICAL (RSA-3072)", "crypto_mode: CLASSICAL" + rsa, 20, 300},
        {"PQC_HYBRID (RSA-3072)", "crypto_mode: PQC_HYBRID" + rsa, 20, 300},
    };
    std::cout << "{";
    const char* separator = "";
    for (const auto& row : rows) {
        const auto kem = select_provider(parse_policy(row.policy)).provider;
        const KeyPair keys = kem->generate_keypair();
        const Encapsulation sent = kem->encapsulate(keys.public_key);
        std::cout << separator << "\"" << row.name << "\": {\"keygen\": "
                  << median_ms(row.keygen_runs, [&] { kem->generate_keypair(); })
                  << ", \"encapsulate\": "
                  << median_ms(row.other_runs, [&] { kem->encapsulate(keys.public_key); })
                  << ", \"decapsulate\": "
                  << median_ms(row.other_runs,
                               [&] { kem->decapsulate(keys.secret_key, sent.ciphertext); })
                  << ", \"bytes_sent\": " << keys.public_key.size() + sent.ciphertext.size() << "}";
        separator = ", ";
    }
    std::cout << "}\n";
}
