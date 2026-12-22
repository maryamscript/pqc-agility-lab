// Times each policy mode THROUGH THE SHIM, the way a program uses it. Every
// call takes keys as bytes, so importing the key is part of the time.
// (bench_main.cpp times OpenSSL alone, with keys already loaded.)
// Prints one JSON object: {mode: {operation: median milliseconds}}.
#include <algorithm>
#include <chrono>
#include <iostream>
#include <vector>

#include "pqc_shim.hpp"

using namespace pqc_shim;

template <typename Work>
static double median_ms(Work&& work) {
    using Clock = std::chrono::steady_clock;
    const int runs = 2000;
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
    std::cout << "{";
    const char* separator = "";
    for (const char* mode : {"CLASSICAL", "PQC_ONLY", "PQC_HYBRID"}) {
        const auto kem = select_provider(parse_policy(std::string("crypto_mode: ") + mode)).provider;
        const KeyPair keys = kem->generate_keypair();
        const Encapsulation sent = kem->encapsulate(keys.public_key);
        std::cout << separator << "\"" << mode << "\": {\"keygen\": "
                  << median_ms([&] { kem->generate_keypair(); })
                  << ", \"encapsulate\": " << median_ms([&] { kem->encapsulate(keys.public_key); })
                  << ", \"decapsulate\": "
                  << median_ms([&] { kem->decapsulate(keys.secret_key, sent.ciphertext); })
                  << ", \"bytes_sent\": " << keys.public_key.size() + sent.ciphertext.size() << "}";
        separator = ", ";
    }
    std::cout << "}\n";
}
