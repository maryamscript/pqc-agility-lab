// Demo: load a policy file, build the provider it selects, and run one
// key exchange.  Usage: pqc_shim_demo ../generated/config.yaml
#include <iostream>

#include "pqc_shim.hpp"

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: pqc_shim_demo <policy.yaml>\n";
        return 1;
    }

    try {
        auto policy = pqc_shim::load_policy(argv[1]);
        auto kem = pqc_shim::make_provider(policy);

        std::cout << "Policy mode : " << pqc_shim::to_string(policy.mode) << "\n"
                  << "Provider    : " << kem->name() << "\n";

        auto keys = kem->generate_keypair();
        auto sent = kem->encapsulate(keys.public_key);
        auto received = kem->decapsulate(keys.secret_key, sent.ciphertext);

        std::cout << "Shared secrets match: "
                  << (sent.shared_secret == received ? "yes" : "NO") << "\n"
                  << "(toy providers: demonstration only, not secure)\n";
        return sent.shared_secret == received ? 0 : 2;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << "\n";
        return 1;
    }
}
