// Demo: Alice sends Bob an encrypted message.  The policy file decides which
// key exchange protects it; the sending and receiving code names no algorithm.
//
// Usage: pqc_shim_demo [--simulate-no-pqc] <policy.yaml> [message]
//
// --simulate-no-pqc pretends this machine has no ML-KEM, to show what
// classical.fallback does.
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <iomanip>
#include <iostream>
#include <sstream>

#include "pqc_shim.hpp"

using namespace pqc_shim;

namespace {

struct FreeCipherCtx {
    void operator()(EVP_CIPHER_CTX* ctx) const { EVP_CIPHER_CTX_free(ctx); }
};
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, FreeCipherCtx>;

struct Sealed {
    Bytes nonce = Bytes(12);
    Bytes tag = Bytes(16);
    Bytes text;
};

void check(int result, const char* what) {
    if (result != 1) throw CryptoError(std::string(what) + " failed");
}

// AES-256-GCM: hides the message and detects any change to it.
Sealed encrypt(const SecretBytes& key, const std::string& message) {
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) throw CryptoError("EVP_CIPHER_CTX_new failed");
    Sealed out;
    out.text.resize(message.size());
    unsigned char rest[16];
    int n = 0;
    check(RAND_bytes(out.nonce.data(), static_cast<int>(out.nonce.size())), "RAND_bytes");
    check(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(), out.nonce.data()),
          "AES-GCM setup");
    check(EVP_EncryptUpdate(ctx.get(), out.text.data(), &n,
                            reinterpret_cast<const unsigned char*>(message.data()),
                            static_cast<int>(message.size())),
          "AES-GCM encryption");
    check(EVP_EncryptFinal_ex(ctx.get(), rest, &n), "AES-GCM encryption");
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.tag.data()), "AES-GCM tag");
    return out;
}

// Returns false if the key is wrong or the message was changed.
bool decrypt(const SecretBytes& key, Sealed sealed, std::string& message) {
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) throw CryptoError("EVP_CIPHER_CTX_new failed");
    Bytes plain(sealed.text.size());
    unsigned char rest[16];
    int n = 0;
    check(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, key.data(),
                             sealed.nonce.data()),
          "AES-GCM setup");
    check(EVP_DecryptUpdate(ctx.get(), plain.data(), &n, sealed.text.data(),
                            static_cast<int>(sealed.text.size())),
          "AES-GCM decryption");
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, sealed.tag.data()),
          "AES-GCM tag");
    if (EVP_DecryptFinal_ex(ctx.get(), rest, &n) != 1) return false;
    message.assign(plain.begin(), plain.end());
    return true;
}

std::string hex_start(const Bytes& data) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < data.size() && i < 16; ++i) {
        out << std::setw(2) << static_cast<int>(data[i]);
    }
    if (data.size() > 16) out << "...";
    return out.str();
}

int run(const Policy& policy, const PqcFactory& factory, const std::string& message) {
    const Selection chosen = select_provider(policy, factory);
    KemProvider& kem = *chosen.provider;
    std::cout << "Policy mode : " << to_string(policy.mode) << "\n"
              << "Provider    : " << kem.name() << "\n";
    if (chosen.fell_back) std::cout << "WARNING     : FALLBACK - " << chosen.notice << "\n";

    // Bob makes a key pair and gives Alice the public half.
    const KeyPair bob = kem.generate_keypair();
    // Alice makes a shared secret for Bob and encrypts her message with it.
    const Encapsulation alice = kem.encapsulate(bob.public_key);
    const Sealed sealed = encrypt(alice.shared_secret, message);
    // Bob recovers the same secret and decrypts.
    const SecretBytes bob_secret = kem.decapsulate(bob.secret_key, alice.ciphertext);
    std::string received;
    const bool opened = decrypt(bob_secret, sealed, received);
    const bool match = alice.shared_secret == bob_secret;

    std::cout << "Public key  : " << bob.public_key.size() << " bytes\n"
              << "Ciphertext  : " << alice.ciphertext.size() << " bytes\n"
              << "Shared secrets match: " << (match ? "yes" : "NO") << "\n"
              << "On the wire : " << hex_start(sealed.text) << "\n"
              << "Bob reads   : " << (opened ? received : "DECRYPTION FAILED") << "\n";
    return match && opened && received == message ? 0 : 2;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + (argc > 0 ? 1 : 0), argv + argc);
    PqcFactory factory = default_pqc_factory;
    if (!args.empty() && args[0] == "--simulate-no-pqc") {
        factory = [](const std::string&) { return std::unique_ptr<KemProvider>(); };
        args.erase(args.begin());
        std::cout << "(simulating a machine without ML-KEM)\n";
    }
    if (args.empty() || args.size() > 2) {
        std::cerr << "Usage: pqc_shim_demo [--simulate-no-pqc] <policy.yaml> [message]\n";
        return 1;
    }
    try {
        return run(load_policy(args[0]), factory,
                   args.size() == 2 ? args[1] : "Meet at the port at 9");
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << "\n";
        return 1;
    }
}
