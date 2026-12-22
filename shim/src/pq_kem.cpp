// C interface over the C++ provider. No exception may cross this boundary.
#include "pq_kem.h"

#include <cstring>
#include <memory>
#include <mutex>

#include "pqc_shim.hpp"

using namespace pqc_shim;

namespace {

std::mutex g_mutex;
std::shared_ptr<KemProvider> g_provider;
thread_local std::string g_last_error;

// Out of memory while saving the message: the code still tells the caller.
int error(int code, const char* message) {
    try {
        g_last_error = message;
    } catch (...) {
        g_last_error.clear();
    }
    return code;
}

// Providers keep no state between calls, so threads can share one. The copy
// keeps it alive if another thread reloads the policy meanwhile.
std::shared_ptr<KemProvider> current() {
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_provider;
}

struct Output {
    std::uint8_t* data;
    std::size_t* length;
    std::size_t needed;
};

// Check every output buffer BEFORE doing any work or writing any data.
int prepare(const Output* outputs, std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) {
        if (!outputs[i].length) return error(PQ_KEM_ERR_ARGUMENT, "a length pointer is NULL");
    }
    bool too_small = false;
    for (std::size_t i = 0; i < count; ++i) {
        if (*outputs[i].length < outputs[i].needed) too_small = true;
        *outputs[i].length = outputs[i].needed;
    }
    if (too_small) return error(PQ_KEM_ERR_BUFFER, "an output buffer is too small");
    for (std::size_t i = 0; i < count; ++i) {
        if (!outputs[i].data) return error(PQ_KEM_ERR_ARGUMENT, "an output buffer is NULL");
    }
    return PQ_KEM_OK;
}

template <typename Work>
int guarded(const Output* outputs, std::size_t count, Work&& work) {
    const int ready = prepare(outputs, count);
    if (ready != PQ_KEM_OK) return ready;
    int code = PQ_KEM_ERR_CRYPTO;
    try {
        work();
        return PQ_KEM_OK;
    } catch (const std::invalid_argument& e) {
        code = error(PQ_KEM_ERR_ARGUMENT, e.what());
    } catch (const std::exception& e) {
        code = error(PQ_KEM_ERR_CRYPTO, e.what());
    } catch (...) {
        code = error(PQ_KEM_ERR_CRYPTO, "unknown error");
    }
    for (std::size_t i = 0; i < count; ++i) {
        OPENSSL_cleanse(outputs[i].data, outputs[i].needed);
        *outputs[i].length = 0;
    }
    return code;
}

template <typename Buffer>
void copy_out(const Buffer& from, std::uint8_t* to) {
    std::memcpy(to, from.data(), from.size());
}

// The one place that loads a policy and picks the provider.
int start(const char* config_path, const PqcFactory& factory) {
    g_last_error.clear();
    std::lock_guard<std::mutex> lock(g_mutex);
    g_provider.reset();  // a failed reload must not leave the old policy active
    if (!config_path) return error(PQ_KEM_ERR_ARGUMENT, "config_path is NULL");
    try {
        Selection chosen = select_provider(load_policy(config_path), factory);
        g_provider = std::move(chosen.provider);
        return chosen.fell_back ? error(PQ_KEM_OK_FALLBACK, chosen.notice.c_str()) : PQ_KEM_OK;
    } catch (const PolicyError& e) {
        return error(PQ_KEM_ERR_POLICY, e.what());
    } catch (const std::exception& e) {
        return error(PQ_KEM_ERR_CRYPTO, e.what());
    } catch (...) {
        return error(PQ_KEM_ERR_CRYPTO, "unknown error");
    }
}

}  // namespace

int pqc_shim::init_simulating_no_pqc(const char* config_path) {
    return start(config_path, [](const std::string&) { return std::unique_ptr<KemProvider>(); });
}

extern "C" {

int PQ_KEM_init(const char* config_path) { return start(config_path, default_pqc_factory); }

int PQ_KEM_generate_keypair(uint8_t* pk, size_t* pk_len, uint8_t* sk, size_t* sk_len) {
    g_last_error.clear();
    const auto kem = current();
    if (!kem) return error(PQ_KEM_ERR_NOT_INITIALIZED, "call PQ_KEM_init first");
    const KemSizes size = kem->sizes();
    const Output outputs[] = {{pk, pk_len, size.public_key}, {sk, sk_len, size.secret_key}};
    return guarded(outputs, 2, [&] {
        const KeyPair pair = kem->generate_keypair();
        copy_out(pair.public_key, pk);
        copy_out(pair.secret_key, sk);
    });
}

int PQ_KEM_encapsulate(const uint8_t* pk, size_t pk_len, uint8_t* ss, size_t* ss_len,
                       uint8_t* ct, size_t* ct_len) {
    g_last_error.clear();
    const auto kem = current();
    if (!kem) return error(PQ_KEM_ERR_NOT_INITIALIZED, "call PQ_KEM_init first");
    if (!pk) return error(PQ_KEM_ERR_ARGUMENT, "pk is NULL");
    const KemSizes size = kem->sizes();
    if (pk_len != size.public_key) return error(PQ_KEM_ERR_ARGUMENT, "pk has the wrong length");
    const Output outputs[] = {{ss, ss_len, size.shared_secret}, {ct, ct_len, size.ciphertext}};
    return guarded(outputs, 2, [&] {
        const Encapsulation sent = kem->encapsulate(Bytes(pk, pk + pk_len));
        copy_out(sent.shared_secret, ss);
        copy_out(sent.ciphertext, ct);
    });
}

int PQ_KEM_decapsulate(const uint8_t* sk, size_t sk_len, const uint8_t* ct, size_t ct_len,
                       uint8_t* ss, size_t* ss_len) {
    g_last_error.clear();
    const auto kem = current();
    if (!kem) return error(PQ_KEM_ERR_NOT_INITIALIZED, "call PQ_KEM_init first");
    if (!sk || !ct) return error(PQ_KEM_ERR_ARGUMENT, "sk or ct is NULL");
    const KemSizes size = kem->sizes();
    if (sk_len != size.secret_key) return error(PQ_KEM_ERR_ARGUMENT, "sk has the wrong length");
    if (ct_len != size.ciphertext) return error(PQ_KEM_ERR_ARGUMENT, "ct has the wrong length");
    const Output outputs[] = {{ss, ss_len, size.shared_secret}};
    return guarded(outputs, 1, [&] {
        copy_out(kem->decapsulate(SecretBytes(sk, sk + sk_len), Bytes(ct, ct + ct_len)), ss);
    });
}

int PQ_KEM_get_sizes(PQ_KEM_sizes* sizes) {
    g_last_error.clear();
    const auto kem = current();
    if (!kem) return error(PQ_KEM_ERR_NOT_INITIALIZED, "call PQ_KEM_init first");
    if (!sizes) return error(PQ_KEM_ERR_ARGUMENT, "sizes is NULL");
    const KemSizes size = kem->sizes();
    *sizes = {size.public_key, size.secret_key, size.ciphertext, size.shared_secret};
    return PQ_KEM_OK;
}

int PQ_KEM_algorithm(char* name, size_t capacity) {
    g_last_error.clear();
    const auto kem = current();
    if (!kem) return error(PQ_KEM_ERR_NOT_INITIALIZED, "call PQ_KEM_init first");
    if (!name) return error(PQ_KEM_ERR_ARGUMENT, "name is NULL");
    try {
        const std::string text = kem->name();
        if (capacity <= text.size()) return error(PQ_KEM_ERR_BUFFER, "name buffer is too small");
        std::memcpy(name, text.c_str(), text.size() + 1);
        return PQ_KEM_OK;
    } catch (...) {
        return error(PQ_KEM_ERR_CRYPTO, "out of memory");
    }
}

const char* PQ_KEM_last_error(void) { return g_last_error.c_str(); }

void PQ_KEM_cleanup(void) {
    g_last_error.clear();
    std::lock_guard<std::mutex> lock(g_mutex);
    g_provider.reset();
}

}  // extern "C"
