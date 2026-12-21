// Benchmark for the slide table: ML-KEM-768 vs ECDH-P256 vs RSA-3072.
//
// Usage: pqc_bench [--quick] > results.json      (progress goes to stderr)
//
// Each algorithm is measured as a way to agree on a 32-byte secret:
//
//               keygen        encapsulate                      decapsulate
//   ML-KEM-768  new key pair  encapsulate                      decapsulate
//   ECDH-P256   new key pair  new one-time key pair + ECDH     ECDH
//   RSA-3072    new key pair  RSA-OAEP encrypt random secret   RSA-OAEP decrypt
//
// OpenSSL is called directly, so these are algorithm costs, not shim costs.
// Keys are already loaded; importing them is not timed.  Medians are given
// because one slow run (another program, an interrupt) distorts an average.
//
// Memory is measured in a separate process per algorithm: a process's peak
// never goes down, so sharing one would blame each algorithm for the last.
//
// Anything that cannot be measured is null with a reason, never estimated.
#include <linux/perf_event.h>
#include <malloc.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__x86_64__)
#include <x86intrin.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

template <typename T, void (*Free)(T*)>
struct Deleter {
    void operator()(T* p) const { Free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY, EVP_PKEY_free>>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, Deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>>;

void require(bool ok, const char* what) {
    if (!ok) {
        ERR_print_errors_fp(stderr);
        throw std::runtime_error(std::string(what) + " failed");
    }
}

PkeyCtx context_for(EVP_PKEY* key) {
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
    require(ctx != nullptr, "EVP_PKEY_CTX_new_from_pkey");
    return ctx;
}

// -------------------------------------------------------------- algorithms
struct Sent {
    Bytes ciphertext;
    Bytes secret;
};

struct Algorithm {
    std::string name;
    std::function<Pkey()> keygen;
    std::function<Sent(EVP_PKEY*)> encapsulate;
    std::function<Bytes(EVP_PKEY*, const Bytes&)> decapsulate;
    std::function<Bytes(EVP_PKEY*)> public_key;
    std::string public_key_format;
    int keygen_runs;
};

Pkey p256_key() {
    Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    require(key != nullptr, "P-256 keygen");
    return key;
}

Bytes p256_point(EVP_PKEY* key) {
    Bytes out(65);
    std::size_t size = 0;
    require(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, out.data(),
                                            out.size(), &size) == 1, "P-256 public key");
    out.resize(size);
    return out;
}

Bytes p256_ecdh(EVP_PKEY* own, EVP_PKEY* peer) {
    PkeyCtx ctx = context_for(own);
    Bytes out(32);
    std::size_t size = out.size();
    require(EVP_PKEY_derive_init(ctx.get()) == 1 &&
                EVP_PKEY_derive_set_peer(ctx.get(), peer) == 1 &&
                EVP_PKEY_derive(ctx.get(), out.data(), &size) == 1, "ECDH");
    return out;
}

// The recipient sees only the bytes of the one-time public key.
Pkey p256_from_point(const Bytes& point) {
    char group[] = "P-256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                          const_cast<unsigned char*>(point.data()), point.size()),
        OSSL_PARAM_construct_end()};
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* raw = nullptr;
    require(ctx && EVP_PKEY_fromdata_init(ctx.get()) == 1 &&
                EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) == 1,
            "P-256 import");
    return Pkey(raw);
}

void use_oaep_sha256(EVP_PKEY_CTX* ctx) {
    require(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
                EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) == 1, "OAEP setup");
}

std::vector<Algorithm> algorithms() {
    std::vector<Algorithm> all;

    all.push_back({"ML-KEM-768",
        [] {
            Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768"));
            require(key != nullptr, "ML-KEM keygen");
            return key;
        },
        [](EVP_PKEY* key) {
            PkeyCtx ctx = context_for(key);
            Sent out{Bytes(1088), Bytes(32)};
            std::size_t ct = out.ciphertext.size(), ss = out.secret.size();
            require(EVP_PKEY_encapsulate_init(ctx.get(), nullptr) == 1 &&
                        EVP_PKEY_encapsulate(ctx.get(), out.ciphertext.data(), &ct,
                                             out.secret.data(), &ss) == 1, "ML-KEM encapsulate");
            out.ciphertext.resize(ct);
            return out;
        },
        [](EVP_PKEY* key, const Bytes& ct) {
            PkeyCtx ctx = context_for(key);
            Bytes out(32);
            std::size_t size = out.size();
            require(EVP_PKEY_decapsulate_init(ctx.get(), nullptr) == 1 &&
                        EVP_PKEY_decapsulate(ctx.get(), out.data(), &size, ct.data(),
                                             ct.size()) == 1, "ML-KEM decapsulate");
            return out;
        },
        [](EVP_PKEY* key) {
            std::size_t size = 0;
            require(EVP_PKEY_get_raw_public_key(key, nullptr, &size) == 1, "ML-KEM key size");
            Bytes out(size);
            require(EVP_PKEY_get_raw_public_key(key, out.data(), &size) == 1, "ML-KEM key");
            return out;
        },
        "FIPS 203 raw encoding", 2000});

    all.push_back({"ECDH-P256", p256_key,
        [](EVP_PKEY* recipient) {
            const Pkey one_time = p256_key();
            return Sent{p256_point(one_time.get()), p256_ecdh(one_time.get(), recipient)};
        },
        [](EVP_PKEY* key, const Bytes& ct) {
            return p256_ecdh(key, p256_from_point(ct).get());
        },
        p256_point, "uncompressed point", 2000});

    all.push_back({"RSA-3072",
        [] {
            Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(3072)));
            require(key != nullptr, "RSA keygen");
            return key;
        },
        [](EVP_PKEY* key) {
            PkeyCtx ctx = context_for(key);
            Sent out{Bytes(384), Bytes(32)};
            std::size_t size = out.ciphertext.size();
            require(RAND_bytes(out.secret.data(), 32) == 1, "RAND_bytes");
            require(EVP_PKEY_encrypt_init(ctx.get()) == 1, "RSA encrypt init");
            use_oaep_sha256(ctx.get());
            require(EVP_PKEY_encrypt(ctx.get(), out.ciphertext.data(), &size, out.secret.data(),
                                     out.secret.size()) == 1, "RSA encrypt");
            out.ciphertext.resize(size);
            return out;
        },
        [](EVP_PKEY* key, const Bytes& ct) {
            PkeyCtx ctx = context_for(key);
            Bytes out(384);
            std::size_t size = out.size();
            require(EVP_PKEY_decrypt_init(ctx.get()) == 1, "RSA decrypt init");
            use_oaep_sha256(ctx.get());
            require(EVP_PKEY_decrypt(ctx.get(), out.data(), &size, ct.data(), ct.size()) == 1,
                    "RSA decrypt");
            out.resize(size);
            return out;
        },
        [](EVP_PKEY* key) {
            unsigned char* der = nullptr;
            const int size = i2d_PublicKey(key, &der);
            require(size > 0, "RSA public key");
            Bytes out(der, der + size);
            OPENSSL_free(der);
            return out;
        },
        "PKCS#1 DER", 50});

    return all;
}

// ------------------------------------------------------------ CPU counters
class CycleCounter {
public:
    CycleCounter() {
        perf_event_attr attr{};
        attr.type = PERF_TYPE_HARDWARE;
        attr.size = sizeof attr;
        attr.config = PERF_COUNT_HW_CPU_CYCLES;
        attr.exclude_kernel = 1;
        attr.exclude_hv = 1;
        fd_ = static_cast<int>(syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0));
        std::uint64_t probe = 0;
        // Some virtual machines open the counter but never advance it.
        if (fd_ >= 0 && (::read(fd_, &probe, sizeof probe) != sizeof probe || probe == 0)) {
            ::close(fd_);
            fd_ = -1;
        }
    }
    ~CycleCounter() {
        if (fd_ >= 0) ::close(fd_);
    }
    CycleCounter(const CycleCounter&) = delete;
    CycleCounter& operator=(const CycleCounter&) = delete;

    std::string kind() const {
        if (fd_ >= 0) return "cpu_cycles";
#if defined(__x86_64__)
        return "reference_cycles";
#else
        return "";
#endif
    }
    std::string note() const {
        if (fd_ >= 0) return "real CPU cycles from the hardware counter, user mode";
#if defined(__x86_64__)
        return "timestamp-counter ticks: they pass at a fixed rate, so they are elapsed time in "
               "another unit, NOT true CPU cycles; the hardware counter is unavailable here";
#else
        return "no cycle counter is available on this machine";
#endif
    }
    std::uint64_t now() const {
        if (fd_ >= 0) {
            std::uint64_t value = 0;
            require(::read(fd_, &value, sizeof value) == sizeof value, "reading the cycle counter");
            return value;
        }
#if defined(__x86_64__)
        unsigned aux = 0;
        return __rdtscp(&aux);
#else
        return 0;
#endif
    }

private:
    int fd_ = -1;
};

struct Timing {
    double median_ms, p10_ms, p90_ms, median_cycles;
    int runs;
};

template <typename T>
double percentile(std::vector<T> values, double fraction) {
    std::sort(values.begin(), values.end());
    const double at = fraction * static_cast<double>(values.size() - 1);
    const auto low = static_cast<std::size_t>(at);
    const std::size_t high = std::min(low + 1, values.size() - 1);
    const double part = at - static_cast<double>(low);
    return static_cast<double>(values[low]) * (1 - part) + static_cast<double>(values[high]) * part;
}

template <typename Work>
Timing measure(const CycleCounter& counter, int runs, Work&& work) {
    using Clock = std::chrono::steady_clock;
    for (int i = 0; i < std::max(2, runs / 10); ++i) work();  // warm-up, not counted
    std::vector<double> ms;
    std::vector<std::uint64_t> cycles;
    ms.reserve(static_cast<std::size_t>(runs));
    cycles.reserve(static_cast<std::size_t>(runs));
    for (int i = 0; i < runs; ++i) {
        const auto start = Clock::now();
        const std::uint64_t first = counter.now();
        work();
        const std::uint64_t last = counter.now();
        const auto stop = Clock::now();
        ms.push_back(std::chrono::duration<double, std::milli>(stop - start).count());
        cycles.push_back(last - first);
    }
    return {percentile(ms, 0.5), percentile(ms, 0.1), percentile(ms, 0.9), percentile(cycles, 0.5),
            runs};
}

// ------------------------------------------------------------------ memory
std::size_t g_heap = 0, g_heap_peak = 0;

void* counting_malloc(std::size_t n, const char*, int) {
    void* p = std::malloc(n);
    if (p) g_heap_peak = std::max(g_heap_peak, g_heap += malloc_usable_size(p));
    return p;
}
void* counting_realloc(void* old, std::size_t n, const char*, int) {
    const std::size_t before = old ? malloc_usable_size(old) : 0;
    void* p = std::realloc(old, n);
    if (p) {
        g_heap = g_heap - before + malloc_usable_size(p);
        g_heap_peak = std::max(g_heap_peak, g_heap);
    } else if (n == 0) {
        g_heap -= before;
    }
    return p;
}
void counting_free(void* p, const char*, int) {
    if (p) g_heap -= malloc_usable_size(p);
    std::free(p);
}

struct Memory {
    long peak_rss_kb = 0;          // whole process, including OpenSSL itself
    std::size_t working_bytes = 0; // extra OpenSSL heap for one full exchange
};

void full_exchange(const Algorithm& algorithm) {
    const Pkey key = algorithm.keygen();
    const Sent sent = algorithm.encapsulate(key.get());
    require(algorithm.decapsulate(key.get(), sent.ciphertext) == sent.secret, "secrets match");
}

// Child mode: run one algorithm, or none for the baseline, and print results.
int memory_child(const std::string& name) {
    require(CRYPTO_set_mem_functions(counting_malloc, counting_realloc, counting_free) == 1,
            "CRYPTO_set_mem_functions");
    require(OPENSSL_init_crypto(0, nullptr) == 1, "OPENSSL_init_crypto");
    std::size_t working = 0;
    for (const Algorithm& algorithm : algorithms()) {
        if (algorithm.name != name) continue;
        full_exchange(algorithm);  // first use loads tables that are then kept
        const std::size_t before = g_heap;
        g_heap_peak = g_heap;
        full_exchange(algorithm);
        working = g_heap_peak - before;
    }
    rusage usage{};
    require(getrusage(RUSAGE_SELF, &usage) == 0, "getrusage");
    std::cout << usage.ru_maxrss << " " << working << "\n";
    return 0;
}

Memory measure_memory(const std::string& name) {
    int fds[2];
    require(pipe(fds) == 0, "pipe");
    const pid_t child = fork();
    require(child >= 0, "fork");
    if (child == 0) {
        dup2(fds[1], STDOUT_FILENO);
        close(fds[0]);
        close(fds[1]);
        // exec gives a clean process; after fork alone it would inherit ours.
        execl("/proc/self/exe", "pqc_bench", "--memory-child", name.c_str(),
              static_cast<char*>(nullptr));
        _exit(127);
    }
    close(fds[1]);
    std::string text;
    char buffer[128];
    for (ssize_t n; (n = read(fds[0], buffer, sizeof buffer)) > 0;) {
        text.append(buffer, static_cast<std::size_t>(n));
    }
    close(fds[0]);
    int status = 0;
    waitpid(child, &status, 0);
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "memory measurement");
    Memory result;
    std::istringstream in(text);
    require(static_cast<bool>(in >> result.peak_rss_kb >> result.working_bytes), "memory output");
    return result;
}

// ------------------------------------------------------------------ output
std::string quoted(const std::string& text) {
    std::string out = "\"";
    for (char c : text) {
        if (c == '"' || c == '\\') out += '\\';
        if (static_cast<unsigned char>(c) >= 0x20) out += c;
    }
    return out + "\"";
}

std::string cpu_model() {
    std::ifstream info("/proc/cpuinfo");
    for (std::string line; std::getline(info, line);) {
        if (line.rfind("model name", 0) == 0) return line.substr(line.find(':') + 2);
    }
    return "unknown";
}

void print_timing(const char* name, const Timing& t, bool cycles, const char* end) {
    std::cout << "        " << quoted(name) << ": {\"median_ms\": " << t.median_ms
              << ", \"p10_ms\": " << t.p10_ms << ", \"p90_ms\": " << t.p90_ms
              << ", \"median_cycles\": ";
    if (cycles) std::cout << static_cast<std::uint64_t>(t.median_cycles);
    else std::cout << "null";
    std::cout << ", \"runs\": " << t.runs << "}" << end;
}

int run(bool quick) {
    const CycleCounter counter;
    const bool cycles = !counter.kind().empty();
    utsname os{};
    uname(&os);
    char now[32];
    const std::time_t t = std::time(nullptr);
    std::strftime(now, sizeof now, "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));

    const Memory baseline = measure_memory("none");
    std::cout << "{\n  \"generated_at\": " << quoted(now)
              << ",\n  \"quick_run\": " << (quick ? "true" : "false")
              << ",\n  \"environment\": {\n    \"cpu\": " << quoted(cpu_model())
              << ",\n    \"os\": " << quoted(std::string(os.sysname) + " " + os.release + " " + os.machine)
              << ",\n    \"openssl\": " << quoted(OpenSSL_version(OPENSSL_VERSION))
              << "\n  },\n  \"cycles\": {\n    \"kind\": "
              << (cycles ? quoted(counter.kind()) : std::string("null"))
              << ",\n    \"note\": " << quoted(counter.note())
              << "\n  },\n  \"memory\": {\n    \"baseline_peak_rss_kb\": " << baseline.peak_rss_kb
              << ",\n    \"note\": " << quoted("peak_rss_kb is the whole process, mostly OpenSSL itself; "
                    "working_memory_kb is the extra OpenSSL heap one full exchange needs")
              << "\n  },\n  \"algorithms\": {\n";

    const std::vector<Algorithm> all = algorithms();
    for (std::size_t i = 0; i < all.size(); ++i) {
        const Algorithm& a = all[i];
        std::cerr << "measuring " << a.name << "...\n";
        const int runs = quick ? 50 : 2000;
        const int keygen_runs = quick ? std::min(5, a.keygen_runs) : a.keygen_runs;

        const Pkey key = a.keygen();
        const Sent sent = a.encapsulate(key.get());
        require(a.decapsulate(key.get(), sent.ciphertext) == sent.secret, "secrets match");
        const Bytes public_key = a.public_key(key.get());

        const Timing keygen = measure(counter, keygen_runs, [&] { a.keygen(); });
        const Timing encapsulate = measure(counter, runs, [&] { a.encapsulate(key.get()); });
        const Timing decapsulate =
            measure(counter, runs, [&] { a.decapsulate(key.get(), sent.ciphertext); });
        const Memory memory = measure_memory(a.name);

        std::cout << "    " << quoted(a.name) << ": {\n      \"operations\": {\n";
        print_timing("keygen", keygen, cycles, ",\n");
        print_timing("encapsulate", encapsulate, cycles, ",\n");
        print_timing("decapsulate", decapsulate, cycles, "\n");
        std::cout << "      },\n      \"public_key_bytes\": " << public_key.size()
                  << ",\n      \"public_key_format\": " << quoted(a.public_key_format)
                  << ",\n      \"ciphertext_bytes\": " << sent.ciphertext.size()
                  << ",\n      \"exchange_total_bytes\": "
                  << public_key.size() + sent.ciphertext.size()
                  << ",\n      \"peak_rss_kb\": " << memory.peak_rss_kb
                  << ",\n      \"working_memory_kb\": "
                  << static_cast<double>(memory.working_bytes) / 1024.0 << "\n    }"
                  << (i + 1 < all.size() ? "," : "") << "\n";
    }
    std::cout << "  }\n}\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    const std::vector<std::string> args(argv + (argc > 0 ? 1 : 0), argv + argc);
    try {
        if (args.size() == 2 && args[0] == "--memory-child") return memory_child(args[1]);
        if (args.empty()) return run(false);
        if (args.size() == 1 && args[0] == "--quick") return run(true);
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << "\n";
        return 1;
    }
    std::cerr << "Usage: pqc_bench [--quick] > results.json\n";
    return 1;
}
