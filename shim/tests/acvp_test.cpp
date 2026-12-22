// Checks this OpenSSL's ML-KEM-768, and the shim's use of it, against official
// NIST ACVP known answers.
//
// Usage: pqc_acvp_tests <vectors.txt>.  Exits 77 ("skipped") if the file is
// missing.  Format: blocks separated by a blank line, "name = value" lines,
// "#" comments, hex values, plus a tcId line in every block:
//
//     case = keygen     d, z, ek, dk
//     case = encap      ek, m, c, k
//     case = decap      dk, c, k      (including tampered ciphertexts)
//
// Values must be copied unchanged from github.com/usnistgov/ACVP-Server
// (gen-val/json-files/ML-KEM-*-FIPS203), with the commit noted in the file.
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <fstream>
#include <iostream>
#include <map>
#include <string>

#include "pqc_shim.hpp"

using namespace pqc_shim;
using Case = std::map<std::string, std::string>;

struct FreePkey {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct FreePkeyCtx {
    void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, FreePkey>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, FreePkeyCtx>;

static void require(bool ok, const std::string& what) {
    if (!ok) throw std::runtime_error(what);
}

static Bytes unhex(const Case& c, const std::string& field) {
    const auto found = c.find(field);
    require(found != c.end(), "missing field " + field);
    const std::string& text = found->second;
    require(!text.empty() && text.size() % 2 == 0, "bad hex in " + field);
    Bytes out;
    for (std::size_t i = 0; i < text.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(std::stoul(text.substr(i, 2), nullptr, 16)));
    }
    return out;
}

// Key generation from NIST's fixed seed must give NIST's exact keys.
static void run_keygen(const Case& c) {
    Bytes seed = unhex(c, "d");
    const Bytes z = unhex(c, "z");
    seed.insert(seed.end(), z.begin(), z.end());
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr));
    require(ctx && EVP_PKEY_keygen_init(ctx.get()) == 1, "keygen init");
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed.data(), seed.size()),
        OSSL_PARAM_construct_end()};
    require(EVP_PKEY_CTX_set_params(ctx.get(), params) == 1, "setting the seed");
    EVP_PKEY* raw = nullptr;
    require(EVP_PKEY_generate(ctx.get(), &raw) == 1, "keygen");
    const Pkey key(raw);
    Bytes ek(1184), dk(2400);
    std::size_t ek_size = ek.size(), dk_size = dk.size();
    require(EVP_PKEY_get_raw_public_key(key.get(), ek.data(), &ek_size) == 1, "reading ek");
    require(EVP_PKEY_get_raw_private_key(key.get(), dk.data(), &dk_size) == 1, "reading dk");
    require(ek_size == ek.size() && ek == unhex(c, "ek"), "ek differs from NIST");
    require(dk_size == dk.size() && dk == unhex(c, "dk"), "dk differs from NIST");
}

// Encapsulation with NIST's fixed randomness must give NIST's exact output.
static void run_encap(const Case& c) {
    const Bytes ek = unhex(c, "ek");
    Bytes m = unhex(c, "m");
    const Pkey key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-768", nullptr, ek.data(), ek.size()));
    require(key != nullptr, "importing ek");
    PkeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m.data(), m.size()),
        OSSL_PARAM_construct_end()};
    require(ctx && EVP_PKEY_encapsulate_init(ctx.get(), params) == 1, "encapsulate init");
    Bytes ct(1088), k(32);
    std::size_t ct_size = ct.size(), k_size = k.size();
    require(EVP_PKEY_encapsulate(ctx.get(), ct.data(), &ct_size, k.data(), &k_size) == 1,
            "encapsulate");
    require(ct_size == ct.size() && ct == unhex(c, "c"), "ciphertext differs from NIST");
    require(k_size == k.size() && k == unhex(c, "k"), "secret differs from NIST");
}

// Decapsulation goes through the shim's own provider.
static void run_decap(const Case& c) {
    const Bytes dk = unhex(c, "dk"), k = unhex(c, "k");
    const SecretBytes got = MlKem768().decapsulate(SecretBytes(dk.begin(), dk.end()), unhex(c, "c"));
    require(Bytes(got.begin(), got.end()) == k, "secret differs from NIST");
}

// The hybrid secret for fixed inputs: NIST's decap case 86 for the ML-KEM half,
// RFC 5903 section 8.1 for the P-256 half. The expected value was computed
// separately in Python (the `cryptography` package), so a change to any input
// of either HKDF step makes this fail.
static void run_hybrid(const Case& c) {
    const Case p256 = {
        {"i", "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433"},
        {"gi", "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180"
               "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3"},
        {"gr", "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
               "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab"},
        {"expected", "d92bb3ae8b01d08f97c21bbf212c09acdf2abf4b19f7358820104e5c342b70eb"}};
    const auto add = [](Bytes& out, std::initializer_list<Bytes> pieces) {
        std::size_t size = 0;
        for (const Bytes& piece : pieces) size += piece.size();
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(size >> (8 * i)));
        for (const Bytes& piece : pieces) out.insert(out.end(), piece.begin(), piece.end());
    };
    Bytes sk, ct;
    add(sk, {unhex(p256, "i"), unhex(p256, "gi")});
    add(sk, {unhex(c, "dk")});
    add(ct, {unhex(p256, "gr")});
    add(ct, {unhex(c, "c")});
    HybridKem kem(std::make_unique<EcdhP256Kem>(), std::make_unique<MlKem768>());
    const SecretBytes got = kem.decapsulate(SecretBytes(sk.begin(), sk.end()), ct);
    require(Bytes(got.begin(), got.end()) == unhex(p256, "expected"), "hybrid secret differs");
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::ifstream file(argv[1]);
    if (!file) {
        std::cout << "SKIPPED: no NIST vector file at " << argv[1] << "\n";
        return 77;
    }
    int passed = 0, failed = 0;
    bool hybrid_checked = false;
    std::map<std::string, int> kinds;
    Case current;
    const auto finish = [&] {
        if (current.empty()) return;
        const std::string kind = current["case"];
        try {
            if (kind == "keygen") run_keygen(current);
            else if (kind == "encap") run_encap(current);
            else if (kind == "decap") run_decap(current);
            else throw std::runtime_error("unknown case type");
            ++passed;
            ++kinds[kind];
            if (kind == "decap" && current["tcId"] == "86") {
                run_hybrid(current);
                hybrid_checked = true;
            }
        } catch (const std::exception& e) {
            std::cerr << "FAILED " << kind << " tcId " << current["tcId"] << ": " << e.what() << "\n";
            ++failed;
        }
        current.clear();
    };
    std::string line;
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) {
            finish();
        } else if (line[0] != '#') {
            const std::size_t equals = line.find(" = ");
            if (equals != std::string::npos) current[line.substr(0, equals)] = line.substr(equals + 3);
        }
    }
    finish();
    std::cout << passed << " NIST vectors passed, " << failed << " failed\n";
    // An empty or partial file must not look like a pass.
    const bool complete = kinds["keygen"] && kinds["encap"] && kinds["decap"];
    if (!complete) std::cerr << "FAILED: need at least one passing case of each type\n";
    std::cout << "hybrid known answer: " << (hybrid_checked ? "passed" : "FAILED") << "\n";
    return failed == 0 && complete && hybrid_checked ? 0 : 1;
}
