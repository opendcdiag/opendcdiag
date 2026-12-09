/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sandstone_ssl.h"

#include <algorithm>
#include <string>
#include <vector>

#ifdef _WIN32
#  include <windows.h>
#else
#  include <dlfcn.h>
#endif
#if defined(__ELF__)
#  include <elf.h>
#endif

#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

#if SANDSTONE_SSL_LINKED
// Variables were statically initialized, so we just need to verify they
// were correctly declared.
#define CHECK_SSL_POINTERS(Fn)          (void)decltype(&s_ ## Fn){};
#define INITIALIZE_SSL_POINTERS(Fn)     CHECK_SSL_POINTERS(Fn)
#else
#define CHECK_SSL_POINTERS(Fn)          check(s_ ## Fn);
#define INITIALIZE_SSL_POINTERS(Fn)     s_ ## Fn = reinterpret_cast<decltype(&Fn)>(resolve(SANDSTONE_STRINGIFY(Fn)));

#define DECLARE_SSL_POINTERS(Fn)        decltype(&Fn) s_ ## Fn = nullptr;
SANDSTONE_SSL_FUNCTIONS(DECLARE_SSL_POINTERS)
#undef DECLARE_SSL_POINTERS

bool OpenSSLWorking = false;
#endif

static bool initialize_ssl()
{
    bool failed = false;
// Load library when not linked
#if SANDSTONE_SSL_LINKED == 0
#ifdef _WIN32
    struct Libs {
        HMODULE ssleay32;
        HMODULE libeay32;
    } libs = {};

    // insert LoadLibrary code here

    auto inner_resolve = [=](const char *name) {
        if (FARPROC ptr = GetProcAddress(libs.ssleay32, name))
            return ptr;
        return GetProcAddress(libs.libeay32, name);
    };
#else
    void *libcrypto;

    // Try open openssl 3
    libcrypto = dlopen("libcrypto.so.3", RTLD_NOW);

    // If not available, don't continue
    if (!libcrypto) {
        return false;
    }

    auto inner_resolve = [=](const char *name) {
        return dlsym(libcrypto, name);
    };
#endif

    auto resolve = [&](const char *name) {
        void (*result)(void) = nullptr;
        if (auto ptr = inner_resolve(name))
            result = reinterpret_cast<void (*)(void)>(ptr);
        return result;
    };

    // Initialize pointers and do check ups
    auto check = [&](auto fn) {
        failed = failed || fn == nullptr;
    };
#endif // SANDSTONE_SSL_LINKED == 0

    SANDSTONE_SSL_FUNCTIONS(INITIALIZE_SSL_POINTERS)

    SANDSTONE_SSL_GENERIC_FUNCTIONS(CHECK_SSL_POINTERS)
    if (failed || s_OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1)
        return false;
    s_OPENSSL_config(SANDSTONE_EXECUTABLE_NAME);
#if SANDSTONE_SSL_LINKED == 0
    OpenSSLWorking = true;
#endif
    return true;
}

static bool initialize_ssl_once()
{
    static const bool initialized = initialize_ssl();
    return initialized;
}

bool sandstone_ssl_init_checked()
{
#if SANDSTONE_SSL_LINKED
    return initialize_ssl_once();
#else
    return initialize_ssl_once() && s_EVP_Digest && s_EVP_sha256;
#endif
}

bool sandstone_ssl_init()
{
    return initialize_ssl_once();
}

#if SANDSTONE_SSL_BUILD
bool sha256_hash(const void *data, size_t len, uint8_t digest[32])
{
#if !SANDSTONE_SSL_LINKED
    if (!OpenSSLWorking || !s_EVP_Digest || !s_EVP_sha256)
        return false;
#endif
    unsigned int size = 0;
    return s_EVP_Digest(data, len, digest, &size, s_EVP_sha256(), nullptr) == 1 && size == 32;
}
#endif

std::string openssl_error_string()
{
    std::vector<std::string> errors;
    auto cb = [](const char *str, size_t len, void *ptr) {
        auto &vec = *static_cast<decltype(errors) *>(ptr);
        vec.emplace_back(str, len);
        return 1;
    };
    s_ERR_print_errors_cb(cb, &errors);

    if (errors.size() == 0)
        return "<no error>";

    std::string result = std::move(errors[0]);
    for (size_t i = 1; i < errors.size(); ++i) {
        result += "; ";
        result += std::move(errors[i]);
    }
    return result;
}

#if SANDSTONE_SSL_LINKED == 0 && defined(__ELF__)
// Add metadata indicating we do dlopen() OpenSSL
// https://systemd.io/ELF_DLOPEN_METADATA/
#ifndef ELF_NOTE_FDO
#  define ELF_NOTE_FDO              "FDO"
#endif
#ifndef NT_FDO_DLOPEN_METADATA
#  define NT_FDO_DLOPEN_METADATA    0x407c0c0a
#endif

namespace {
struct alignas(void*) ElfDlopenMetadata
{
    static constexpr const char s_payload[] =
        "["
            "{"
                "\"soname\":[\"libcrypto.so.3\"],"
                "\"description\":\"OpenSSL-based tests\","
                "\"priority\":\"recommended\""
            "}"
        "]";

    // Pedantic: Elf64_Nhdr and Elf32_Nhdr are identical
    using Header = std::conditional_t<sizeof(void *) == 8, Elf64_Nhdr, Elf32_Nhdr>;
    Header header = {
        .n_namesz = sizeof(name),
        .n_descsz = sizeof(payload),
        .n_type = NT_FDO_DLOPEN_METADATA,
    };
    char name[sizeof(ELF_NOTE_FDO)] = ELF_NOTE_FDO;
    char payload[sizeof(s_payload)] = {};

    consteval ElfDlopenMetadata()
    {
        std::copy_n(s_payload, sizeof(s_payload), payload);
    }
};

[[gnu::used, gnu::section(".note.dlopen")]]
static constexpr ElfDlopenMetadata elfDlopenMetadata = {};
} // unnamed namespace
#endif

#pragma GCC diagnostic ignored "-Waddress" // for builds we've linked to OpenSSL
static void add_providers(std::string &info)
{
    if (!s_OSSL_PROVIDER_do_all) [[unlikely]]
        return;

    std::vector<OSSL_PROVIDER *> providers;
    auto cb = [](OSSL_PROVIDER *provider, void *cbdata) {
        static_cast<std::vector<OSSL_PROVIDER *> *>(cbdata)->push_back(provider);
        return 1;
    };
    s_OSSL_PROVIDER_do_all(nullptr, cb, &providers);

    char *version;
    OSSL_PARAM params[] = {
        s_OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, &version, 0),
        OSSL_PARAM_END
    };

    std::vector<std::string> infos;
    for (const OSSL_PROVIDER *provider : providers) {
        std::string_view name = s_OSSL_PROVIDER_get0_name(provider);
#ifdef NDEBUG
        // skip uninteresting providers (we keep in debug mode so we can check
        // the code is working)
        if (name == "default" || name == "sandstone-rand")
            continue;
#endif

        if (s_OSSL_PROVIDER_get_params(provider, params) && ptrdiff_t(params[0].return_size) >= 0)
            infos.emplace_back(std::string(name) + ' ' + version);
        else
            infos.emplace_back(name);
        params[0].return_size = OSSL_PARAM_UNMODIFIED;
    }

    if (infos.size() == 0)
        return;

    std::ranges::sort(infos);
    info += ", providers: ['";
    for (size_t i = 0; i < infos.size(); ++i) {
        if (i)
            info += "','";
        info += infos[i];
    }
    info += "']";
}

std::string openssl_info()
{
    std::string result;
    if (!s_OpenSSL_version)
        return result;

    // Start with the OpenSSL version & date
    result = s_OpenSSL_version(0);
    add_providers(result);

    return result;
}
