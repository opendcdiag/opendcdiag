/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sandstone.h"
#include "sandstone_p.h"
#include "random_engine.h"

#include <algorithm>
#include <limits>
#include <random>
#include <string_view>

#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __linux__
#  include <elf.h>
#  include <sys/auxv.h>
#endif

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>

// MS docs at https://msdn.microsoft.com/en-us/library/windows/desktop/aa387694(v=vs.85).aspx say:
// > This function has no associated import library. This function is available as a resource
// > named SystemFunction036 in Advapi32.dll.
// Argument why this is safe to use: https://bugzilla.mozilla.org/show_bug.cgi?id=504270
extern "C" {
DECLSPEC_IMPORT BOOLEAN WINAPI SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength);
}
#endif

#ifndef O_CLOEXEC
#  define O_CLOEXEC 0
#endif

namespace {
static thread_rng *rng_for_thread(int thread_num)
{
    assert(thread_num < thread_count());
    assert(thread_num >= -1);

    return sApp->random_engine->slot(thread_num + 1);
}

static thread_rng *thread_local_rng()
{
    return rng_for_thread(thread_num);
}

} // unnamed namespace

// -- global stuff --

static void listEngines(FILE *stream)
{
    for (EngineType t : random_engine_types())
        fprintf(stream, "  %s\n", engineNameFromType(t));
}

static EngineType engineFromName(std::string_view argument)
{
    for (EngineType type : random_engine_types()) {
        std::string_view name = engineNameFromType(type);
        if (!argument.starts_with(name))
            continue;
        if (argument.size() != name.size() && argument[name.size()] != ':')
            continue;

        if (type == AESSequence && !haveAes()) {
            fprintf(stderr, "%s: engine type '%s' not available on this system. Available engines are:\n",
                    program_invocation_name, name.data());
            listEngines(stderr);
            exit(EX_USAGE);
        }
        return type;
    }
    fprintf(stderr, "%s: invalid random engine seed '%s'. Available engines are:\n",
            program_invocation_name, argument.data());
    listEngines(stderr);
    exit(EX_USAGE);
}

static inline int open_random_file(const char *filename)
{
    if (SandstoneConfig::RestrictedCommandLine || !filename) {
#ifdef _WIN32
        return -1;          // fall back to RtlGenRandom
#endif
        filename = "/dev/urandom";
    }
    return open(filename, O_RDONLY | O_CLOEXEC);
}

static int read_random_file(int fd, void *where, size_t count)
{
    if (fd >= 0)
        return read(fd, where, count);

    // no file
    constexpr size_t RandomDataSize = 16;

#ifdef AT_RANDOM
    // On Linux, AT_RANDOM was added on kernel 2.6.29, so we rely on it always
    // being present. We'll crash if it is not, but I guess you deserve it.
    // AT_RANDOM provides us with 128 bits of random data, which is sufficient to
    // either the LCG or AES generators.
    unsigned long randomdata = getauxval(AT_RANDOM);
    auto randomdataptr = reinterpret_cast<const void *>(randomdata);
#elif defined(_WIN32)
    // On Windows, /dev/urandom won't exist, so let's use RtlGenRandom to
    // generate 128 bits of random data.
    auto RtlGenRandom = SystemFunction036;
    uint32_t randomdataptr[RandomDataSize / sizeof(uint32_t)];
    if (!RtlGenRandom(randomdataptr, sizeof(randomdataptr))) {
        // RtlGenRandom failed, fall back to rand_s
        for (unsigned &u : randomdataptr)
            IGNORE_RETVAL(rand_s(&u));
    }
#else
    return 0;
#endif
    count = std::min(RandomDataSize, count);
    memcpy(where, randomdataptr, count);
    return count;
}

void random_init_global(const char *seed_from_user)
{
    assert(thread_count() > 0);
    assert(thread_num == -1);

    if (seed_from_user && (strcmp(seed_from_user, "help") == 0 || strcmp(seed_from_user, "list") == 0)) {
        listEngines(stdout);
        exit(0);
    }

    // treat the argument as if it were a file, see if it works
    auto_fd fd = { open_random_file(seed_from_user) };
    auto read_from_seed = [&](auto &where) {
        int n = read_random_file(fd, &where, sizeof(where));
        if (n != sizeof(where)) [[unlikely]] {
            if (seed_from_user)
                fprintf(stderr, "%s: could not read from %s: %s\n", program_invocation_name,
                        seed_from_user, n < 0 ? strerror(errno) : "File too short");
            exit(EX_IOERR);
        }
        return true;
    };

    EngineType engine_type;
    if (fd == -1 && seed_from_user) {
        // not a file (or does not exist), attempt to parse
        engine_type = engineFromName(seed_from_user);
        seed_from_user = strchr(seed_from_user, ':');
        if (seed_from_user)
            ++seed_from_user;           // skip the ':'
    } else {
        // no engine provided, choose one randomly
        uint8_t type;
        seed_from_user = nullptr;
        engine_type = LCG;
        if (haveAes() && read_from_seed(type) && (type & 2))
            engine_type = AESSequence;
    }

    sApp->random_engine = makeRandomEngine(engine_type, thread_count());

    if (seed_from_user && *seed_from_user) {
        // use the seed state provided in the command-line
        sApp->random_engine->reloadGlobalState(seed_from_user);
    } else {
        // use a random-generated seed
        SeedSequence sseq;
        read_from_seed(sseq);
        sApp->random_engine->seedGlobalEngine(sseq);
    }

    // save the engine state
    sApp->random_engine->saveEngineState();
}

std::string random_format_seed()
{
    return random_format_seed(*sApp->random_engine);
}

RandomSeedResult random_load_seed_checked(std::string_view seed)
{
    return random_load_seed_checked(sApp->random_engine, thread_count(), seed);
}

void random_advance_seed() noexcept
{
    if (!(sApp->shmem->cfg.random_control_flags & uint32_t(TestConfig::RandomControl::fixed_seed)))
        sApp->random_engine->generateInt(thread_local_rng());
}

void random_restore_seed() noexcept
{
    sApp->random_engine->restoreEngineState();
}

uint32_t random_seed_low32()
{
    return sApp->random_engine->globalSlot()->u32[0];
}

void random_init_thread(int thread_num)
{
    // nothing should be modifying the global engine now
    bool skip_mixin = sApp->shmem->cfg.random_control_flags & uint32_t(TestConfig::RandomControl::uniform_thread_seed);
    uint32_t mixin = skip_mixin ? 0 : mixin_from_device_info(thread_num);
    sApp->random_engine->seedThread(rng_for_thread(thread_num), mixin);
}

template <typename FP> static inline FP random_template(FP scale)
{
    constexpr int extra_bits = std::max(64 - std::numeric_limits<FP>::digits, 0);
    static_assert(std::numeric_limits<FP>::is_specialized, "FP type is invalid");
    //    static_assert(extra_bits >= 0, "FP type too big");

    uint64_t mantissa_mask = UINT64_C(~0);
    mantissa_mask >>= extra_bits;
    FP max_integral = 0x1p64 / (UINT64_C(1) << extra_bits);

    uint64_t mantissa;
    if (std::numeric_limits<FP>::digits > 32)
        mantissa = sApp->random_engine->generate64(thread_local_rng());
    else
        mantissa = sApp->random_engine->generate32(thread_local_rng());
    mantissa &= mantissa_mask;
    return mantissa / max_integral * scale;
}

[[gnu::noinline]] uint32_t random32()
{
    return sApp->random_engine->generate32(thread_local_rng());
}

[[gnu::noinline]] uint64_t random64()
{
    return sApp->random_engine->generate64(thread_local_rng());
}

[[gnu::noinline]] __uint128_t random128()
{
    return sApp->random_engine->generate128(thread_local_rng());
}

[[gnu::noinline]] float frandomf_scale(float scale)
{
    return random_template<float>(scale);
}

[[gnu::noinline]] double frandom_scale(double scale)
{
    return random_template<double>(scale);
}

[[gnu::noinline]] long double frandoml_scale(long double scale)
{
    return random_template<long double>(scale);
}

void *memset_random(void *buf, size_t n)
{
    if (n <= sizeof(uint64_t)) {
        if (n > sizeof(uint32_t)) {
            uint64_t v = random64();
            return memcpy(buf, &v, n);
        }

        uint32_t v = random32();
        return memcpy(buf, &v, n);
    }

    __uint128_t v = random128();
    if (n < sizeof(v))
        return memcpy(buf, &v, n);

    uint8_t *ptr = static_cast<uint8_t *>(buf);
    uint8_t *end = ptr + n;
    while (end - ptr > sizeof(v)) {
        memcpy(ptr, &v, sizeof(v));
        v = random128();
        ptr += sizeof(v);
    }

    if (end - ptr)
        memcpy(end - sizeof(v), &v, sizeof(v));

    return buf;
}

uint64_t set_random_bits(unsigned num_bits_to_set, uint32_t bitwidth) {
    if (num_bits_to_set >= 64 && bitwidth >= 64)
        return 0xFFFFFFFFFFFFFFFF;  // can't be handled by shifting and subtracting :-(
    else if (num_bits_to_set >= bitwidth || num_bits_to_set >= 64)
        return (1ul << bitwidth) - 1ul;

    // Create a list of all possible bits we could set (basically 1 .. bitwidth)
    uint32_t bit_positions[64];
    for(unsigned i=0; i < bitwidth; i++) {
        bit_positions[i] = i;
    }


    uint64_t value = 0;
    uint32_t num_unset_bits = bitwidth;
    while (num_bits_to_set > 0) {

        // pick a bit position from the bit_positions array for what
        // we have left in the list to select as indicated by num_unset_bits
        int idx_of_bit_to_set = random32() % num_unset_bits;
        uint32_t bitpos_to_set = bit_positions[idx_of_bit_to_set];

        // set the bit
        value |= UINT64_C(1) << bitpos_to_set; // set the bit

        // remove the selected bit from the list and shorten the list by 1
        // If we remove the last entry, shortening the list is removing it
        // otherwise we swap the last entry in bit_positions with the one
        // we just selected, the shorten the list
        if (idx_of_bit_to_set < num_unset_bits - 1)
            bit_positions[idx_of_bit_to_set] = bit_positions[num_unset_bits - 1];

        num_unset_bits -= 1;  // shortens the list by 1
        num_bits_to_set--;    // loop count
    }
    return value;
}

extern "C" {
// banned functions: seeding
#pragma GCC visibility push(default)
#pragma GCC diagnostic ignored "-Wmissing-noreturn"
#ifdef __clang__
#pragma GCC diagnostic ignored "-Wunreachable-code-return"
#endif

// allow for GPU builds - oneAPI can call it internally
#if !SANDSTONE_DEVICE_GPU
void srand(unsigned)
{
    abort();
}
#endif
void srandom(unsigned)
{
    abort();
}
int srandom_r(unsigned int, struct random_data *)
{
    abort();
    return 0;
}
void srand48(long)
{
    abort();
}

// override the libc random functions with ours
// ISO C-defined to return from 0 to RAND_MAX
#if RAND_MAX == INT_MAX
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wattribute-alias"    // mismatched return type
__attribute__((alias("random"))) int rand();
#  pragma GCC diagnostic pop
#else
[[gnu::noinline]] int rand()
{
    int result = random();
    static_assert(__builtin_popcount(unsigned(RAND_MAX) + 1) == 1);
    return result & RAND_MAX;
}
#endif

#ifdef _WIN32
int rand_r(unsigned int *)
{
    return rand();
}
#endif

// POSIX-defined to return in the interval [0, 2^31).
long int random()
{
    return sApp->random_engine->generateInt(thread_local_rng());
}

// POSIX-defined to return in the interval [0.0, 1.0)
double drand48()
{
    return frandom();
}

// POSIX-defined to return in the interval [0.0, 1.0)
double erand48(unsigned short *)
{
    return drand48();
}

// POSIX-defined to return in the interval [0, 2^31).
long int lrand48()
{
    return random();
}

// POSIX-defined to return in the interval [0, 2^31).
long int nrand48(unsigned short *)
{
    return random();
}

// POSIX-defined to return in the interval [-2^31, 2^31)
long int mrand48()
{
    return int(random32());
}

// POSIX-defined to return in the interval [-2^31, 2^31)
long int jrand48(unsigned short *)
{
    return mrand48();
}

// for tinycrypt:
//typedef int(*uECC_RNG_Function)(uint8_t *dest, unsigned int size);
int default_CSPRNG(uint8_t *dest, unsigned int size)
{
    memset_random(dest, size);
    return 1;
}

} // extern "C"

using std::random_device;
static_assert(std::is_same_v<decltype(random32()), random_device::result_type>);
static_assert(random_device::min() == 0);
static_assert(random_device::max() == UINT_MAX);

#ifdef __GLIBCXX__
void random_device::_M_init(const char *, size_t) {}
void random_device::_M_init(const std::string &) {}
void random_device::_M_init_pretr1(const std::string &) {}
void random_device::_M_fini() {}
unsigned random_device::_M_getval()
{
    return random32();
}
#elif defined(_LIBCPP_VERSION)
random_device::random_device(const std::string &) {}
random_device::~random_device() {}
unsigned random_device::operator()()
{
    return random32();
}
#endif
