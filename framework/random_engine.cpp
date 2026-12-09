/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "random_engine.h"

#include <charconv>
#include <cstring>
#include <limits>
#include <new>
#include <random>
#include <sstream>
#include <type_traits>

#include <stdlib.h>

#if defined(__x86_64__) && !defined(signature_INTEL_ebx)
#  include <cpuid.h>
#endif

#ifdef __x86_64__
#  include <immintrin.h>
#  define RANDOM_HAS_AES        1
#endif

RandomEngineWrapper::~RandomEngineWrapper() {}

void RandomEngineDeleter::operator()(RandomEngineWrapper *ptr) const
{
    delete ptr;
}

namespace {
using AesState = std::array<uint8_t, 32>;

bool decode_aes_state(std::string_view text, AesState &state)
{
    if (text.size() != 2 * state.size())
        return false;
    for (size_t i = 0; i < state.size(); ++i) {
        const char *first = text.data() + 2 * i;
        const char *last = first + 2;
        auto [end, error] = std::from_chars(first, last, state[i], 16);
        if (error != std::errc{} || end != last)
            return false;
    }
    return true;
}

template <typename E> struct EngineWrapper : public RandomEngineWrapper
{
    using engine_type = E;

    EngineWrapper(EngineType type, size_t worker_capacity)
        : RandomEngineWrapper(type, worker_capacity)
    {
        static_assert(sizeof(engine_type) <= sizeof(thread_rng), "engine is too big");
        static_assert(std::is_trivially_copyable_v<engine_type>,
                "engine is not trivially copyable on this platform");
        static_assert(std::is_trivially_destructible_v<engine_type>,
                "engine is not trivially destructible on this platform");
        staticAssertions();
    }
    void staticAssertions() {}      // specialiseable

    size_t stateSize() override
    {
        return sizeof(engine_type);
    }

    std::string globalState() override
    {
        std::ostringstream ss;
        ss << globalEngine();
        return ss.str();
    }

    void reloadGlobalState(const char *argument) override
    {
        std::istringstream ss(argument);
        ss >> globalEngine();
    }

    void seedGlobalEngine(SeedSequence &sseq) override
    {
        new (globalSlot()->u8) engine_type(*sseq.data());
    }

    void seedThread(thread_rng *buffer, uint32_t mixin) override
    {
        // generic version: just XOR the mixin to the global engine's current state
        thread_rng *global = globalSlot();
        for (size_t i = 0; i < std::size(buffer->u32); ++i)
            buffer->u32[i] = global->u32[i] ^ mixin;
    }

    uint32_t generate32(thread_rng *buffer) override
    {
        return uint32_t(engine(buffer)());
    }

    uint64_t generate48(thread_rng *thread_buffer) override
    {
        return generate64(thread_buffer) & ((UINT64_C(1) << 48) - 1U);
    }

    uint64_t generate64(thread_rng *thread_buffer) override
    {
        return generate32(thread_buffer) | (uint64_t(generate32(thread_buffer)) << 32);
    }

    long int generateInt(thread_rng *thread_buffer) override
    {
        return generate32(thread_buffer) & 0x7fffffff;
    }

    __uint128_t generate128(thread_rng *thread_buffer) override
    {
        return generate64(thread_buffer) | (__uint128_t(generate64(thread_buffer)) << 64);
    }

protected:
    static E &engine(thread_rng *generator)
    {
        return *reinterpret_cast<E *>(generator->u8);
    }

    E &globalEngine()
    {
        return engine(globalSlot());
    }
};

// -- constant return engine --
// NOT random!!

struct constant_value_engine
{
    using result_type = uint32_t;
    result_type value;
    constant_value_engine(result_type v) : value(v) {}
    result_type operator()() { return value;}
    constexpr static result_type min() { return 0; }
    constexpr static result_type max() { return std::numeric_limits<result_type>::max(); }

    friend std::ostringstream &operator<<(std::ostringstream &ss, constant_value_engine x)
    {
        ss.flags(std::ios_base::showbase);
        if (x.value > 255)
            ss << std::hex;
        ss << x.value;
        return ss;
    }

    friend std::istringstream &operator>>(std::istringstream &ss, constant_value_engine &x)
    {
        ss.flags(std::ios_base::showbase);
        ss >> x.value;
        return ss;
    }
};
template struct EngineWrapper<constant_value_engine>;

// -- linear congruential engine (minimum standard) --

template <> void EngineWrapper<std::minstd_rand>::staticAssertions()
{
    static_assert(engine_type::min() == 1, "invalid internal assumption");
    static_assert(engine_type::max() == 0x7ffffffe, "invalid internal assumption");
}

template <>
void EngineWrapper<std::minstd_rand>::seedThread(thread_rng *generator, uint32_t mixin)
{
    mixin &= engine_type::max();
    std::minstd_rand global = globalEngine();   // copies, so we don't modify the global
    new (&engine(generator)) std::minstd_rand(global() ^ mixin);
}

template <>
uint32_t EngineWrapper<std::minstd_rand>::generate32(thread_rng *generator)
{
    // need two samples to make 32 bits
    return (engine(generator)() & 0xffff) |
            ((engine(generator)() & 0xffff) << 16);
}

template <>
uint64_t EngineWrapper<std::minstd_rand>::generate48(thread_rng *generator)
{
    // need two samples to make 48 bits
    return (engine(generator)() & 0xffffff) |
            (uint64_t(engine(generator)() & 0xffffff) << 24);
}

template <>
uint64_t EngineWrapper<std::minstd_rand>::generate64(thread_rng *generator)
{
    // need three samples to make 64 bits
    return generate48(generator) |
            (uint64_t(engine(generator)() & 0xffffff) << 48);
}

template <>
long int EngineWrapper<std::minstd_rand>::generateInt(thread_rng *generator)
{
    // need a single sample to make positive int
    return engine(generator)();
}

template struct EngineWrapper<std::minstd_rand>;

#ifdef RANDOM_HAS_AES
// -- AES engine (generates numbers by running AES over a state) --

struct aes_engine
{
    __m128i state[2];
    aes_engine(const uint32_t &sseq)
    {
        __m128i pattern = _mm_loadu_si128(reinterpret_cast<const __m128i *>(&sseq));
        _mm_store_si128(state + 0, pattern);
        pattern = _mm_xor_si128(pattern, _mm_set1_epi32(-1));
        _mm_store_si128(state + 1, pattern);
    }

    [[gnu::target("aes")]] __m128i generateM128()
    {
        __m128i v1 = _mm_aesenc_si128(state[0], state[1]);
        _mm_store_si128(state + 0, v1);
        return v1;
    }
};
static_assert(sizeof(aes_engine::state) == sizeof(AesState));

template<>
std::string EngineWrapper<aes_engine>::globalState()
{
    static const char hexdigits[] = "0123456789abcdef";
    const uint8_t *state = globalSlot()->u8;
    std::string result;
    result.resize(2 * sizeof(aes_engine::state));
    for (size_t i = 0; i < sizeof(aes_engine::state); ++i) {
        result[2 * i + 0] = hexdigits[state[i] >> 4];
        result[2 * i + 1] = hexdigits[state[i] & 0xf];
    }
    return result;
}

template<>
void EngineWrapper<aes_engine>::reloadGlobalState(const char *ptr)
{
    uint8_t *state = globalSlot()->u8;
    for (size_t i = 0; ptr[i]; ++i) {
        unsigned char c = ptr[i];
        // dirty, doesn't check if it's out of range!
        unsigned char nibble = c >= 'a' ? c - 'a' + 10 :
                                          c >= 'A' ? c - 'A' + 10 : c - '0';

        auto b = state + i / 2;
        if (i % 2 == 0)
            *b = nibble << 4;
        else
            *b |= nibble;
    }
}

template<>
[[gnu::target("aes")]] uint32_t EngineWrapper<aes_engine>::generate32(thread_rng *generator)
{
    return _mm_cvtsi128_si32(engine(generator).generateM128());
}

template<>
[[gnu::target("aes")]] uint64_t EngineWrapper<aes_engine>::generate64(thread_rng *generator)
{
    return _mm_cvtsi128_si64(engine(generator).generateM128());
}

template<>
[[gnu::target("aes")]] __uint128_t EngineWrapper<aes_engine>::generate128(thread_rng *generator)
{
    __m128i r = engine(generator).generateM128();
    uint64_t l = _mm_extract_epi64(r, 0);
    uint64_t h = _mm_extract_epi64(r, 1);
    return l | (__uint128_t(h) << 64);
}
template struct EngineWrapper<aes_engine>;
#endif // RANDOM_HAS_AES

} // unnamed namespace

bool haveAes()
{
#ifdef RANDOM_HAS_AES
    uint32_t eax, ebx, ecx, edx;
    __cpuid(1, eax, ebx, ecx, edx);
    return bit_AES & ecx;
#else
    return false;
#endif
}

std::span<const EngineType> random_engine_types()
{
    static constexpr EngineType engine_types[] = {
        Constant,
        LCG,
#ifdef RANDOM_HAS_AES
        AESSequence,
#endif
    };
    return engine_types;
}

const char *engineNameFromType(EngineType t)
{
    switch (t) {
    case Constant:
        return "Constant";
    case LCG:
        return "LCG";
    case AESSequence:
        return "AES";
    }
    __builtin_unreachable();
    return nullptr;
}

RandomEnginePtr makeRandomEngine(EngineType type, size_t worker_capacity)
{
    switch (type) {
    case Constant:
        return RandomEnginePtr(new EngineWrapper<constant_value_engine>(type, worker_capacity));
    case LCG:
        return RandomEnginePtr(new EngineWrapper<std::minstd_rand>(type, worker_capacity));
    case AESSequence:
#ifdef RANDOM_HAS_AES
        return RandomEnginePtr(new EngineWrapper<aes_engine>(type, worker_capacity));
#else
        break;
#endif
    }
    abort();
}

std::string random_format_seed(RandomEngineWrapper &engine)
{
    std::string result = engineNameFromType(engine.type());
    result += ':';
    result += engine.globalState();
    return result;
}

RandomSeedResult random_load_seed_checked(RandomEnginePtr &engine, size_t worker_capacity,
                                          std::string_view seed)
{
    auto colon = seed.find(':');
    if (colon == std::string_view::npos || colon + 1 == seed.size())
        return RandomSeedResult::Invalid;
    auto name = seed.substr(0, colon);
    auto state = seed.substr(colon + 1);

    EngineType type;
    AesState aes_state{};
    uint32_t value = 0;
    if (name == "AES") {
        if (!decode_aes_state(state, aes_state))
            return RandomSeedResult::Invalid;
        if (!haveAes())
            return RandomSeedResult::Unavailable;
        type = AESSequence;
    } else if (name == "Constant" || name == "LCG") {
        type = name == "Constant" ? Constant : LCG;
        int base = 10;
        if (type == Constant && state.starts_with("0x")) {
            base = 16;
            state.remove_prefix(2);
        }
        const char *last = state.data() + state.size();
        auto [end, error] = std::from_chars(state.data(), last, value, base);
        if (error != std::errc{} || end != last)
            return RandomSeedResult::Invalid;
        if (type == LCG && (value < std::minstd_rand::min() || value > std::minstd_rand::max()))
            return RandomSeedResult::Invalid;
    } else {
        return RandomSeedResult::Invalid;
    }

    if (!engine || engine->type() != type || engine->workerCapacity() != worker_capacity)
        engine = makeRandomEngine(type, worker_capacity);
    if (type == AESSequence) {
        std::memcpy(engine->globalSlot()->u8, aes_state.data(), aes_state.size());
    } else {
        SeedSequence sequence{value};
        engine->seedGlobalEngine(sequence);
    }
    engine->saveEngineState();
    return RandomSeedResult::Success;
}
