/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "random_engine_fwd.h"

#include <array>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

union alignas(64) thread_rng {
    uint8_t u8[64];
    uint32_t u32[sizeof(u8) / sizeof(uint32_t)];
};

// std::seed_seq does too much. This simply copies the buffer as the seed.
using SeedSequence = std::array<uint32_t, 4>;

enum EngineType {
    Constant = 0,
    LCG = 1,
    AESSequence = 3
};

struct RandomEngineWrapper
{
    RandomEngineWrapper(EngineType type, size_t worker_capacity)
        : per_thread(worker_capacity + 2), engine_type(type)
    {}

    virtual ~RandomEngineWrapper();
    virtual size_t stateSize() = 0;
    virtual std::string globalState() = 0;
    virtual void reloadGlobalState(const char *argument) = 0;
    virtual void seedGlobalEngine(SeedSequence &sseq) = 0;
    virtual void seedThread(thread_rng *thread_buffer, uint32_t mixin) = 0;
    virtual uint32_t generate32(thread_rng *thread_buffer) = 0;
    virtual uint64_t generate48(thread_rng *thread_buffer) = 0;
    virtual uint64_t generate64(thread_rng *thread_buffer) = 0;
    virtual long int generateInt(thread_rng *thread_buffer) = 0;
    virtual __uint128_t generate128(thread_rng *thread_buffer) = 0;

    // Slot 0 is global, followed by the worker slots. The last slot is reserved
    // for the saved global state.
    [[gnu::always_inline]] thread_rng *slot(size_t index)
    {
        assert(index < per_thread.size() - 1);
        return &per_thread[index];
    }

    thread_rng *globalSlot() { return &per_thread.front(); }

    void saveEngineState() { per_thread.back() = per_thread.front(); }
    void restoreEngineState() { per_thread.front() = per_thread.back(); }

    EngineType type() const { return engine_type; }
    size_t workerCapacity() const { return per_thread.size() - 2; }

private:
    std::vector<thread_rng> per_thread;
    EngineType engine_type;
};

std::span<const EngineType> random_engine_types();
const char *engineNameFromType(EngineType type);
bool haveAes();
// The caller checks haveAes() before selecting AESSequence.
RandomEnginePtr makeRandomEngine(EngineType type, size_t worker_capacity);

std::string random_format_seed(RandomEngineWrapper &engine);
// Only Success updates the engine and saves the loaded global state.
RandomSeedResult random_load_seed_checked(RandomEnginePtr &engine, size_t worker_capacity,
                                          std::string_view seed);
