/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "random_engine.h"

#include "gtest/gtest.h"

TEST(RandomEngine, LcgSequenceAndRestore)
{
    auto engine = makeRandomEngine(LCG, 0);
    SeedSequence seed{1};
    engine->seedGlobalEngine(seed);
    engine->saveEngineState();

    // Successive values of x = (48271 * x) mod 2147483647 starting at 1.
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 48271);
    EXPECT_EQ(engine->globalState(), "48271");
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 182605794);
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 1291394886);

    engine->restoreEngineState();
    EXPECT_EQ(engine->globalState(), "1");
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 48271);
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 182605794);
}

TEST(RandomEngine, LcgSeedsExplicitWorkerSlots)
{
    auto engine = makeRandomEngine(LCG, 2);
    engine->reloadGlobalState("1");
    auto *first = engine->slot(1);
    auto *second = engine->slot(2);
    engine->seedThread(first, 0);
    engine->seedThread(second, 0x80000021);

    EXPECT_EQ(engine->globalState(), "1");
    EXPECT_EQ(engine->generateInt(first), 182605794);
    // Worker seeding masks the mixin to 0x20 and XORs it with 48271.
    EXPECT_EQ(engine->generateInt(second), 184150466);
    EXPECT_EQ(engine->generateInt(first), 1291394886);
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 48271);
}

namespace {
constexpr std::string_view AES_SEED =
        "AES:00102030405060708090A0B0C0D0E0F0D6AA74FDD2AF72FADAA678F1D6AB76FE";
} // namespace

TEST(RandomEngine, CheckedLcgLoadReusesMatchingStorage)
{
    RandomEnginePtr engine;
    ASSERT_EQ(random_load_seed_checked(engine, 2, "LCG:17"), RandomSeedResult::Success);
    auto *original = engine.get();
    auto *worker = engine->slot(2);
    engine->seedThread(worker, 0x80000021);
    EXPECT_EQ(engine->generateInt(worker), 955270179);
    EXPECT_EQ(random_format_seed(*engine), "LCG:17");
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 820607);

    ASSERT_EQ(random_load_seed_checked(engine, 2, "LCG:2147483646"), RandomSeedResult::Success);
    ASSERT_EQ(engine.get(), original);
    EXPECT_EQ(engine->slot(2), worker);
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 2147435376);
    engine->restoreEngineState();
    EXPECT_EQ(random_format_seed(*engine), "LCG:2147483646");

    // The token ends at the end of the view, not at the end of its backing string.
    ASSERT_EQ(random_load_seed_checked(engine, 3, std::string_view("LCG:1extra").substr(0, 5)),
              RandomSeedResult::Success);
    ASSERT_EQ(engine->workerCapacity(), 3);
    engine->seedThread(engine->slot(3), 0);
    EXPECT_EQ(engine->generateInt(engine->slot(3)), 182605794);
    EXPECT_EQ(random_format_seed(*engine), "LCG:1");
}

TEST(RandomEngine, CheckedConstantLoadFormatsCanonicalState)
{
    auto engine = makeRandomEngine(LCG, 1);
    const struct {
        const char *seed;
        const char *canonical;
        uint32_t value;
    } cases[] = {
        {"Constant:0", "Constant:0", 0},
        {"Constant:255", "Constant:255", 255},
        {"Constant:256", "Constant:0x100", 256},
        {"Constant:0xFFFFFFFF", "Constant:0xffffffff", UINT32_MAX},
        {"Constant:4294967295", "Constant:0xffffffff", UINT32_MAX},
    };
    for (const auto &[seed, canonical, value] : cases) {
        SCOPED_TRACE(seed);
        ASSERT_EQ(random_load_seed_checked(engine, 1, seed), RandomSeedResult::Success);
        ASSERT_EQ(engine->type(), Constant);
        auto formatted = random_format_seed(*engine);
        EXPECT_EQ(formatted, canonical);
        EXPECT_EQ(engine->generate32(engine->globalSlot()), value);
        engine->seedThread(engine->slot(1), 0x80);
        EXPECT_EQ(engine->generate32(engine->slot(1)), value ^ 0x80u);
        ASSERT_EQ(random_load_seed_checked(engine, 1, formatted), RandomSeedResult::Success);
        EXPECT_EQ(engine->generate32(engine->globalSlot()), value);
    }
}

TEST(RandomEngine, CheckedAesLoadFormatsCanonicalStateAndRestores)
{
    if (!haveAes())
        GTEST_SKIP() << "AES RNG is unavailable";

    RandomEnginePtr engine;
    ASSERT_EQ(random_load_seed_checked(engine, 1, AES_SEED), RandomSeedResult::Success);
    auto formatted = random_format_seed(*engine);
    EXPECT_EQ(formatted, "AES:00102030405060708090a0b0c0d0e0f0d6aa74fdd2af72fadaa678f1d6ab76fe");
    // FIPS 197's AES-128 example after its first full round.
    engine->seedThread(engine->slot(1), 0);
    EXPECT_EQ(engine->generate32(engine->slot(1)), 0xe810d889u);
    EXPECT_EQ(engine->generate32(engine->globalSlot()), 0xe810d889u);
    constexpr std::string_view AFTER_ROUND =
            "AES:89d810e8855ace682d1843d8cb128fe4d6aa74fdd2af72fadaa678f1d6ab76fe";
    std::string malformed(AES_SEED);
    malformed.back() = 'g';
    ASSERT_EQ(random_load_seed_checked(engine, 1, malformed), RandomSeedResult::Invalid);
    EXPECT_EQ(random_format_seed(*engine), AFTER_ROUND);
    engine->restoreEngineState();
    EXPECT_EQ(random_format_seed(*engine), formatted);
    ASSERT_EQ(random_load_seed_checked(engine, 1, formatted), RandomSeedResult::Success);
    EXPECT_EQ(engine->generate32(engine->globalSlot()), 0xe810d889u);
    engine->restoreEngineState();
    EXPECT_EQ(random_format_seed(*engine), formatted);
}

TEST(RandomEngine, CheckedInvalidLoadPreservesLiveAndSavedState)
{
    const std::string seeds[] = {
        "", "help", "list", "/dev/urandom", "Unknown:1", "LCG", "LCG:", "LCG:0",
        "LCG:2147483647", "LCG:429496729600", "LCG:-1", "LCG:0x1", "LCG:1junk",
        std::string("LCG:1\0", 6), "Constant:0x", "Constant:0x100000000",
        "Constant:4294967296", "Constant:1:2", "Constant:+1", "Constant: 1",
        "AES:" + std::string(63, '0'), "AES:" + std::string(65, '0'),
        "AES:" + std::string(64, 'g'), "AES:" + std::string(63, '0') + 'g',
        "AES:" + std::string(4096, '0'),
    };
    RandomEnginePtr engine;
    ASSERT_EQ(random_load_seed_checked(engine, 2, "LCG:17"), RandomSeedResult::Success);
    auto *original = engine.get();
    for (const auto &seed : seeds) {
        SCOPED_TRACE(seed);
        EXPECT_EQ(engine->generateInt(engine->globalSlot()), 820607);
        ASSERT_EQ(random_load_seed_checked(engine, 2, seed), RandomSeedResult::Invalid);
        ASSERT_EQ(engine.get(), original);
        EXPECT_EQ(random_format_seed(*engine), "LCG:820607");
        engine->restoreEngineState();
        EXPECT_EQ(random_format_seed(*engine), "LCG:17");
    }
}

TEST(RandomEngine, CheckedUnavailableLoadPreservesLiveAndSavedState)
{
    if (haveAes())
        GTEST_SKIP() << "Requires a system without the AES RNG";

    RandomEnginePtr engine;
    ASSERT_EQ(random_load_seed_checked(engine, 2, "LCG:17"), RandomSeedResult::Success);
    auto *original = engine.get();
    EXPECT_EQ(engine->generateInt(engine->globalSlot()), 820607);
    ASSERT_EQ(random_load_seed_checked(engine, 2, AES_SEED), RandomSeedResult::Unavailable);
    ASSERT_EQ(engine.get(), original);
    EXPECT_EQ(random_format_seed(*engine), "LCG:820607");
    engine->restoreEngineState();
    EXPECT_EQ(random_format_seed(*engine), "LCG:17");
}
