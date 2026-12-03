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
