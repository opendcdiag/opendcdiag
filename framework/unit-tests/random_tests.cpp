/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sandstone_p.h"
#include "generation_p.hpp"
#include "gtest/gtest.h"

thread_local int thread_num = -1;

uint32_t mixin_from_device_info(int)
{
    return 0;
}

namespace {
class ReplaySeed : public ::testing::Test
{
    std::unique_ptr<SandstoneApplication::SharedMemory> memory;
    SandstoneApplication::SharedMemory *previous;
    decltype(SandstoneApplication::random_engine) previous_engine;
protected:
    void SetUp() override
    {
        memory.reset(new SandstoneApplication::SharedMemory);
        previous = std::exchange(sApp->shmem, memory.get());
        previous_engine = std::move(sApp->random_engine);
    }
    void TearDown() override
    {
        thread_num = -1;
        sApp->random_engine = std::move(previous_engine);
        sApp->shmem = previous;
    }
    static uint64_t worker_sample()
    {
        random_init_thread(0);
        thread_num = 0;
        auto value = random64();
        thread_num = -1;
        return value;
    }
};

TEST_F(ReplaySeed, FormatterRoundTripAndSequence)
{
    for (const char *seed : {"Constant:0", "Constant:255", "Constant:256", "Constant:0xffffffff",
                            "LCG:1", "LCG:2147483646",
                            "AES:00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100"}) {
        SCOPED_TRACE(seed);
        auto result = random_load_seed_checked(seed);
        if (result == RandomSeedResult::Unavailable)
            continue;
        ASSERT_EQ(result, RandomSeedResult::Success);
        auto formatted = random_format_seed();
        auto worker_value = worker_sample();
        std::array<uint64_t, 4> expected;
        for (auto &value : expected)
            value = random64();
        ASSERT_EQ(random_load_seed_checked(formatted), RandomSeedResult::Success);
        EXPECT_EQ(random_format_seed(), formatted);
        EXPECT_EQ(worker_sample(), worker_value);
        for (auto value : expected)
            EXPECT_EQ(random64(), value);
        random_restore_seed();
        EXPECT_EQ(random_format_seed(), formatted);
    }
}

TEST_F(ReplaySeed, InvalidInputPreservesLiveAndSavedState)
{
    for (const auto &seed : {std::string(""), std::string("help"), std::string("list"),
             std::string("/dev/urandom"), std::string("Unknown:1"), std::string("LCG"),
             std::string("LCG:"), std::string("LCG:0"), std::string("LCG:2147483647"),
             std::string("LCG:429496729600"), std::string("LCG:-1"), std::string("LCG:1junk"),
             std::string("Constant:0x"), std::string("Constant:0x100000000"),
             std::string("Constant:1:2"), std::string("Constant:+1"), std::string("Constant: 1"),
             std::string("AES:" + std::string(63, '0')), std::string("AES:" + std::string(65, '0')),
             std::string("AES:" + std::string(64, 'g')), std::string("AES:" + std::string(4096, '0'))}) {
        SCOPED_TRACE(seed);
        ASSERT_EQ(random_load_seed_checked("LCG:17"), RandomSeedResult::Success);
        auto saved = random_format_seed();
        random64();
        auto live = random_format_seed();
        EXPECT_EQ(random_load_seed_checked(seed), RandomSeedResult::Invalid);
        EXPECT_EQ(random_format_seed(), live);
        random_restore_seed();
        EXPECT_EQ(random_format_seed(), saved);
    }
}

TEST_F(ReplaySeed, UnavailableEnginePreservesLiveAndSavedState)
{
    ASSERT_EQ(random_load_seed_checked("LCG:17"), RandomSeedResult::Success);
    random64();
    auto live = random_format_seed();
    auto result = random_load_seed_checked("AES:00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100");
    if (result == RandomSeedResult::Unavailable) {
        EXPECT_EQ(random_format_seed(), live);
        random_restore_seed();
        EXPECT_EQ(random_format_seed(), "LCG:17");
    } else {
        EXPECT_EQ(result, RandomSeedResult::Success);
    }
}

TEST(ReplayTransport, DigestDecodeIsExactAndTransactional)
{
    using namespace SandstoneCrossCheck;
    Digest digest;
    digest.fill(0xa5);
    auto original = digest;
    for (const auto &text : {std::string(63, 'a'), std::string(65, 'a'), std::string(64, 'g'),
                             std::string(63, 'a') + 'g'}) {
        EXPECT_FALSE(decode_digest(text, digest));
        EXPECT_EQ(digest, original);
    }
    ASSERT_TRUE(decode_digest( std::string(64, 'A'), digest));
    EXPECT_EQ(format_digest(digest), std::string(64, 'a'));
    ASSERT_TRUE(decode_digest(format_digest(original), digest));
    EXPECT_EQ(digest, original);
}

TEST_F(ReplaySeed, GenerationCursorOwnsAndAdvancesBeforeCallbacks)
{
    GenerationSeedCursor cursor("LCG:1");
    std::set<std::string> seen;
    std::string expected = "LCG:1";
    for (int i = 0; i < 5; ++i) {
        auto seed = cursor.next();
        ASSERT_TRUE(seed);
        EXPECT_EQ(*seed, expected);
        EXPECT_TRUE(seen.insert(*seed).second);
        ASSERT_EQ(random_load_seed_checked(*seed), RandomSeedResult::Success);
        random_advance_seed();
        expected = random_format_seed();
        for (int n = 0; n < i * 19; ++n)
            random64();
    }
    cursor.begin_test();
    EXPECT_EQ(cursor.next(), expected);
}

TEST_F(ReplaySeed, GenerationCursorRejectsConstantAndFixedRepeats)
{
    GenerationSeedCursor constant("Constant:1");
    EXPECT_TRUE(constant.next());
    EXPECT_FALSE(constant.next());
    sApp->shmem->cfg.random_control_flags = uint32_t(TestConfig::RandomControl::fixed_seed);
    GenerationSeedCursor fixed("LCG:1");
    EXPECT_TRUE(fixed.next());
    EXPECT_FALSE(fixed.next());
    fixed.begin_test();
    EXPECT_EQ(fixed.next(), "LCG:1");
}

TEST(GenerationTransport, CompletionIdentityEligibilityAndFailurePrecedence)
{
    GenerationResult candidate{ .case_id = 7 };
    EXPECT_EQ(generation_collect_result(candidate, 7, TestResult::Passed), TestResult::OperatingSystemError);
    candidate.ready = true;
    EXPECT_EQ(generation_collect_result(candidate, 7, TestResult::Passed), TestResult::OperatingSystemError);
    candidate.complete = true;
    candidate.outcome = TestResult::Passed;
    candidate.all_workers_passed = true;
    EXPECT_EQ(generation_collect_result(candidate, 8, TestResult::Passed), TestResult::OperatingSystemError);
    EXPECT_EQ(generation_collect_result(candidate, 7, TestResult::Passed), TestResult::Passed);
    candidate.all_workers_passed = false;
    EXPECT_EQ(generation_collect_result(candidate, 7, TestResult::Passed), TestResult::Skipped);
    candidate.ready = false;
    candidate.outcome = TestResult::Failed;
    EXPECT_EQ(generation_collect_result(candidate, 7, TestResult::Skipped), TestResult::Failed);
    EXPECT_EQ(generation_collect_result(candidate, 7, TestResult::TimedOut), TestResult::TimedOut);
    candidate = GenerationResult{ .case_id = 8 };
    EXPECT_FALSE(candidate.ready);
    EXPECT_FALSE(candidate.complete);
    EXPECT_EQ(candidate.input, SandstoneCrossCheck::Digest{});
    EXPECT_EQ(generation_collect_result(candidate, 8, TestResult::Passed), TestResult::OperatingSystemError);
}

TEST(GenerationFormatter, ExactDurationlessFieldsOwnedSeedAndLeadingZeros)
{
    GenerationResult candidate;
    candidate.output.fill(0xab);
    EXPECT_EQ(generation_format_row("test", "Constant:0x0001", candidate),
              "test seed=Constant:0x0001 in=" + std::string(64, '0')
              + " out=" + SandstoneCrossCheck::format_digest(candidate.output) + "\n");
}
} // namespace
