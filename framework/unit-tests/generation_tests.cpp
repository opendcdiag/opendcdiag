/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "generation_p.hpp"

#include "gtest/gtest.h"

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
