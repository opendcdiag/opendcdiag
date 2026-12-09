/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SANDSTONE_GENERATION_P_HPP
#define SANDSTONE_GENERATION_P_HPP

#include "sandstone_p.h"

#include <optional>

class GenerationSeedCursor
{
    std::string cursor;
public:
    explicit GenerationSeedCursor(std::string seed) : cursor(std::move(seed)) {}
    std::optional<std::string> next()
    {
        if (random_load_seed_checked(cursor) != RandomSeedResult::Success)
            return std::nullopt;
        std::string current = cursor;
        random_advance_seed();
        cursor = random_format_seed();
        return current;
    }
};

inline TestResult generation_collect_result(const GenerationResult &candidate, uint64_t case_id,
                                           TestResult outcome)
{
    if (outcome > TestResult::Passed)
        return outcome;
    if (!candidate.complete || candidate.case_id != case_id)
        return TestResult::OperatingSystemError;
    if (candidate.outcome > TestResult::Passed)
        return candidate.outcome;
    if (outcome == TestResult::Skipped || candidate.outcome == TestResult::Skipped
            || !candidate.ready || !candidate.all_workers_passed)
        return TestResult::Skipped;
    return TestResult::Passed;
}

inline std::string generation_format_row(const char *name, const std::string &seed,
                                         const GenerationResult &result)
{
    return std::string(name) + " seed=" + seed
            + " in=" + SandstoneCrossCheck::format_digest(result.input)
            + " out=" + SandstoneCrossCheck::format_digest(result.output) + '\n';
}

#endif
