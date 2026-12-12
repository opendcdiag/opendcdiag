/**
 * @file
 *
 * @copyright
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 *
 * @test smi_count
 *
 * This test reports, per CPU, the number of SMI (System Management Interrupts) that occurred
 * since the previous check (since sandstone startup for the first check). It is designed to run
 * after all regular tests have completed. It never fails; it logs the changes in an informational
 * message. It requires access to the MSR interface (/dev/cpu/N/msr) and skips if it cannot read
 * the first CPU's startup count. It reports changes only between consecutive readable samples.
 */

#include "sandstone_p.h"

#include "interrupt_monitor.hpp"

#include <cinttypes>
#include <unordered_set>
#include <vector>

namespace {
struct SmiSample {
    uint64_t count;
    int cpu_number;
    bool valid;
};

// Only the scheduler accesses the samples.
std::vector<SmiSample> &smi_counts()
{
    static std::vector<SmiSample> counts;
    return counts;
}

int initialize_smi_counts(struct test *)
{
    std::unordered_set<int> seen_cpus;
    for (int i = 0, count = device_count(); i < count; ++i) {
        int cpu_number = device_info[i].cpu_number;
        if (!seen_cpus.insert(cpu_number).second)
            continue;

        auto sample = InterruptMonitor::count_smi_events(cpu_number);
        if (!sample && i == 0) {
            log_skip(RuntimeSkipCategory, "Could not read msr");
            return EXIT_SKIP;
        }
        smi_counts().push_back({ sample.value_or(0), cpu_number, sample.has_value() });
    }
    return EXIT_SUCCESS;
}

int smi_count_init(struct test *)
{
    std::string differences;
    for (SmiSample &sample : smi_counts()) {
        auto current_count = InterruptMonitor::count_smi_events(sample.cpu_number);
        if (current_count && sample.valid && *current_count != sample.count)
            differences += stdprintf("\n%" PRIu64 " new SMI detected cpu_number %d",
                                     *current_count - sample.count, sample.cpu_number);
        sample.count = current_count.value_or(0);
        sample.valid = current_count.has_value();
    }
    // Keep reports for all CPUs within the scheduler thread's message limit.
    if (!differences.empty())
        log_platform_message(SANDSTONE_LOG_INFO "SMI count difference detected:%s", differences.c_str());
    return EXIT_SUCCESS;
}
} // end anonymous namespace

DECLARE_MANUAL_TEST(smi_count, "Counts SMI events")
    .groups = DECLARE_TEST_GROUPS(&group_postexec),
    .test_preinit = initialize_smi_counts,
    .test_init = smi_count_init,
    .desired_duration = -1,
    .fracture_loop_count = -1,
    .quality_level = InterruptMonitor::InterruptMonitorWorks ? TEST_QUALITY_PROD : TEST_QUALITY_SKIP,
    .flags = test_in_parent,
END_DECLARE_TEST
