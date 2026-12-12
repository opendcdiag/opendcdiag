/**
 * @file
 *
 * @copyright
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 *
 * @test @b mce_check
 * @parblock
 * This test checks the number of Machine Check Events that the
 * system has reported and compares it against the previous check (against the
 * startup counts for the first check). It fails if it detects new events.
 *
 * The purpose of this is to report that a new machine check event was
 * logged during the interval. It is designed to run after all regular tests
 * have completed.
 *
 * This check observes platform events. It does not identify which test, if
 * any, triggered an event.
 * @endparblock
 */

#include "sandstone_p.h"
#include "interrupt_monitor.hpp"

#include <cassert>

#if defined(__linux__) && defined(__x86_64__)
#include <vector>

namespace {
std::vector<uint32_t> &mce_counts_at_start()
{
    static std::vector<uint32_t> counts;
    return counts;
}

// Only the first test thread updates the baseline during a check.
std::vector<uint32_t> &mce_counts_at_last_check()
{
    static std::vector<uint32_t> counts;
    return counts;
}
uint64_t last_thermal_event_count;

int mce_check_preinit(struct test *test)
{
    (void) test;
    last_thermal_event_count = InterruptMonitor::count_thermal_events();
    mce_counts_at_start() = InterruptMonitor::get_mce_interrupt_counts();
    mce_counts_at_last_check() = mce_counts_at_start();
    return EXIT_SUCCESS;
}

int mce_check_run(struct test *test, int thread)
{
    int errorcount = 0;
    (void) test;
    if (thread != 0)
        return EXIT_SUCCESS;

    std::vector<uint32_t> counts = InterruptMonitor::get_mce_interrupt_counts();

    auto &previous_counts = mce_counts_at_last_check();
    if (counts.size() != previous_counts.size()) {
        report_fail_msg("Number of CPUs changed during execution, test is not valid.");
        return EXIT_FAILURE;
    }

    std::vector<uint32_t> differences(counts.size());
    for (size_t i = 0; i < counts.size(); ++i)
        differences[i] = counts[i] - previous_counts[i];

    // set up for the next iteration (in case there's one)
    previous_counts = std::move(counts);

    // check the CPUs we were running tests on
    for (int i = 0; i < thread_count(); ++i) {
        // translate our thread number to the OS CPU number
        int cpu = device_info[i].cpu_number;
        assert(cpu < int(differences.size()));

        if (differences[cpu] != 0) {
            log_message(i, SANDSTONE_LOG_ERROR "MCE detected (%u new interrupts)",
                        differences[cpu]);
            differences[cpu] = 0;
            ++errorcount;
        }
    }

    // check if there's any CPU that reported an MCE but we weren't testing on
    for (size_t i = 0; i < differences.size(); ++i) {
        if (differences[i] != 0) {
            log_message(-1, SANDSTONE_LOG_ERROR "MCE detected on OS CPU %zu that wasn't part of the test set"
                        " (%u new interrupts)",
                        i, differences[i]);
            ++errorcount;
        }
    }

    if (errorcount)
        log_platform_message(SANDSTONE_LOG_ERROR "MCE interrupts detected on %d CPUs", errorcount);

    uint64_t thermal_now = InterruptMonitor::count_thermal_events();
    if (thermal_now != last_thermal_event_count) {
        log_platform_message(SANDSTONE_LOG_WARNING "Thermal events detected (%zu new events).",
                             size_t(thermal_now - last_thermal_event_count));
        last_thermal_event_count = thermal_now;
    }

    return errorcount;
}
}

bool InterruptMonitor::observed_mce_events()
{
    const auto &startup_counts = mce_counts_at_start();
    if (startup_counts.empty())
        return false;

    auto counts = get_mce_interrupt_counts();
    return counts.size() == startup_counts.size() && counts != startup_counts;
}
#endif

#if !defined(__linux__) || !defined(__x86_64__)
// no MCE test outside Linux
static_assert(!InterruptMonitor::InterruptMonitorWorks);
#endif

DECLARE_MANUAL_TEST(mce_check, "Machine Check Exceptions/Events count")
        .groups = DECLARE_TEST_GROUPS(&group_postexec),
#if defined(__linux__) && defined(__x86_64__)
        .test_preinit = mce_check_preinit,
        .test_run = mce_check_run,
        .desired_duration = -1,
        .fracture_loop_count = -1,
        .quality_level = TEST_QUALITY_PROD,
        .flags = test_schedule_sequential | test_in_parent,
#else
        .quality_level = TEST_QUALITY_SKIP,
#endif // __linux__ && __x86_64__
END_DECLARE_TEST

// Do not convert to use the test declaration macros - read above
