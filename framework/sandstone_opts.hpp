/*
 * Copyright 2025 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef INC_SANDSTONE_OPTS_H
#define INC_SANDSTONE_OPTS_H

#include "sandstone_tests.h"

enum class Action {
    list_tests,
    list_group,
    dump_cpu_info,
    version,
    exit,
    run,
};

struct ProgramOptions {
    Action action = Action::run; // action to be taken after cmdline parsing is done, default: run tests

    const char* seed = nullptr;
    int max_cores_per_slice = 0;
    int device_count = -1;
    ThreadRatio thread_ratio = 1.0f;
    bool fatal_errors = false;
    enum class ListMode : uint8_t {
        // action must be list_tests for these
        WithDescription,
        RawTestIds,
        RawTests,
        RawGroups,
    } list_test_mode = {};
    const char* on_hang_arg = nullptr;
    const char* on_crash_arg = nullptr;
    std::vector<const char*> deviceset;
    std::vector<const char *> ulog_args;
    bool idxd_default_config = false;

    std::string list_group_name; // for list_group

    // test selection
    std::vector<std::string> enabled_tests;
    std::vector<std::string> disabled_tests;
    const char *test_list_file_path = nullptr;
    const char *generate_test_list_file_path = nullptr;

    struct test_set_cfg test_set_config = {
        .ignore_unknown_tests = false,
        .randomize = false,
        .cycle_through = false,
    };
    const char *builtin_test_list_name = nullptr;

    bool test_tests = false;

    int parse(int argc, char** argv, SandstoneApplicationConfig* app_cfg);

    // for RestrictedCommandLine put it here to enable code elimination
    void apply_restrictions() {
        seed = nullptr;
        max_cores_per_slice = 0;
        device_count = -1;
        fatal_errors = true;
        on_hang_arg = nullptr;
        on_crash_arg = nullptr;
        builtin_test_list_name = "auto";
    }

    TestConfig shmem_cfg;
};

inline int parse_cmdline(int argc, char** argv, SandstoneApplicationConfig* app_cfg, ProgramOptions& opts) {
    auto ret = opts.parse(argc, argv, app_cfg);
    if constexpr (SandstoneConfig::RestrictedCommandLine) {
        opts.apply_restrictions(); // enable code elimination
    }
    return ret;
}

#endif /* INC_SANDSTONE_OPTS_H */
