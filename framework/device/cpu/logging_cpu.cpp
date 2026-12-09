/*
 * Copyright 2025 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sandstone.h"
#include "sandstone_p.h"
#include "logging_cpu.h"

#include <cinttypes>
#include <climits>
#include <map>

using SandstoneLogging::printf_log;
using SandstoneLogging::write_log;
using SandstoneLogging::write_log_line;

static constexpr const char *native_device_type(const cpu_info_t *info)
{
    switch (info->native_core_type) {
    case core_type_efficiency:
        return "e";
    case core_type_performance:
        return "p";
    case core_type_unknown:
        break;
    }
    return nullptr;
}

#if !SANDSTONE_NO_LOGGING

void KeyValuePairLogger::prepare_line_prefix()
{
    timestamp_prefix = log_timestamp();
    timestamp_prefix += test->id;
}

void KeyValuePairLogger::print(int tc)
{
    logging_printf(LOG_LEVEL_QUIET, "%s_result = %s\n", test->id,
                   testResult == TestResult::Skipped ? "skip" :
                   testResult == TestResult::Passed ? "pass" : "fail");

    if (testResult == TestResult::Skipped && !skipInMainThread) {
        logging_printf(LOG_LEVEL_QUIET, "%s_skip_category = %s\n", test->id, "Runtime");
        logging_printf(LOG_LEVEL_QUIET, "%s_skip_reason = %s\n", test->id,
                       "All CPUs skipped while executing 'test_run()' function, check log for details");
    } else if (testResult == TestResult::Skipped) {
        // skipped in the test_init()
        // FIXME: multiple main threads
        std::string init_skip_message = get_skip_message(-1);
        if (init_skip_message.size() > 0) {
            logging_printf(LOG_LEVEL_QUIET, "%s_skip_category = %s\n", test->id, char_to_skip_category(init_skip_message[0]));
            logging_printf(LOG_LEVEL_QUIET, "%s_skip_reason = ", test->id);
            std::string_view message(&init_skip_message[1], init_skip_message.size()-1);
            AbstractLogger::format_and_print_message(real_stdout_fd, message, false);
            if (file_log_fd != real_stdout_fd)
                AbstractLogger::format_and_print_message(file_log_fd, message, false);
        } else {
            logging_printf(LOG_LEVEL_QUIET, "%s_skip_category = %s\n", test->id, "Unknown");
            logging_printf(LOG_LEVEL_QUIET, "%s_skip_reason = %s\n", test->id,
                           "Unknown, check main thread message for details or use -vv option for more info");
        }
    }

    logging_printf(LOG_LEVEL_VERBOSE(1), "%s_seq = %d\n", test->id, tc);
    logging_printf(LOG_LEVEL_VERBOSE(1), "%s_quality = %s\n", test->id, quality_string(test));
    logging_printf(LOG_LEVEL_VERBOSE(1), "%s_description = %s\n", test->id, test->description);
    logging_printf(LOG_LEVEL_VERBOSE(1), "%s_pass_count = %d\n", test->id, pc);
    logging_printf(LOG_LEVEL_VERBOSE(2), "%s_virtualized = %s\n", test->id,
                   device_has_feature(cpu_feature_hypervisor) ? "yes" : "no");
    if (should_print_fail_info()) {
        logging_printf(LOG_LEVEL_VERBOSE(1), "%s_fail_percent = %.1f\n", test->id,
                       mixed_slice_fail_percent.value_or(100. * (thread_count() - pc) / thread_count()));
        logging_printf(LOG_LEVEL_VERBOSE(1), "%s_random_generator_state = %s\n", test->id,
                       random_format_seed().c_str());
        std::string fail_mask = build_failure_mask_for_topology(test);
        if (!has_replay_output_mismatch || !fail_mask.empty())
            logging_printf(LOG_LEVEL_VERBOSE(1), "%s_fail_mask = %s\n", test->id, fail_mask.c_str());
        if (std::string time = format_duration(earliest_fail); time.size())
            logging_printf(LOG_LEVEL_VERBOSE(1), "%s_earliest_fail_time = %s\n", test->id, time.c_str());
    }

    print_thread_messages();
    print_child_stderr();
    logging_flush();
}

void KeyValuePairLogger::print_thread_header(int fd, int thread, int device, const char *prefix)
{
    if (device < 0) {
        device = ~device;
        if (device == 0)
            write_log_line(file_log_fd, timestamp_prefix, "_messages_mainthread = \\");
        else
            printf_log(file_log_fd, "%s_messages_mainthread_%d = \\\n",
                    timestamp_prefix.c_str(), device);
        return;
    }

    const cpu_info_t *info = device_info + device;
    const HardwareInfo::PackageInfo *pkg = sApp->hwinfo.find_package_id(info->package_id);
    PerThreadData::Test *thr = sApp->test_thread_data(thread);
    if (thr->has_attributable_failure()) {
        std::string time = format_duration(thr->fail_time);
        printf_log(fd, "%s_thread_%d_fail_time = %s\n", prefix, thread, time.c_str());
        printf_log(fd, "%s_thread_%d_loop_count = %u\n", prefix, thread,
                   thr->inner_loop_count_at_fail);
    } else {
        printf_log(fd, "%s_thread_%d_loop_count = %u\n", prefix, thread,
                thr->inner_loop_count);
    }
    printf_log(fd, "%s_messages_thread_%d_cpu = %d\n", prefix, thread, info->cpu_number);
    printf_log(fd, "%s_messages_thread_%d_family_model_stepping = %02x-%02x-%02x\n", prefix, thread,
            sApp->hwinfo.family, sApp->hwinfo.model, sApp->hwinfo.stepping);
    printf_log(fd, "%s_messages_thread_%d_topology = phys %d, core %d, thr %d\n",
            prefix, thread, info->package_id, info->core_id, info->thread_id);
    printf_log(fd, "%s_messages_thread_%d_microcode =", prefix, thread);
    if (info->microcode)
        printf_log(fd, " 0x%" PRIx64, info->microcode);
    printf_log(fd, "\n%s_messages_thread_%d_ppin =",
            prefix, thread);
    if (pkg && pkg->ppin)
        printf_log(fd, " 0x%" PRIx64, pkg->ppin);
    printf_log(fd, "\n%s_messages_thread_%d = \\\n", prefix, thread);
}

void KeyValuePairLogger::print_thread_messages()
{
    auto doprint = [this](PerThreadData::Common *data, int thread, int device=-1) {
        LogMessagesFile r = maybe_mmap_log(data);
        bool want_print = data->has_failed() || sApp->shmem->cfg.verbosity >= 3;

        if (r.empty() && !data->has_failed() && sApp->shmem->cfg.verbosity < 3)
            return;           /* nothing to be printed, on any level */

        print_thread_header(file_log_fd, thread, device, timestamp_prefix.c_str());
        LogLevelVerbosity lowest_level =
                print_one_thread_messages_tdata(file_log_fd, data, r, LogLevelVerbosity::Max);

        if (file_log_fd != real_stdout_fd) {
            // print to stdout
            bool has_messages = lowest_level <= sApp->shmem->cfg.verbosity;
            if (want_print || has_messages)
                print_thread_header(real_stdout_fd, thread, device, test->id);
            if (has_messages)
                print_one_thread_messages_tdata(real_stdout_fd, data, r, sApp->shmem->cfg.verbosity);
        }

        munmap_and_truncate_log(data, r);
    };
    for_each_main_thread(doprint, slices.size());
    for_each_test_thread(doprint, slices.size());
}

void KeyValuePairLogger::print_child_stderr()
{
    print_child_stderr_common([this](int fd) {
        std::string_view prefix = test->id;
        if (fd == file_log_fd)
            prefix = timestamp_prefix.c_str();
        write_log_line(fd, prefix, "_strerr = \\");
    });
}

void TapFormatLogger::print(int tc)
{
    // build the ok / not ok line
    std::string extra;
    if (const char *qual = quality_string(test))
        extra = qual;

    const char *okstring = "not ok";
    switch (testResult) {
    case TestResult::Skipped:
        extra += "SKIP";
        if (skipInMainThread) {
            // FIXME: multiple main threads
            std::string init_skip_message = get_skip_message(-1);
            if (init_skip_message.size() != 0)
                extra += "(" + std::string(char_to_skip_category(init_skip_message[0])) +
                        " : " + init_skip_message.substr(1,init_skip_message.size()) + ")";
            else
                extra += "(Unknown: check main thread message for details or "
                            "use -vv option for more info)";
        } else {
            extra += "(Runtime: All CPUs skipped while executing 'test_run()' "
                     "function, check log for details)";
        }
        [[fallthrough]];
    case TestResult::Passed:
        okstring = "ok";
        break;
    case TestResult::Failed:
        break;          // no suffix necessary
    case TestResult::TimedOut:
        extra += "timed out";
        break;
    case TestResult::CoreDumped:
        extra += "Core Dumped: ";
        extra += format_status_code();
        break;
    case TestResult::OutOfMemory:
    case TestResult::Killed:
        extra += "Killed: ";
        extra += format_status_code();
        break;
    case TestResult::Interrupted:
        extra += "Interrupted";
        break;
    case TestResult::OperatingSystemError:
        extra += operating_system_error_reason();
        break;
    }

    std::string tap_line = stdprintf("%s %3i %s", okstring, tc, test->id);
    if (extra.size()) {
        static constexpr std::string_view separator = " # ";
        size_t newsize = std::max(tap_line.size(), size_t(31)) + separator.size() + extra.size();
        tap_line.reserve(newsize);
        if (tap_line.size() < 32)
            tap_line.resize(32, ' ');
        tap_line += separator;
        tap_line += extra;
        extra.clear();
    }

    logging_printf(loglevel(), "%s\n", tap_line.c_str());

    print_thread_messages();
    if (sApp->shmem->cfg.verbosity >= 1)
        print_child_stderr();

    if (file_terminator)
        write_log_line(file_log_fd, file_terminator);
    if (stdout_terminator)
        write_log_line(real_stdout_fd, stdout_terminator);

    logging_flush();
}

const char *TapFormatLogger::quality_string(const struct test *test)
{
    if (test->quality_level < 0)
        return "(alpha test) ";
    if (test->quality_level == TEST_QUALITY_BETA)
        return "(beta test) ";
    return nullptr;
}

std::string TapFormatLogger::format_status_code()
{
    std::string msg = crash_reason(childExitStatus);
    if (msg.empty()) {
        // format the number
#ifdef _WIN32
        msg = stdprintf("Child process caused error %#08x", childExitStatus.extra);
#else
        // probably a real-time signal
        msg = stdprintf("Child process died with signal %d", childExitStatus.extra);
#endif
    }
    return msg;
}

void TapFormatLogger::maybe_print_yaml_marker(int fd)
{
    static const char yamlseparator[] = " ---";
    auto &terminator = (fd == file_log_fd ? file_terminator : stdout_terminator);
    if (terminator)
        return;

    std::string_view nothing;
    terminator = yamlseparator;
    write_log_line(fd, yamlseparator,
            "\n  info: {version: ", program_version,
            ", timestamp: ", iso8601_time_now(Iso8601Format::WithoutMs),
            device_has_feature(cpu_feature_hypervisor) ? ", virtualized: true" : nothing,
            "}");
    if (std::string fail_info = fail_info_details(); !fail_info.empty())
        write_log(fd, fail_info.c_str(), fail_info.size());
}

void TapFormatLogger::print_thread_header(int fd, int thread, int device, LogLevelVerbosity verbosity)
{
    maybe_print_yaml_marker(fd);
    if (thread < 0) {
        int slice = ~thread;
        if (slice == 0)
            write_log_line(fd, "  Main thread:");
        else
            printf_log(fd, "  Main thread %d:\n", slice);
        return;
    }

    const cpu_info_t *info = device_info + device;
    std::string line = stdprintf("  Thread %d on CPU %d (pkg %d, core %d, thr %d, numa %d, module %d",
            thread, info->cpu_number, info->package_id, info->core_id,
            info->thread_id, info->numa_id, info->module_id);
    if (const char *type = native_device_type(info))
        line += stdprintf(", core_type: %s", type);

    const HardwareInfo::PackageInfo *pkg = sApp->hwinfo.find_package_id(info->package_id);
#ifdef __x86_64__
    line += stdprintf(", family/model/stepping %02x-%02x-%02x, microcode ", sApp->hwinfo.family, sApp->hwinfo.model,
                      sApp->hwinfo.stepping);
    if (info->microcode)
        line += stdprintf("%#" PRIx64, info->microcode);
    else
        line += "N/A";
    if (pkg && pkg->ppin)
        line += stdprintf(", PPIN %016" PRIx64 "):", pkg->ppin);
    else
        line += ", PPIN N/A):";
#else
    (void) pkg;
#endif

    write_log_line(fd, line);

    if (verbosity > 1) {
        PerThreadData::Test *thr = sApp->test_thread_data(thread);
        if (thr->has_attributable_failure()) {
            std::string time = format_duration(thr->fail_time);
            write_log_line(fd, "  - failed: { time: ", time,
                    ", loop-count: ", std::to_string(thr->inner_loop_count_at_fail),
                    " }");
        } else if (verbosity > 2) {
            write_log_line(fd, "  - loop-count: ", std::to_string(thr->inner_loop_count));
        }
    }
}

void TapFormatLogger::print_thread_messages()
{
    auto doprint = [this](PerThreadData::Common *data, int thread, int device=-1) {
        LogMessagesFile r = maybe_mmap_log(data);
        bool want_print = data->has_failed() || sApp->shmem->cfg.verbosity >= 3;

        bool skip_only = false;

        /* for main threads (negative ids), skip messages were already printed
         * in the result line. this is to avoid empty messages printed to the log.
         */
        if (thread < 0 && !want_print)
            skip_only = is_skip_only(r);
        if ((r.empty() || skip_only) && !want_print) {
            munmap_and_truncate_log(data, r);
            return;             /* nothing to be printed, on any level */
        }

        print_thread_header(file_log_fd, thread, device, LogLevelVerbosity::Max);
        LogLevelVerbosity lowest_level =
                print_one_thread_messages_tdata(file_log_fd, data, r, LogLevelVerbosity::Max);

        if (file_log_fd != real_stdout_fd) {
            // print to stdout
            bool has_messages = lowest_level <= sApp->shmem->cfg.verbosity;
            if (want_print || has_messages)
                print_thread_header(real_stdout_fd, thread, device, sApp->shmem->cfg.verbosity);
            if (has_messages)
                print_one_thread_messages_tdata(real_stdout_fd, data, r, sApp->shmem->cfg.verbosity);
        }

        munmap_and_truncate_log(data, r);
    };
    for_each_main_thread(doprint, slices.size());
    for_each_test_thread(doprint, slices.size());
}

void TapFormatLogger::print_child_stderr()
{
    print_child_stderr_common([this](int fd) {
        maybe_print_yaml_marker(fd);
        write_log_line(fd, "  stderr messages: |");
    });
}

namespace {
auto thread_core_spacing()
{
    // calculate the spacing so things align
    // Note: this assumes the topology won't change after the first time this
    // function is called.
    static const auto spacing = []() {
        struct { int logical, core; } result = { 1, 1 };
        int max_core_id = 0;
        int max_logical_id = 0;
        for (int i = 0; i < device_count(); ++i) {
            if (device_info[i].cpu_number > max_logical_id)
                max_logical_id = device_info[i].cpu_number;
            if (device_info[i].core_id > max_core_id)
                max_core_id = device_info[i].core_id;
        }
        if (max_logical_id > 9)
            ++result.logical;
        if (max_logical_id > 99)
            ++result.logical;
        if (max_logical_id > 999)
            ++result.logical;
        if (max_core_id > 9)
            ++result.core;
        if (max_core_id > 99)
            ++result.core;
        return result;
    }();
    return spacing;
}
} // end unnamed namespace

static std::string full_cpu_info(LogicalProcessor lp, LogLevelVerbosity verbosity, const cpu_info_t *info)
{
    assert(lp != LogicalProcessor::None);
    std::string line;
#ifdef _WIN32
    line = stdprintf("{ logical-group: %2u, logical: %2u",
                     // see win32/cpu_affinity.cpp
                     unsigned(lp) / 64u, unsigned(lp) % 64u);
#else
    line = stdprintf("{ logical: %*d", thread_core_spacing().logical, std::to_underlying(lp));
#endif

    if (info) {
        line += stdprintf(", package: %d, numa_node: %d, ", info->package_id, info->numa_id);
        if (info->die_id >= 0)
            line += stdprintf("die: %d, ", info->die_id);
        line += stdprintf("module: %*d, core: %*d, thread: %d",
                          thread_core_spacing().core, info->module_id,
                          thread_core_spacing().core, info->core_id, info->thread_id);
        if (const char *type = native_device_type(info))
            line += stdprintf(", core_type: %s", type);
        if (verbosity > 1) {
            auto add_value_or_null = [&line](const char *fmt, uint64_t value) {
                if (value)
                    line += stdprintf(fmt, value);
                else
                    line += "null";
            };
            const HardwareInfo::PackageInfo *pkg = sApp->hwinfo.find_package_id(info->package_id);
#ifdef __x86_64__
            line += stdprintf(", family: %d, model: %#02x, stepping: %d, microcode: ",
                              sApp->hwinfo.family, sApp->hwinfo.model, sApp->hwinfo.stepping);
            add_value_or_null("%#" PRIx64, info->microcode);
            line += ", ppin: ";
            add_value_or_null("\"%016" PRIx64 "\"", pkg ? pkg->ppin : 0);   // string to prevent loss of precision
#else
            (void) pkg;
            (void) add_value_or_null;
#endif
        }
    }
    line += " }";
    return line;
}

std::string AbstractLogger::thread_id_header_for_device(int thread, LogLevelVerbosity verbosity)
{
    const cpu_info_t *info = device_info + thread;
    return full_cpu_info(LogicalProcessor(info->cpu_number), verbosity, info);
}

std::string AbstractLogger::thread_id_header_for_cpu(LogicalProcessor lp, int device, LogLevelVerbosity verbosity)
{
    cpu_info_t *info = nullptr;

    // is this the correct info?
    if (cpu_info[device].cpu_number == int(lp)) {
        info = cpu_info + device;
    } else {
        // see if we can find the full information about this CPU
        for (int i = 0; !info && i < device_count(); ++i) {
            if (cpu_info[i].cpu_number == int(lp))
                info = cpu_info + i;
        }
    }

    return full_cpu_info(lp, verbosity, info);
}

void AbstractLogger::print_thread_header_for_device(int fd, PerThreadData::Test *thr)
{
    if (std::isfinite(thr->effective_freq_mhz)) {
        printf_log(fd, "%s    freq_mhz: %.1f\n", indent_spaces().data(), thr->effective_freq_mhz);
    }
}

void AbstractLogger::print_fixed_for_device()
{
    double freqs = 0.0;
    int cpus_measured = 0;
    for_each_test_thread([&](const PerThreadData::Test *data, int) {
        if (!data->has_skipped()) {
            freqs += data->effective_freq_mhz;
            ++cpus_measured;
        }
    });

    const double freq_avg = freqs / cpus_measured;
    if (std::isfinite(freq_avg) && freq_avg != 0.0)
        logging_printf(LOG_LEVEL_VERBOSE(1), "  avg-freq-mhz: %.1f\n", freq_avg);
}

void AbstractLogger::device_print_extra_info()
{
    constexpr int cache_levels = sizeof(cpu_info_t::cache) / sizeof(cpu_info_t::cache[0]);
    std::span<const cpu_info_t> infos(device_info, sApp->device_count);

    struct InstanceInfo {
        int cache_instruction = -1;
        int cache_data = -1;
        // assumption: the instances are stored contiguously
        int starting_cpu = INT_MAX;
        int count = 0;
        bool is_unified = false;
    };

    logging_printf(LOG_LEVEL_VERBOSE(1), "cache-info:\n");
    bool any_cache_levels = false;

    for (int level = 0; level < cache_levels; ++level) {
        // Group the logical processors by which physical cache instance they
        // share at this level, so we can count the instances and their sizes.
        std::map<int, InstanceInfo> instances;
        for (const cpu_info_t &info : infos) {
            const cache_info_t &c = info.cache[level];
            if (c.cache_instruction < 0 && c.cache_data < 0)
                continue;
            InstanceInfo &inst = instances[c.id];
            inst.cache_instruction = c.cache_instruction;
            inst.cache_data = c.cache_data;
            inst.is_unified = c.is_unified;
            inst.starting_cpu = std::min(inst.starting_cpu, info.cpu_number);
            ++inst.count;
        }
        if (instances.empty())
            continue;

        const InstanceInfo &rep = instances.begin()->second;
        logging_printf(LOG_LEVEL_VERBOSE(1), "  L%d:\n", level + 1);
        if (rep.is_unified)
            logging_printf(LOG_LEVEL_VERBOSE(1), "    size: { unified: %d }\n", rep.cache_data);
        else
            logging_printf(LOG_LEVEL_VERBOSE(1), "    size: { instruction: %d, data: %d }\n",
                           rep.cache_instruction, rep.cache_data);

        if (level == cache_levels - 1) {
            logging_printf(LOG_LEVEL_VERBOSE(1), "    breakdown:\n");
            for (const auto &[id, inst] : instances) {
                int size = inst.is_unified ? inst.cache_data
                        : std::max(inst.cache_instruction, 0) + std::max(inst.cache_data, 0);
                logging_printf(LOG_LEVEL_VERBOSE(1),
                               "    - { size: %d, starting_cpu: %d, count: %d }\n",
                               size, inst.starting_cpu, inst.count);
            }
        } else {
            // unnecessary information (for now)
            // logging_printf(LOG_LEVEL_VERBOSE(1), "    instances: %zu\n", instances.size());
        }

        any_cache_levels = true;
    }
    if (!any_cache_levels) {
        // print an empty map to satisy the schema requirements
        logging_printf(LOG_LEVEL_VERBOSE(1), "  {}\n");
    }
}

#endif // !SANDSTONE_NO_LOGGING

void dump_device_state(std::string& out, int)
{
    // prepend only if there is anything to print
    if (out.size()) {
        out.insert(0, "Registers:\n");
    }
}
