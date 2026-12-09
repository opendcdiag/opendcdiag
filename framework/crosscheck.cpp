/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "crosscheck.h"
#include "logging.h"
#include "sandstone_p.h"

#include <cstdlib>
#include <sched.h>
#include <string>
#include <vector>

namespace SandstoneCrossCheck {

void invalid_operation(const char *reason)
{
    if (sApp->is_child_process()) {
        log_message_preformatted(thread_num, LOG_LEVEL_QUIET,
                stdprintf(SANDSTONE_LOG_ERROR "Cross-check invalid execution: %s", reason));
    } else {
        logging_printf(LOG_LEVEL_QUIET, "# Cross-check invalid execution: %s\n", reason);
    }
    abort();
}

static void require_context([[maybe_unused]] const char *name)
{
#ifndef NDEBUG
    if (sApp->is_main_process()
            && sApp->current_fork_mode() != SandstoneApplication::ForkMode::no_fork)
        invalid_operation("cross-check APIs require process-local test execution");
    assert(current_test());
    assert(name && *name);
#endif
}

CrossCheckState &input_state_for_set(const char *name)
{
    CrossCheckState &state = sApp->crosscheck_state;
    require_context(name);
    assert(sApp->test_phase == SandstoneApplication::TestPhase::Init);
    if (state.inputs.contains(name))
        invalid_operation("input name already set in this attempt");
    return state;
}

const CapturedSlot &lookup_input(const char *name, const void *type_token)
{
    const CrossCheckState &state = sApp->crosscheck_state;
    require_context(name);
    assert(sApp->test_phase == SandstoneApplication::TestPhase::Init
            || sApp->test_phase == SandstoneApplication::TestPhase::Run
            || sApp->test_phase == SandstoneApplication::TestPhase::Cleanup);
    auto it = state.inputs.find(name);
    if (it == state.inputs.end())
        invalid_operation("input was not set in this attempt");
    if (it->second.type_token != type_token)
        invalid_operation("input key has a different element type");
    return it->second;
}

OutputSubmission output_state_for_submission(const char *name)
{
    require_context(name);
    [[maybe_unused]] bool is_init = sApp->test_phase == SandstoneApplication::TestPhase::Init;
    assert(is_init || (sApp->test_phase == SandstoneApplication::TestPhase::Run && thread_num >= 0));
    size_t thread = is_init ? 0 : size_t(thread_num);
    return sApp->crosscheck_state.output_submission(thread, name, thread_num);
}

static int current_device([[maybe_unused]] LogicalProcessor cpu, [[maybe_unused]] int worker)
{
#ifdef SANDSTONE_DEVICE_CPU
    for (int device = 0; device < device_count(); ++device) {
        if (LogicalProcessor(device_info[device].cpu_number) == cpu)
            return device;
    }
    invalid_operation("completion CPU is outside the selected slice");
#else
    // Accelerator workers retain their assigned endpoint/tile or WQ identity.
    assert(worker < device_count());
    return worker < 0 ? 0 : worker;
#endif
}

void finish_thread()
{
    auto &outputs = sApp->crosscheck_state.thread_outputs[thread_num];
    if (outputs.snapshots.empty())
        return;
    outputs.completion_cpu = LogicalProcessor(sched_getcpu());
    current_device(outputs.completion_cpu, thread_num);
}

static std::string device_description([[maybe_unused]] int device)
{
#if SANDSTONE_NO_LOGGING
    return {};
#else
    return AbstractLogger::thread_id_header_for_device(device, LOG_LEVEL_VERBOSE(2));
#endif
}

static int thread_device(size_t thread)
{
    const auto &outputs = sApp->crosscheck_state.thread_outputs[thread];
    return current_device(outputs.completion_cpu, int(thread));
}

static LogicalProcessor thread_cpu(size_t thread)
{
    const auto &outputs = sApp->crosscheck_state.thread_outputs[thread];
    return outputs.completion_cpu;
}

static std::string thread_description(const OutputVote &vote)
{
    return stdprintf("thread %zu: ", vote.thread) + (vote.slot->first_worker == -1
            ? "init" : device_description(thread_device(vote.thread)));
}

static std::string format_crosscheck_mismatch(const std::map<std::string, YamlFormatter::SimpleValue> &values)
{
    // The mismatch formatter treats everything after the headline as YAML details.
    return "Cross-check output mismatch\n" + format_yaml(values);
}

void check_output_submission(const OutputSubmission &submission, const void *actual)
{
    const auto &expected = submission.snapshot();
    auto cpu = LogicalProcessor(sched_getcpu());
    logging_mark_crosscheck_failed(thread_num, cpu);
    std::string placement;
#if defined(SANDSTONE_DEVICE_CPU) && !SANDSTONE_NO_LOGGING
    placement = AbstractLogger::thread_id_header_for_cpu(cpu, 0, LOG_LEVEL_VERBOSE(2));
#else
    placement = device_description(thread_num < 0 ? 0 : thread_num);
#endif
    std::string description = format_crosscheck_mismatch({
        { "output", submission.name },
        { "thread", uint64_t(submission.thread_index) },
        { "first_submission_thread", expected.first_worker },
        { "device_description", placement },
        { "host_cpu", int(cpu) },
        { "placement_description", std::string_view("mismatch detection/submission placement") },
        { "comparison_description", std::string_view("later submission vs first submission") },
        { "first_description", expected.description },
    });
    _memcmp_fail_report(actual, expected.storage.get(), expected.bytes().size(), expected.type,
                        "%s", description.c_str());
}

bool verify_replay_inputs()
{
    if (!sApp->shmem->cfg.has_replay)
        return true;
    const auto &expected = sApp->shmem->cfg.replay_input_digest;
    Digest actual;
    if (!hash_captured_map(sApp->crosscheck_state.inputs, actual.data())) {
        log_message_preformatted(-1, LOG_LEVEL_QUIET, "E> Replay input SHA-256 digest error");
        sApp->main_thread_data()->thread_flags |=
                uint32_t(PerThreadData::Common::Flag::ReplayActivationRejected);
        return false;
    }
    if (actual == expected)
        return true;
    if (sApp->shmem->cfg.ud_on_failure)
        ud2();
    logging_mark_thread_failed(-1);
    log_message_preformatted(-1, LOG_LEVEL_QUIET,
                             stdprintf("E> Replay input mismatch: expected %s, actual %s",
                                       format_digest(expected).c_str(), format_digest(actual).c_str()));
    return false;
}

static VerificationResult verify_replay_outputs()
{
    const auto &expected = sApp->shmem->cfg.replay_output_digest;
    const auto &thread_outputs = sApp->crosscheck_state.thread_outputs;
    bool mismatch = false;
    for (int thread = 0; thread < sApp->thread_count; ++thread) {
        if (sApp->test_thread_data(thread)->thread_state.load(std::memory_order_relaxed) != thread_succeeded)
            continue;
        Digest actual;
        if (!hash_captured_map(thread_outputs[thread].snapshots, actual.data())) {
            logging_report_replay_output(
                    stdprintf("Replay output SHA-256 digest error (test thread %d)", thread),
                    { { "thread", thread } });
            return VerificationResult::ReplayOutputDigestError;
        }
        if (actual != expected) {
            auto expected_hex = format_digest(expected);
            auto actual_hex = format_digest(actual);
            logging_report_replay_output(
                    stdprintf("Replay output mismatch: expected %s, actual %s (test thread %d)",
                              expected_hex.c_str(), actual_hex.c_str(), thread),
                    { { "thread", thread }, { "expected", expected_hex }, { "actual", actual_hex } });
            mismatch = true;
        }
    }
    if (mismatch) {
        sApp->main_thread_data()->thread_flags |= uint32_t(PerThreadData::Common::Flag::ReplayOutputMismatch);
        return VerificationResult::Failed;
    }
    return VerificationResult::Complete;
}

VerificationResult verify_outputs()
{
    const auto &state = sApp->crosscheck_state;
    assert(sApp->test_phase == SandstoneApplication::TestPhase::Framework);
    bool preexisting_failure = sApp->main_thread_data()->has_failed();
    int successful_workers = 0;
    for (int worker = 0; worker < sApp->thread_count; ++worker) {
        auto *thread = sApp->test_thread_data(worker);
        preexisting_failure |= thread->has_failed();
        if (thread->thread_state.load(std::memory_order_relaxed) == thread_succeeded)
            ++successful_workers;
    }
    if (preexisting_failure)
        return VerificationResult::Failed;
    if (successful_workers == 0)
        return VerificationResult::Complete;
    // Classification of every name precedes reporting, which changes worker outcomes.
    const auto conclusions = state.classify_outputs();
    // Persist attribution before a callback can interrupt reporting a later name.
    for (const auto &result : conclusions) {
        if (result.has_type_or_count_mismatch || result.groups.size() < 2)
            continue;
        if (result.majority_group < 0)
            sApp->main_thread_data()->thread_flags |= uint32_t(PerThreadData::Common::Flag::CrossCheckNoMajority);
        for (size_t group = 0; group < result.groups.size(); ++group) {
            if (int(group) != result.majority_group) {
                for (const auto &vote : result.groups[group])
                    logging_mark_crosscheck_failed(vote.slot->first_worker, thread_cpu(vote.thread));
            }
        }
    }
    bool has_data_mismatch = false;
    bool has_incompatible_outputs = false;
    for (const auto &result : conclusions) {
        if (result.has_type_or_count_mismatch) {
            has_incompatible_outputs = true;
            log_message_preformatted(result.groups.front().front().slot->first_worker, LOG_LEVEL_QUIET,
                    "E> Cross-check output '" + std::string(result.name) + "': element type or count mismatch");
            continue;
        }
        size_t submitted_threads = 0;
        for (const auto &group : result.groups)
            submitted_threads += group.size();
        if (submitted_threads == 1)
            log_info("Cross-check output '%s': one test thread submitted; no deferred comparison",
                     result.name.data());
        if (result.groups.size() < 2)
            continue;
        std::string membership;
        for (size_t group = 0; group < result.groups.size(); ++group) {
            membership += stdprintf("; value class %zu:", group);
            for (const auto &vote : result.groups[group])
                membership += " [" + thread_description(vote) + "]";
        }
        for (size_t group = 0; group < result.groups.size(); ++group) {
            if (int(group) == result.majority_group)
                continue;
            size_t reference_group = result.majority_group >= 0
                    ? size_t(result.majority_group) : (group == 0 ? 1 : 0);
            const auto &reference = result.groups[reference_group].front();
            for (const auto &vote : result.groups[group]) {
                std::map<std::string, YamlFormatter::SimpleValue> details = {
                    { "output", result.name },
                    { "thread", uint64_t(vote.thread) },
                    { "first_submission_thread", vote.slot->first_worker },
                    { "value_class", uint64_t(group) },
                    { "comparison_description", std::string_view(result.majority_group >= 0
                            ? "strict majority baseline (not proven correct)"
                            : "no strict majority; conflicting peer") },
                    { "reference_thread", uint64_t(reference.thread) },
                    { "reference_value_class", uint64_t(reference_group) },
                    { "value_classes_description", membership },
                    { "first_description", vote.slot->description },
                };
                if (vote.slot->first_worker == -1) {
                    details.emplace("placement_description", std::string_view("init output; possible software bug"));
                } else {
                    details.emplace("device_description", device_description(thread_device(vote.thread)));
                    details.emplace("host_cpu", int(thread_cpu(vote.thread)));
                    details.emplace("placement_description", std::string_view("test thread completion CPU/device"));
                }
                if (reference.slot->first_worker == -1) {
                    details.emplace("reference_placement_description", std::string_view("init output"));
                } else {
                    details.emplace("reference_device_description", device_description(thread_device(reference.thread)));
                    details.emplace("reference_host_cpu", int(thread_cpu(reference.thread)));
                }
                std::string description = format_crosscheck_mismatch(details);
                logging_report_crosscheck_failure(vote.slot->first_worker, description, reference.slot,
                                                   vote.slot, thread_cpu(vote.thread));
                has_data_mismatch = true;
            }
        }
    }
    if (has_data_mismatch)
        return VerificationResult::Failed;
    if (has_incompatible_outputs)
        return VerificationResult::Invalid;
    if (sApp->generating && successful_workers == sApp->thread_count && !conclusions.empty()) {
        for (const auto &result : conclusions) {
            if (result.groups.front().size() != size_t(sApp->thread_count)) {
                log_error("Cross-check output '%s': incomplete test-thread submissions for reference generation",
                          result.name.data());
                return VerificationResult::Failed;
            }
        }
        if (!state.inputs.empty()) {
            if (!hash_captured_map(state.thread_outputs[0].snapshots,
                                   sApp->generation_result->output.data())) {
                log_message_preformatted(-1, LOG_LEVEL_QUIET,
                                         SANDSTONE_LOG_ERROR "Generation SHA-256 digest error");
                return VerificationResult::Failed;
            }
            sApp->generation_result->ready = true;
        }
    }
    return sApp->shmem->cfg.has_replay_output ? verify_replay_outputs() : VerificationResult::Complete;
}

} // namespace SandstoneCrossCheck

#define CROSSCHECK_INPUT_GLUE(ctype, tag, suffix) \
    extern "C" void _crosscheck_set_input_##suffix(const char *name, const ctype *data, \
                                                size_t count, const char *description) \
    { \
        set_input(SandstoneCrossCheck::InputKey<ctype>{name}, data, count, description); \
    } \
    extern "C" CrossCheckInputView _crosscheck_get_input_##suffix(const char *name) \
    { \
        auto view = get_input(SandstoneCrossCheck::InputKey<ctype>{name}); \
        return {view.data(), view.size()}; \
    }
SANDSTONE_SCALAR_TYPES(CROSSCHECK_INPUT_GLUE)
#undef CROSSCHECK_INPUT_GLUE

#define CROSSCHECK_OUTPUT_GLUE(ctype, tag, suffix) \
    extern "C" void _crosscheck_submit_output_##suffix(const char *name, const ctype *data, \
                                                    size_t count, const char *description) \
    { \
        submit_output(SandstoneCrossCheck::OutputKey<ctype>{name}, data, count, description); \
    }
SANDSTONE_SCALAR_TYPES(CROSSCHECK_OUTPUT_GLUE)
#undef CROSSCHECK_OUTPUT_GLUE
