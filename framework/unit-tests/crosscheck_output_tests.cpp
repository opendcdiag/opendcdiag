/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "crosscheck.h"
#include "crosscheck_output_peer.hpp"
#include "fp_vectors/Floats.h"
#include "sandstone_config.h"

#if SANDSTONE_SSL_BUILD
#include "sandstone_ssl.h"
#endif

#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <list>
#include <set>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "gtest/gtest.h"

namespace SandstoneCrossCheck {
[[noreturn]] void invalid_operation(const char *reason)
{
    // Preserve the reason so death tests distinguish API misuse from a bad-data read.
    std::fputs(reason, stderr);
    std::abort();
}
}

namespace {
using namespace SandstoneCrossCheck;
using namespace SandstoneDataDetails;

template <typename T>
concept CanDeclareOutput = requires { typename OutputKey<T>; };

template <typename T, typename P>
concept CanSubmitOutputPointer = requires(OutputKey<T> tag, P pointer) {
    submit_output(tag, pointer, size_t(1), nullptr);
};

template <typename T, typename R>
concept CanSubmitOutputRange = requires(OutputKey<T> tag, const R &range) {
    submit_output(tag, range, nullptr);
};

static_assert(CanDeclareOutput<uint32_t>);
static_assert(CanDeclareOutput<Float32>);
static_assert(!CanDeclareOutput<void>);
static_assert(!CanDeclareOutput<const uint32_t>);
static_assert(!CanDeclareOutput<volatile uint32_t>);
static_assert(CanSubmitOutputPointer<uint32_t, uint32_t *>);
static_assert(CanSubmitOutputPointer<uint32_t, const uint32_t *>);
static_assert(!CanSubmitOutputPointer<uint8_t, bool *>);
static_assert(!CanSubmitOutputPointer<uint32_t, void *>);
static_assert(!CanSubmitOutputPointer<uint32_t, volatile uint32_t *>);
static_assert(CanSubmitOutputRange<uint32_t, std::vector<uint32_t>>);
static_assert(CanSubmitOutputRange<uint32_t, const uint32_t[3]>);
static_assert(CanSubmitOutputRange<Float32, std::span<const Float32>>);
static_assert(!CanSubmitOutputRange<Float32, std::span<const float>>);
static_assert(!CanSubmitOutputRange<uint32_t, std::span<volatile uint32_t>>);
static_assert(!CanSubmitOutputRange<uint32_t, std::list<uint32_t>>);
static_assert(!CanSubmitOutputRange<bool, std::vector<bool>>);

constexpr LogicalProcessor CpuB{99};

constexpr std::array<uint32_t, 5> FLOAT_BITS = {0, 0x80000000, 0x7fc12345, 0x7fc54321, 0x7f812345};

std::array<long double, 4> long_double_values()
{
    return {0.L, -0.L, std::numeric_limits<long double>::quiet_NaN(),
            std::numeric_limits<long double>::signaling_NaN()};
}

int released_captures;

void count_capture_release(const void *ptr)
{
    ++released_captures;
    delete[] static_cast<const uint32_t *>(ptr);
}

template<typename T>
const CapturedSlot *record_output(CrossCheckState &state, size_t thread, const char *name, const T *data,
                          size_t count, const char *description, int worker = -2)
{
    return state.output_submission(thread, name, worker == -2 ? int(thread) : worker)
            .submit(data, count, description);
}

TEST(CrossCheckOutput, InitAndThreadZeroShareImmutableSnapshot)
{
    CrossCheckState state;
    state.reset(2);
    {
        std::vector<uint32_t> source = {11, 22, 33};
        std::string name = "words", description = "first description";
        EXPECT_EQ(record_output(state, 0, name.c_str(), source.data(), source.size(),
                                description.c_str(), -1), nullptr);
        source.assign(3, 99);
        name.assign("changed");
        description.assign("changed");
    }
    const uint32_t equal[] = {11, 22, 33}, different[] = {1, 2, 3};
    const auto &slot = *state.thread_outputs[0].find("words");
    const void *storage = slot.storage.get();
    EXPECT_EQ(record_output(state, 0, "words", equal, 3, "replacement", 0), &slot);
    auto submission = state.output_submission(0, "words", 0);
    EXPECT_EQ(submission.submit(different, 3, nullptr), &slot);
    EXPECT_EQ(&submission.snapshot(), &slot);
    EXPECT_EQ(compare_output(submission.snapshot(), different, 3), OutputMatch::DataMismatch);
    EXPECT_EQ(slot.storage.get(), storage);
    EXPECT_EQ(slot.description, "first description");
    EXPECT_EQ(slot.first_worker, -1);
    EXPECT_EQ(state.thread_outputs[0].snapshots.size(), 1);
    EXPECT_TRUE(state.thread_outputs[1].snapshots.empty());
    const auto results = state.classify_outputs();
    ASSERT_EQ(results.size(), 1);
    ASSERT_EQ(results[0].groups.size(), 1);
    EXPECT_EQ(results[0].groups[0].size(), 1); // Init adds no separate vote.
    EXPECT_EQ(record_output(state, 0, "other", equal, 3, nullptr), nullptr);
    EXPECT_EQ(&submission.snapshot(), &slot);
    EXPECT_EQ(compare_output(submission.snapshot(), equal, 3), OutputMatch::Equal);
    EXPECT_EQ(state.classify_outputs().size(), 2);
}

TEST(CrossCheckOutput, InitAndThreadZeroAddOneVoteToThreeThreadMajority)
{
    CrossCheckState state;
    state.reset(3);
    const uint32_t a = 1, b = 2;
    EXPECT_EQ(record_output(state, 0, "words", &a, 1, "init", -1), nullptr);
    EXPECT_EQ(record_output(state, 0, "words", &a, 1, "worker zero", 0),
              state.thread_outputs[0].find("words"));
    record_output(state, 1, "words", &b, 1, nullptr, 1);
    record_output(state, 2, "words", &b, 1, nullptr, 2);
    const auto results = state.classify_outputs();
    ASSERT_EQ(results.size(), 1);
    const auto &result = results[0];
    ASSERT_EQ(result.groups.size(), 2);
    ASSERT_GE(result.majority_group, 0);
    const auto &majority = result.groups[result.majority_group];
    ASSERT_EQ(majority.size(), 2);
    EXPECT_EQ(majority[0].thread, 1);
    EXPECT_EQ(majority[1].thread, 2);
    const auto &outliers = result.groups[1 - result.majority_group];
    ASSERT_EQ(outliers.size(), 1);
    EXPECT_EQ(outliers[0].thread, 0);
    EXPECT_EQ(outliers[0].slot->first_worker, -1);
}

TEST(CrossCheckOutput, ConcurrentTestThreadsKeepIndependentMapsAndStableSnapshots)
{
    CrossCheckState state;
    constexpr int Threads = 3, Names = 2;
    state.reset(Threads);
    const uint32_t value = 17;
    std::array<const CapturedSlot *, Threads> snapshots;
    for (int thread = 0; thread < Threads; ++thread) {
        record_output(state, thread, "repeat", &value, 1, "immutable", thread);
        snapshots[thread] = state.thread_outputs[thread].find("repeat");
    }
    std::array<std::thread, Threads> threads;
    std::array<int, Threads> errors{};
    for (int thread = 0; thread < Threads; ++thread) {
        threads[thread] = std::thread([&, thread] {
            for (int index = 0; index < Names; ++index) {
                std::string name = "name_" + std::to_string(thread) + "_" + std::to_string(index);
                auto submission = state.output_submission(thread, name, thread);
                errors[thread] += submission.submit(&value, 1, nullptr) != nullptr;
                errors[thread] += record_output(state, thread, "repeat", &value, 1, nullptr, thread)
                        != snapshots[thread];
            }
        });
    }
    for (auto &thread : threads)
        thread.join();
    EXPECT_EQ(state.classify_outputs().size(), Threads * Names + 1);
    for (int thread = 0; thread < Threads; ++thread) {
        EXPECT_EQ(errors[thread], 0);
        EXPECT_EQ(state.thread_outputs[thread].find("repeat"), snapshots[thread]);
        EXPECT_EQ(snapshots[thread]->description, "immutable");
        EXPECT_EQ(snapshots[thread]->first_worker, thread);
        for (int index = 0; index < Names; ++index) {
            std::string name = "name_" + std::to_string(thread) + "_" + std::to_string(index);
            const auto *slot = state.thread_outputs[thread].find(name);
            ASSERT_NE(slot, nullptr);
            EXPECT_EQ(slot->first_worker, thread);
            EXPECT_EQ(compare_output(*slot, &value, 1), OutputMatch::Equal);
        }
        EXPECT_EQ(state.thread_outputs[thread].snapshots.size(), Names + 1);
    }
}

TEST(CrossCheckOutput, WholeArrayDistributionsHaveExactImplicatedSets)
{
    for (const auto &values : {std::vector<uint32_t>{1, 1, 1}, {1, 1, 2}, {1, 1, 1, 2, 2},
                              {1, 1, 1, 2, 3}, {1, 1, 2, 2}, {1, 2, 3}, {1, 1, 1, 2, 2, 3, 3}}) {
        CrossCheckState state;
        state.reset(values.size());
        for (size_t thread = 0; thread < values.size(); ++thread) {
            const uint32_t array[] = {values[thread], 99};
            record_output(state, thread, "words", array, 2, nullptr);
        }
        const auto results = state.classify_outputs();
        ASSERT_EQ(results.size(), 1);
        const auto &result = results[0];
        EXPECT_FALSE(result.has_type_or_count_mismatch);
        size_t ones = std::count(values.begin(), values.end(), 1);
        bool majority = ones > values.size() / 2;
        EXPECT_EQ(result.majority_group >= 0, majority);
        std::set<size_t> implicated;
        if (result.groups.size() > 1) {
            for (size_t group = 0; group < result.groups.size(); ++group) {
                if (int(group) != result.majority_group) {
                    for (const auto &vote : result.groups[group])
                        implicated.insert(vote.thread);
                }
            }
        }
        std::set<size_t> expected;
        if (result.groups.size() > 1) {
            for (size_t i = 0; i < values.size(); ++i) {
                if (!majority || values[i] != 1)
                    expected.insert(i);
            }
        }
        EXPECT_EQ(implicated, expected);
    }
}

TEST(CrossCheckOutput, DoesNotSynthesizeElementwiseMajority)
{
    CrossCheckState state;
    state.reset(3);
    const uint32_t a[] = {1, 1, 2}, b[] = {1, 2, 1}, c[] = {2, 1, 1};
    record_output(state, 0, "array", a, 3, nullptr);
    record_output(state, 1, "array", b, 3, nullptr);
    record_output(state, 2, "array", c, 3, nullptr);
    const auto results = state.classify_outputs();
    EXPECT_EQ(results[0].majority_group, -1);
    EXPECT_EQ(results[0].groups.size(), 3);
}

TEST(CrossCheckOutput, StrictMajorityCountsOnlyThreadsSubmittingTheName)
{
    CrossCheckState state;
    state.reset(4);
    const uint32_t equal = 42, outlier = 43;
    record_output(state, 0, "sparse", &outlier, 1, nullptr);
    record_output(state, 1, "sparse", &equal, 1, nullptr);
    record_output(state, 3, "sparse", &equal, 1, nullptr);

    const auto results = state.classify_outputs();
    ASSERT_EQ(results.size(), 1);
    const auto &result = results.front();
    ASSERT_EQ(result.groups.size(), 2);
    ASSERT_GE(result.majority_group, 0);
    const auto &majority = result.groups.at(result.majority_group);
    ASSERT_EQ(majority.size(), 2);
    EXPECT_EQ(majority[0].thread, 1);
    EXPECT_EQ(majority[1].thread, 3);
}

TEST(CrossCheckOutput, ShapeErrorsAndIndependentNamesAreFrozenTogether)
{
    CrossCheckState state;
    state.reset(2);
    uint32_t word = 42, other = 43;
    uint8_t byte = 42;
    record_output(state, 0, "count", &word, 1, nullptr);
    record_output(state, 1, "count", &word, 0, nullptr);
    record_output(state, 0, "type", &word, 1, nullptr);
    record_output(state, 1, "type", &byte, 1, nullptr);
    record_output(state, 0, "valid", &word, 1, nullptr);
    record_output(state, 1, "valid", &other, 1, nullptr);
    const auto results = state.classify_outputs();
    ASSERT_EQ(results.size(), 3);
    EXPECT_TRUE(results[0].has_type_or_count_mismatch);
    EXPECT_TRUE(results[1].has_type_or_count_mismatch);
    EXPECT_FALSE(results[2].has_type_or_count_mismatch);
    EXPECT_EQ(results[2].groups.size(), 2);
}

TEST(CrossCheckOutput, ExactIdentitySurvivesTranslationUnits)
{
    auto flag = crosscheck_output_peer_bool();
    auto byte = crosscheck_output_peer_byte();
    auto native = crosscheck_output_peer_float();
    auto wrapper = crosscheck_output_peer_wrapper();
    EXPECT_EQ(flag.type_token, &CAPTURE_TYPE_TOKEN<bool>);
    EXPECT_EQ(byte.type_token, &CAPTURE_TYPE_TOKEN<uint8_t>);
    EXPECT_EQ(native.type_token, &CAPTURE_TYPE_TOKEN<float>);
    EXPECT_EQ(wrapper.type_token, &CAPTURE_TYPE_TOKEN<Float32>);
    EXPECT_EQ(flag.type, byte.type);
    EXPECT_NE(flag.type_token, byte.type_token);
    EXPECT_EQ(native.type, wrapper.type);
    EXPECT_NE(native.type_token, wrapper.type_token);
}

TEST(CrossCheckOutput, CountPrecedesAnyDataAccessAndEmptyIsSafe)
{
    const uint32_t source[] = {1, 2};
    auto slot = make_captured_slot(source, 2);
    EXPECT_EQ(compare_output(slot, nullptr, 0), OutputMatch::CountMismatch);
    EXPECT_EQ(compare_output(slot, nullptr, 3), OutputMatch::CountMismatch);
    auto empty = make_captured_slot<uint32_t>(nullptr, 0);
    EXPECT_FALSE(empty.storage);
    EXPECT_TRUE(empty.bytes().empty());
    EXPECT_EQ(compare_output(empty, nullptr, 0), OutputMatch::Equal);
    EXPECT_EQ(compare_output(slot, empty), OutputMatch::CountMismatch);
    EXPECT_EQ(compare_output(empty, empty), OutputMatch::Equal);
}

TEST(CrossCheckOutput, SubmissionDistinguishesEmptyRepeatAndBorrowsWithoutDataAccess)
{
    CrossCheckState state;
    state.reset(1);
    const uint32_t *empty = nullptr;
    auto first = state.output_submission(0, "empty", -1);
    EXPECT_EQ(first.submit(empty, 0, nullptr), nullptr);
    EXPECT_FALSE(first.snapshot().storage);
    EXPECT_EQ(first.snapshot().first_worker, -1);
    EXPECT_EQ(state.thread_outputs[0].find("absent"), nullptr);

    auto repeat = state.output_submission(0, "empty", 0);
    EXPECT_EQ(repeat.submit(empty, 0, nullptr), &first.snapshot());
    EXPECT_FALSE(repeat.snapshot().storage);
    EXPECT_EQ(&repeat.snapshot(), &first.snapshot());

    const uint32_t word = 42, different = 43;
    record_output(state, 0, "word", &word, 1, nullptr, -1);
    // Compatible repeats only borrow, leaving actual-data access to the public API.
    const auto *unreadable = reinterpret_cast<const uint32_t *>(uintptr_t(1));
    const auto *slot = state.thread_outputs[0].find("word");
    EXPECT_EQ(record_output(state, 0, "word", unreadable, 1, nullptr, 0), slot);
    EXPECT_EQ(record_output(state, 0, "word", &different, 1, nullptr, 0),
              slot);
    EXPECT_EQ(record_output(state, 0, "word", &word, 1, nullptr, 0), slot);
    EXPECT_EQ(state.thread_outputs[0].find("word")->first_worker, -1);
}

TEST(CrossCheckOutputDeathTest, RejectsExactTypeAndCountBeforeDataAccess)
{
    CrossCheckState state;
    state.reset(1);
    const float value = 42;
    record_output(state, 0, "value", &value, 1, nullptr);
    volatile uintptr_t address = 1;
    const auto *unreadable = reinterpret_cast<const float *>(address);
    EXPECT_DEATH_IF_SUPPORTED(record_output(state, 0, "value", unreadable, 0, nullptr),
                              "later output submission count mismatch");
    EXPECT_DEATH_IF_SUPPORTED(record_output(state, 0, "value", unreadable, 2, nullptr),
                              "later output submission count mismatch");
    EXPECT_DEATH_IF_SUPPORTED(record_output(state, 0, "value", static_cast<const float *>(nullptr),
                                           2, nullptr), "later output submission count mismatch");
    // Float32 maps to the same DataType as float, but has a distinct exact type.
    EXPECT_DEATH_IF_SUPPORTED(record_output(state, 0, "value",
            reinterpret_cast<const Float32 *>(address), 1, nullptr),
            "output element type mismatch");
    const auto count = size_t(std::numeric_limits<ptrdiff_t>::max());
    EXPECT_DEATH_IF_SUPPORTED(record_output(state, 0, "value", unreadable, count, nullptr),
                              "later output submission count mismatch");
}

#ifndef NDEBUG
TEST(CrossCheckOutput, RejectsCountJustBeyondPtrdiffByteLimit)
{
    const uint32_t source = 1;
    const size_t count = size_t(std::numeric_limits<ptrdiff_t>::max() - 1) / sizeof(source) + 1;
    EXPECT_DEATH_IF_SUPPORTED(make_captured_slot(&source, count), "count <=");
    auto slot = make_captured_slot(&source, 1);
    slot.count = count;
    EXPECT_DEATH_IF_SUPPORTED(slot.bytes(), "count <=");
    EXPECT_DEATH_IF_SUPPORTED(compare_output(slot, &source, count), "count <=");
}

TEST(CrossCheckOutput, RejectsPtrdiffMaxEvenForSingleByteElements)
{
    const uint8_t source = 1;
    const size_t count = size_t(std::numeric_limits<ptrdiff_t>::max());
    EXPECT_DEATH_IF_SUPPORTED(make_captured_slot(&source, count), "count <=");
}
#endif

TEST(CrossCheckOutput, FloatComparisonPreservesNaNBitsAndSignedZero)
{
    auto source = std::bit_cast<std::array<float, FLOAT_BITS.size()>>(FLOAT_BITS);
    auto slot = make_captured_slot(source.data(), source.size());
    CrossCheckState state;
    state.reset(1);
    EXPECT_EQ(record_output(state, 0, "float", source.data(), source.size(), nullptr), nullptr);
    const auto *snapshot = record_output(state, 0, "float", source.data(), source.size(), nullptr);
    ASSERT_NE(snapshot, nullptr);
    EXPECT_TRUE(memcmp_equal<TypeToDataType<float>::Type>(
            source.data(), snapshot->storage.get(), source.size() * sizeof(float)));
    EXPECT_EQ(std::memcmp(slot.storage.get(), FLOAT_BITS.data(), sizeof(FLOAT_BITS)), 0);
    EXPECT_EQ(compare_output(slot, source.data(), source.size()), OutputMatch::Equal);
    for (size_t index : {0, 2}) {
        auto changed = FLOAT_BITS;
        changed[index] = FLOAT_BITS[index + 1];
        auto actual = std::bit_cast<decltype(source)>(changed);
        EXPECT_EQ(record_output(state, 0, "float", actual.data(), actual.size(), nullptr), snapshot);
        EXPECT_FALSE(memcmp_equal<TypeToDataType<float>::Type>(
                actual.data(), snapshot->storage.get(), actual.size() * sizeof(float)));
        EXPECT_EQ(compare_output(slot, actual.data(), actual.size()), OutputMatch::DataMismatch);
        auto peer = make_captured_slot(actual.data(), actual.size());
        EXPECT_EQ(compare_output(slot, peer), OutputMatch::DataMismatch);
    }
}

TEST(CrossCheckOutput, MultiElementLongDoublePaddingIsNormalizedAndIgnored)
{
    constexpr size_t meaningful = type_real_size(TypeToDataType<long double>::Type);
    if constexpr (meaningful == sizeof(long double))
        GTEST_SKIP() << "Requires trailing long double padding";
    auto source = long_double_values();
    for (auto &value : source)
        std::memset(reinterpret_cast<unsigned char *>(&value) + meaningful,
                    0xa5, sizeof(long double) - meaningful);
    auto slot = make_captured_slot(source.data(), source.size());
    CrossCheckState state;
    state.reset(1);
    EXPECT_EQ(record_output(state, 0, "long double", source.data(), source.size(), nullptr), nullptr);
    const auto *snapshot = record_output(state, 0, "long double", source.data(), source.size(), nullptr);
    ASSERT_NE(snapshot, nullptr);
    EXPECT_TRUE(memcmp_equal<TypeToDataType<long double>::Type>(
            source.data(), snapshot->storage.get(), sizeof(source)));
    for (size_t i = 0; i < source.size(); ++i) {
        const auto bytes = slot.bytes().subspan(i * sizeof(long double), sizeof(long double));
        EXPECT_EQ(std::memcmp(bytes.data(), &source[i], meaningful), 0);
        for (auto byte : bytes.subspan(meaningful))
            EXPECT_EQ(byte, std::byte{0});
    }
    EXPECT_EQ(compare_output(slot, source.data(), source.size()), OutputMatch::Equal);
    auto *changed = reinterpret_cast<unsigned char *>(&source[2]);
    changed[0] ^= 1;
    EXPECT_EQ(record_output(state, 0, "long double", source.data(), source.size(), nullptr), snapshot);
    EXPECT_FALSE(memcmp_equal<TypeToDataType<long double>::Type>(
            source.data(), snapshot->storage.get(), sizeof(source)));
    EXPECT_EQ(compare_output(slot, source.data(), source.size()), OutputMatch::DataMismatch);
    EXPECT_EQ(memcmp_offset(source.data(), slot.storage.get(), sizeof(source), slot.type),
              ptrdiff_t(2 * sizeof(long double)));
}

TEST(CrossCheckOutput, ResetReleasesAllCaptures)
{
    const uint32_t source[] = {1, 2};
    released_captures = 0;
    {
        CrossCheckState state;
        state.reset(2);
        for (size_t count : {2, 4, 1, 3, 0, 2}) {
            state.inputs.emplace("input", make_captured_slot(source, 2));
            state.inputs.at("input").storage.get_deleter() = count_capture_release;
            for (size_t thread = 0; thread < state.thread_count; ++thread) {
                record_output(state, thread, "words", source, 2, "reset me", -1);
                record_output(state, thread, "words", source, 2, nullptr, int(thread));
                auto &outputs = state.thread_outputs[thread];
                outputs.completion_cpu = CpuB;
                outputs.snapshots.at("words").storage.get_deleter() = count_capture_release;
            }
            const int expected_releases = int(state.thread_count) + 1;
            released_captures = 0;
            state.reset(count);
            EXPECT_EQ(released_captures, expected_releases);
            EXPECT_TRUE(state.inputs.empty());
            ASSERT_EQ(state.thread_count, count);
            ASSERT_EQ(state.outputs().size(), count);
            EXPECT_TRUE(state.classify_outputs().empty());
            for (const auto &outputs : state.outputs()) {
                EXPECT_TRUE(outputs.snapshots.empty());
                EXPECT_EQ(outputs.completion_cpu, LogicalProcessor(-1));
            }
        }
        state.reset();
        EXPECT_TRUE(state.outputs().empty());
        state.reset(1);
        state.inputs.emplace("input", make_captured_slot(source, 2));
        state.inputs.at("input").storage.get_deleter() = count_capture_release;
        record_output(state, 0, "words", source, 2, nullptr);
        state.thread_outputs[0].snapshots.at("words").storage.get_deleter() = count_capture_release;
        released_captures = 0;
    }
    EXPECT_EQ(released_captures, 2);
}

// Independently calculated over eight-byte little-endian length framing and the
// literal byte fixtures below.
constexpr std::array<uint8_t, 32> HASH_EMPTY = {
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
    0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
    0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
};
constexpr std::array<uint8_t, 32> HASH_NAMED_EMPTY = {
    0x61, 0x51, 0xda, 0x33, 0x78, 0xe6, 0xf5, 0x6e,
    0x35, 0xd4, 0x2c, 0xfe, 0x3e, 0x0a, 0x8f, 0x1f,
    0x58, 0xfe, 0x62, 0x17, 0xe6, 0xf5, 0x2d, 0x92,
    0x34, 0xdf, 0xa8, 0x10, 0xc9, 0x45, 0xbb, 0x1e,
};
constexpr std::array<uint8_t, 32> HASH_A_BC = {
    0x9a, 0x8a, 0xcc, 0xa1, 0xb6, 0xc6, 0xc0, 0xbe,
    0xfd, 0x3f, 0xbc, 0x75, 0x6a, 0xed, 0x62, 0x5d,
    0xa9, 0x98, 0xc9, 0x98, 0xf7, 0x25, 0x2e, 0x73,
    0x8c, 0x4e, 0xf0, 0x61, 0x90, 0x6b, 0x9b, 0x21,
};
constexpr std::array<uint8_t, 32> HASH_AB_C = {
    0x43, 0xee, 0x65, 0x55, 0x79, 0xde, 0x01, 0xca,
    0x73, 0x9b, 0x3f, 0x95, 0xc1, 0xc2, 0xd3, 0xf4,
    0x6d, 0x35, 0x3b, 0x2c, 0x0d, 0xf8, 0x18, 0x06,
    0x4e, 0xa5, 0x94, 0x50, 0x6c, 0xdb, 0x26, 0x17,
};
constexpr std::array<uint8_t, 32> HASH_MULTIPLE = {
    0xd8, 0x49, 0x13, 0x46, 0xfd, 0x64, 0xf3, 0xc3,
    0x03, 0x2d, 0x9f, 0xec, 0x03, 0x5f, 0x7e, 0x69,
    0x8d, 0x21, 0xc9, 0x69, 0x71, 0x3e, 0x5f, 0xbf,
    0x62, 0x44, 0xcd, 0x91, 0x7e, 0xf2, 0x84, 0xf0,
};
constexpr std::array<uint8_t, 32> HASH_LONG_LENGTHS = {
    0xa9, 0x05, 0xfa, 0x21, 0x2d, 0x31, 0x36, 0xf6,
    0x15, 0x5d, 0x29, 0xc6, 0xad, 0xbd, 0x3a, 0x9b,
    0x44, 0x24, 0x3f, 0x4a, 0x59, 0x7d, 0x1b, 0xb8,
    0x0e, 0x49, 0xfd, 0xdb, 0x53, 0x7a, 0x95, 0xf6,
};

TEST(CrossCheckDigest, DecodeIsExactAndTransactional)
{
    Digest digest;
    digest.fill(0xa5);
    auto original = digest;
    for (const auto &text : {std::string(63, 'a'), std::string(65, 'a'), std::string(64, 'g'),
                             std::string(63, 'a') + 'g'}) {
        EXPECT_FALSE(decode_digest(text, digest));
        EXPECT_EQ(digest, original);
    }
    ASSERT_TRUE(decode_digest(std::string(64, 'A'), digest));
    EXPECT_EQ(format_digest(digest), std::string(64, 'a'));
    ASSERT_TRUE(decode_digest(format_digest(original), digest));
    EXPECT_EQ(digest, original);
}

TEST(CrossCheckHashAvailability, ReturnsFalseWithoutOpenSSL)
{
#if SANDSTONE_SSL_BUILD && SANDSTONE_SSL_LINKED
    GTEST_SKIP() << "Requires a build without linked OpenSSL";
#else
    OutputMap empty;
    OutputMap outputs;
    std::array<uint8_t, 32> digest;
    const uint8_t byte = 0x62;
    outputs.emplace("a", make_captured_slot(&byte, 1));
#if SANDSTONE_SSL_BUILD
    // Keep this test independent of whether the positive fixture has already run.
    const bool working = std::exchange(OpenSSLWorking, false);
#endif
    const bool hashed_empty = hash_captured_map(empty, digest.data());
    const bool hashed_output = hash_captured_map(outputs, digest.data());
#if SANDSTONE_SSL_BUILD
    OpenSSLWorking = working;
#endif
    EXPECT_FALSE(hashed_empty);
    EXPECT_FALSE(hashed_output);
#endif
}

class CrossCheckHash : public ::testing::Test {
protected:
#if SANDSTONE_SSL_BUILD && !SANDSTONE_SSL_LINKED
    static void SetUpTestSuite()
    {
        if (!OpenSSLWorking)
            sandstone_ssl_init();
    }
#endif

    void SetUp() override
    {
#if !SANDSTONE_SSL_BUILD
        GTEST_SKIP() << "OpenSSL support is disabled";
#elif !SANDSTONE_SSL_LINKED
        if (!OpenSSLWorking || !s_EVP_Digest || !s_EVP_sha256)
            GTEST_SKIP() << "OpenSSL SHA-256 is unavailable";
#endif
    }
};

#if SANDSTONE_SSL_BUILD
TEST_F(CrossCheckHash, CheckedInitializationReportsSha256Ready)
{
    ASSERT_TRUE(sandstone_ssl_init_checked());
    EXPECT_TRUE(sandstone_ssl_init_checked());
}
#endif

#if SANDSTONE_SSL_BUILD && !SANDSTONE_SSL_LINKED
TEST_F(CrossCheckHash, ReturnsFalseWithoutEitherDigestSymbol)
{
    const uint8_t byte = 0x62;
    std::array<uint8_t, 32> digest;
    ASSERT_TRUE(sha256_hash(&byte, sizeof(byte), digest.data()));
    auto check_without_symbol = [&](auto &symbol) {
        auto saved = std::exchange(symbol, nullptr);
        const bool hashed = sha256_hash(&byte, sizeof(byte), digest.data());
        const bool ready = sandstone_ssl_init_checked();
        symbol = saved;
        EXPECT_FALSE(hashed);
        EXPECT_FALSE(ready);
        EXPECT_TRUE(OpenSSLWorking);
    };
    check_without_symbol(s_EVP_Digest);
    check_without_symbol(s_EVP_sha256);
    EXPECT_TRUE(sandstone_ssl_init_checked());
}
#endif

TEST_F(CrossCheckHash, EmptyMapAndNamedEmptyPayload)
{
    OutputMap outputs;
    std::array<uint8_t, 32> digest;
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, HASH_EMPTY);
    outputs.emplace("empty", make_captured_slot<uint8_t>(nullptr, 0));
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, HASH_NAMED_EMPTY);
}

TEST_F(CrossCheckHash, SortedEntriesIgnoreInsertionOrder)
{
    const uint8_t a[] = {0, 0xff};
    const uint8_t z[] = {0x10, 0, 0x20};
    OutputMap forward;
    forward.emplace("a", make_captured_slot(a, std::size(a)));
    forward.emplace("z", make_captured_slot(z, std::size(z)));
    OutputMap reverse;
    reverse.emplace("z", make_captured_slot(z, std::size(z)));
    reverse.emplace("a", make_captured_slot(a, std::size(a)));
    std::array<uint8_t, 32> digest;
    ASSERT_TRUE(hash_captured_map(forward, digest.data()));
    EXPECT_EQ(digest, HASH_MULTIPLE);
    ASSERT_TRUE(hash_captured_map(reverse, digest.data()));
    EXPECT_EQ(digest, HASH_MULTIPLE);
}

TEST_F(CrossCheckHash, LengthsAreEightByteLittleEndian)
{
    const std::string name(257, 'n');
    const std::vector<uint8_t> payload(258, 0x5a);
    OutputMap outputs;
    outputs.emplace(name, make_captured_slot(payload.data(), payload.size()));
    std::array<uint8_t, 32> digest;
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, HASH_LONG_LENGTHS);
}

TEST_F(CrossCheckHash, LengthsDistinguishNameAndPayloadBoundaries)
{
    const uint8_t bytes[] = {0x62, 0x63};
    OutputMap outputs;
    std::array<uint8_t, 32> digest;
    outputs.emplace("a", make_captured_slot(bytes, std::size(bytes)));
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, HASH_A_BC);

    outputs.clear();
    outputs.emplace("ab", make_captured_slot(bytes + 1, 1));
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, HASH_AB_C);
}

TEST_F(CrossCheckHash, HashesStoredPayloadBytesWithoutMetadata)
{
    const uint8_t bytes[] = {0x62, 0x63};
    OutputMap outputs;
    outputs.emplace("a", make_captured_slot(bytes, std::size(bytes)));
    std::array<uint8_t, 32> digest;
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, HASH_A_BC);

    // Keep the payload bytes fixed while changing element type, count, and submission metadata.
    uint16_t word;
    std::memcpy(&word, bytes, sizeof(word));
    auto &slot = outputs.at("a");
    slot = make_captured_slot(&word, 1);
    slot.description = "word";
    slot.first_worker = 7;
    word = 0;
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, HASH_A_BC);

    slot = make_captured_slot(&word, 1);
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_NE(digest, HASH_A_BC);
}

#if SANDSTONE_SSL_BUILD
template<size_t Size>
bool hash_native_payload(const std::array<uint8_t, Size> &payload, uint8_t digest[32])
{
    static_assert(Size < 256);
    // A single entry named "x", with fixed eight-byte little-endian lengths.
    std::array<uint8_t, 17 + Size> stream = {1, 0, 0, 0, 0, 0, 0, 0, 'x', Size};
    std::memcpy(stream.data() + 17, payload.data(), Size);
    return sha256_hash(stream.data(), stream.size(), digest);
}

TEST_F(CrossCheckHash, PreservesFloatNaNBitsAndSignedZero)
{
    const auto source = std::bit_cast<std::array<float, FLOAT_BITS.size()>>(FLOAT_BITS);
    const auto payload = std::bit_cast<std::array<uint8_t, sizeof(FLOAT_BITS)>>(FLOAT_BITS);
    OutputMap outputs;
    outputs.emplace("x", make_captured_slot(source.data(), source.size()));
    std::array<uint8_t, 32> digest, expected;
    ASSERT_TRUE(hash_native_payload(payload, expected.data()));
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, expected);
}

TEST_F(CrossCheckHash, HashesNormalizedLongDoublePadding)
{
    constexpr size_t meaningful = type_real_size(TypeToDataType<long double>::Type);
    if constexpr (meaningful == sizeof(long double))
        GTEST_SKIP() << "Requires trailing long double padding";

    auto source = long_double_values();
    std::array<uint8_t, source.size() * sizeof(long double)> payload{};
    for (size_t i = 0; i < source.size(); ++i) {
        auto *bytes = reinterpret_cast<unsigned char *>(&source[i]);
        std::memcpy(payload.data() + i * sizeof(long double), bytes, meaningful);
        std::memset(bytes + meaningful, 0xa5, sizeof(long double) - meaningful);
    }
    OutputMap outputs;
    outputs.emplace("x", make_captured_slot(source.data(), source.size()));
    std::array<uint8_t, 32> digest, expected;
    ASSERT_TRUE(hash_native_payload(payload, expected.data()));
    ASSERT_TRUE(hash_captured_map(outputs, digest.data()));
    EXPECT_EQ(digest, expected);
}
#endif

} // namespace
