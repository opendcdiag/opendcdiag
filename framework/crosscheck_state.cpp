/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "crosscheck_state.hpp"
#include "sandstone_config.h"

#if SANDSTONE_SSL_BUILD
#include "sandstone_ssl.h"
#endif

#include <set>

namespace SandstoneCrossCheck {

bool decode_digest(std::string_view text, Digest &digest)
{
    if (text.size() != digest.size() * 2)
        return false;
    Digest decoded;
    auto nibble = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < decoded.size(); ++i) {
        int hi = nibble(text[2 * i]), lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        decoded[i] = uint8_t(hi * 16 + lo);
    }
    digest = decoded;
    return true;
}

std::string format_digest(const Digest &digest)
{
    constexpr char hex[] = "0123456789abcdef";
    std::string result(digest.size() * 2, '0');
    for (size_t i = 0; i < digest.size(); ++i) {
        result[2 * i] = hex[digest[i] >> 4];
        result[2 * i + 1] = hex[digest[i] & 15];
    }
    return result;
}

std::span<const std::byte> CapturedSlot::bytes() const
{
    size_t size = SandstoneDataDetails::type_size(type);
    assert(count <= size_t(std::numeric_limits<ptrdiff_t>::max() - 1) / size);
    assert(storage || count == 0);
    return { static_cast<const std::byte *>(storage.get()), count * size };
}

bool hash_captured_map(const OutputMap &outputs, uint8_t digest[32])
{
#if SANDSTONE_SSL_BUILD
    if (!OpenSSLWorking)
        return false;

    std::vector<std::byte> stream;
    auto append_length = [&](uint64_t length) {
        for (unsigned i = 0; i < 8; ++i) {
            stream.push_back(std::byte(length & 0xff));
            length >>= 8;
        }
    };
    for (const auto &[name, slot] : outputs) {
        append_length(name.size());
        auto name_bytes = std::as_bytes(std::span(name.data(), name.size()));
        stream.insert(stream.end(), name_bytes.begin(), name_bytes.end());
        auto payload = slot.bytes();
        append_length(payload.size());
        if (!payload.empty())
            stream.insert(stream.end(), payload.begin(), payload.end());
    }
    return sha256_hash(stream.data(), stream.size(), digest);
#else
    (void)outputs;
    (void)digest;
    return false;
#endif
}

OutputMatch compare_output(const CapturedSlot &expected, const void *actual, size_t count)
{
    if (count != expected.count)
        return OutputMatch::CountMismatch;
    if (count == 0)
        return OutputMatch::Equal;
    assert(actual);
    using namespace SandstoneDataDetails;
    size_t stride = type_size(expected.type);
    assert(count <= size_t(std::numeric_limits<ptrdiff_t>::max() - 1) / stride);
    size_t meaningful = type_real_size(expected.type);
    bool equal = meaningful == stride
            ? std::memcmp(actual, expected.storage.get(), count * stride) == 0
            : memcmp_offset_strided(actual, expected.storage.get(), count * stride,
                                    stride, meaningful) < 0;
    return equal ? OutputMatch::Equal : OutputMatch::DataMismatch;
}

OutputMatch compare_output(const CapturedSlot &expected, const CapturedSlot &actual)
{
    if (expected.type_token != actual.type_token)
        return OutputMatch::TypeMismatch;
    return compare_output(expected, actual.storage.get(), actual.count);
}

const CapturedSlot *ThreadOutputs::find(std::string_view name) const
{
    auto it = snapshots.find(name);
    return it == snapshots.end() ? nullptr : &it->second;
}

void CrossCheckState::reset(size_t new_thread_count)
{
    inputs.clear();
    if (new_thread_count > thread_capacity) {
        thread_outputs = std::make_unique<ThreadOutputs[]>(new_thread_count);
        thread_capacity = new_thread_count;
    } else {
        for (size_t thread = 0; thread < thread_count; ++thread)
            thread_outputs[thread] = ThreadOutputs{};
    }
    thread_count = new_thread_count;
}

std::vector<OutputConclusion> CrossCheckState::classify_outputs() const
{
    std::vector<OutputConclusion> conclusions;
    std::set<std::string_view> names;
    for (const auto &outputs : this->outputs()) {
        for (const auto &[name, slot] : outputs.snapshots)
            names.insert(name);
    }
    for (auto name : names) {
        OutputConclusion result{name, {}, -1, false};
        size_t votes = 0;
        for (size_t thread = 0; thread < thread_count; ++thread) {
            const auto *slot = thread_outputs[thread].find(name);
            if (!slot)
                continue;
            if (!result.groups.empty()) {
                const auto *first = result.groups.front().front().slot;
                if (first->type_token != slot->type_token || first->count != slot->count)
                    result.has_type_or_count_mismatch = true;
            }
            auto group = std::find_if(result.groups.begin(), result.groups.end(), [&](const auto &group) {
                return compare_output(*group.front().slot, *slot) == OutputMatch::Equal;
            });
            if (group == result.groups.end())
                result.groups.push_back({{thread, slot}});
            else
                group->push_back({thread, slot});
            ++votes;
        }
        for (size_t i = 0; i < result.groups.size(); ++i) {
            if (result.groups[i].size() > votes / 2)
                result.majority_group = int(i);
        }
        conclusions.push_back(std::move(result));
    }
    return conclusions;
}

} // namespace SandstoneCrossCheck
