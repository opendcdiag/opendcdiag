/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <sandstone.h>
#include <topology.h>

#include <sched.h>
#include <stdio.h>
#include <sysexits.h>
#include <string.h>

#ifdef __linux__
#include <sys/prctl.h>

static void set_thread_name(tid_t tid, const char *thread_name)
{
    if (tid == 0 && thread_name)
        prctl(PR_SET_NAME, thread_name);
}
#endif

LogicalProcessorSet ambient_logical_processor_set()
{
    int size = CPU_SETSIZE;
    LogicalProcessorSet result(size);
    int r = sched_getaffinity(0, result.size_bytes(), reinterpret_cast<cpu_set_t *>(result.array.data()));

    while (r != 0 && errno == EINVAL) {
        // increase the set size until it stops failing
        size *= 2;
        result.unset(LogicalProcessor(size - 1));
        r = sched_getaffinity(0, result.size_bytes(), reinterpret_cast<cpu_set_t *>(result.array.data()));
    }

    if (r != 0) {
        perror("could not get the ambient CPU set with sched_getaffinity()");
        exit(EX_OSERR);
    }

    return result;
}

bool pin_to_logical_processor(LogicalProcessor n, const char *thread_name)
{
    return pin_thread_to_logical_processor(n, 0, thread_name);
}

static int set_thread_affinity(LogicalProcessor n, tid_t thread_id)
{
    if (n == LogicalProcessor(-1))
        return 0;               // don't change affinity

    using Word = LogicalProcessorSetOps::Word;
    constexpr size_t ProcessorsPerWord = LogicalProcessorSetOps::ProcessorsPerWord;
    size_t size = size_t(n) / ProcessorsPerWord + 1;

    Word cpu_set[size];         // -Wvla
    memset(cpu_set, 0, sizeof(cpu_set));
    LogicalProcessorSetOps::setInArray({ cpu_set, size }, n);

    if (sched_setaffinity(thread_id, sizeof(cpu_set), reinterpret_cast<cpu_set_t *>(cpu_set)))
        return errno;
    return 0;
}

#ifdef __linux__
int try_pin_to_logical_processor(LogicalProcessor n)
{
    return set_thread_affinity(n, 0);
}
#endif

bool pin_thread_to_logical_processor(LogicalProcessor n, tid_t thread_id, const char *thread_name)
{
    set_thread_name(thread_id, thread_name);
    if (int error = set_thread_affinity(n, thread_id)) {
        errno = error;
        perror("sched_setaffinity");
        return false;
    }
    return true;
}

bool pin_to_logical_processors(DeviceRange range, const char *thread_name)
{
    set_thread_name(0, thread_name);

    // find the maximum CPU number
    int n = 0;
    for (int device = range.starting_device; device < range.starting_device + range.device_count; ++device)
        n = std::max(n, device_info[device].cpu_number);

    using Word = LogicalProcessorSetOps::Word;
    constexpr size_t ProcessorsPerWord = LogicalProcessorSetOps::ProcessorsPerWord;
    size_t size = size_t(n) / ProcessorsPerWord + 1;

    Word cpu_set[size];         // -Wvla
    memset(cpu_set, 0, sizeof(cpu_set));

    for (int device = range.starting_device; device < range.starting_device + range.device_count; ++device) {
        auto lp = LogicalProcessor(device_info[device].cpu_number);
        LogicalProcessorSetOps::setInArray({ cpu_set, size }, lp);
    }

    if (sched_setaffinity(0, sizeof(cpu_set), reinterpret_cast<cpu_set_t *>(cpu_set))) {
        perror("sched_setaffinity");
        return false;
    }
    return true;
}
