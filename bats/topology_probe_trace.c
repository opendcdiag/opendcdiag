/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE
#include <cpuid.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int trace_fd = -1;
static enum { NO_FAULT, CREATE_FAULT, PIN_FAULT } fault;

static void trace(const char *event, uintptr_t thread, int cpu, int result, int self_pin)
{
    if (trace_fd < 0)
        return;
    int saved_errno = errno;
    char entry[128];
    int length = snprintf(entry, sizeof(entry), "%s %" PRIuPTR " %d %d %d\n",
                          event, thread, cpu, result, self_pin);
    // One write per event keeps records intact across concurrent calls.
    if (length < 0 || (size_t)length >= sizeof(entry) || write(trace_fd, entry, length) != length)
        _exit(90);
    errno = saved_errno;
}

__attribute__((constructor)) static void init_trace(void)
{
    const char *fd = getenv("BATS_TOPOLOGY_TRACE_FD");
    const char *mode = getenv("BATS_TOPOLOGY_FAULT");
    if (fd)
        trace_fd = atoi(fd);
    if (mode && strcmp(mode, "create") == 0)
        fault = CREATE_FAULT;
    else if (mode && strcmp(mode, "pin") == 0)
        fault = PIN_FAULT;
    trace("loaded", 0, -1, 0, 0);
}

int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                   void *(*start)(void *), void *arg)
{
    static atomic_uint calls = 0;
    if (fault == CREATE_FAULT && atomic_fetch_add_explicit(&calls, 1, memory_order_relaxed) == 1) {
        trace("create-injected", 0, -1, EAGAIN, 0);
        return EAGAIN;
    }

    int (*real_create)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *) =
            dlsym(RTLD_NEXT, "pthread_create");
    if (!real_create)
        _exit(90);
    int result = real_create(thread, attr, start, arg);
    // Log the handle as an integer on Linux; don't read it when creation failed.
    trace("create", result ? 0 : (uintptr_t)*thread, -1, result, 0);
    return result;
}

int pthread_join(pthread_t thread, void **value)
{
    int (*real_join)(pthread_t, void **) = dlsym(RTLD_NEXT, "pthread_join");
    if (!real_join)
        _exit(90);
    uintptr_t id = (uintptr_t)thread;
    int result = real_join(thread, value);
    trace("join", id, -1, result, 0);
    return result;
}

int sched_setaffinity(pid_t tid, size_t size, const cpu_set_t *mask)
{
    int cpu = -1;
    if (CPU_COUNT_S(size, mask) == 1) {
        for (size_t i = 0; i < size * CHAR_BIT; ++i) {
            if (CPU_ISSET_S(i, size, mask)) {
                cpu = (int)i;
                break;
            }
        }
    }

    pid_t caller = syscall(SYS_gettid);
    int self_pin = caller != getpid() && (tid == 0 || tid == caller);
    uintptr_t id = (uintptr_t)pthread_self();
    static atomic_uint calls = 0;
    if (fault == PIN_FAULT && atomic_fetch_add_explicit(&calls, 1, memory_order_relaxed) == 0) {
        trace("pin-injected", id, cpu, EINVAL, self_pin);
        errno = EINVAL;
        return -1;
    }

    int (*real_pin)(pid_t, size_t, const cpu_set_t *) = dlsym(RTLD_NEXT, "sched_setaffinity");
    if (!real_pin)
        _exit(90);
    int result = real_pin(tid, size, mask);
    trace("pin", id, cpu, result ? errno : 0, self_pin);
    return result;
}

// Called in the test harness, pinned independently to each selected CPU.
// A missing or unusable extended topology leaf makes the production path inapplicable.
int64_t topology_probe_apic_id(void)
{
    unsigned max_leaf = __get_cpuid_max(0, NULL);
    if (max_leaf < 0xb)
        return -1;
    unsigned leaf = max_leaf >= 0x1f ? 0x1f : 0xb;
    unsigned a, b, c, d, apic = 0, widths = 0;
    for (unsigned i = 0; i < 32; ++i) {
        __cpuid_count(leaf, i, a, b, c, d);
        if (!(b & 0xffff))
            break;
        if (i == 0)
            apic = d;
        unsigned type = (c >> 8) & 0xff;
        if ((type == 1 || type == 2) && (a & 0x1f))
            widths |= 1u << type;
    }
    return widths == 6 ? (int64_t)apic : -1;
}
