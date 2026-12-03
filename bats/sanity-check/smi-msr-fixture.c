/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int access(const char *path, int mode)
{
    /* No kernel module or device access is needed for the fixture. */
    if (getenv("SMI_TEST_MSR_DIR") && strcmp(path, "/sys/module/msr") == 0)
        return 0;
    return faccessat(AT_FDCWD, path, mode, 0);
}

int open(const char *path, int flags, ...)
{
    const char *dir = getenv("SMI_TEST_MSR_DIR");
    int cpu, end = 0;
    if (dir && sscanf(path, "/dev/cpu/%d/msr%n", &cpu, &end) == 1 && end && !path[end]) {
        char fake_path[PATH_MAX];
        snprintf(fake_path, sizeof(fake_path), "%s/msr.%d", dir, cpu);
        return openat(AT_FDCWD, fake_path, O_RDONLY | O_CLOEXEC | O_CREAT, 0600);
    }

    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return openat(AT_FDCWD, path, flags, mode);
}

static ssize_t read_smi_count(const char *path, int cpu, void *value)
{
    /* Preserve the first three read positions across fork and exec. The
     * default sequence stops increasing after the second check. */
    char marker[PATH_MAX];
    static const char *const suffixes[] = { ".seen", ".seen.1", ".seen.2" };
    size_t read_index = 0;
    for (; read_index < sizeof(suffixes) / sizeof(suffixes[0]); ++read_index) {
        if (snprintf(marker, sizeof(marker), "%s%s", path, suffixes[read_index]) >= (int)sizeof(marker)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        int fd = openat(AT_FDCWD, marker, O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            close(fd);
            break;
        }
        if (errno != EEXIST)
            return -1;
    }
    uint64_t count = 1000 + 100ULL * cpu;
    if (read_index == 0) {
        const char *unavailable = getenv("SMI_TEST_BASELINE_UNAVAILABLE_CPU");
        if (unavailable && (strcmp(unavailable, "first") == 0 || cpu == atoi(unavailable))) {
            errno = EIO;
            return -1;
        }
    } else {
        const char *unavailable = getenv("SMI_TEST_COMPARISON_UNAVAILABLE_CPU");
        int comparison_unavailable = unavailable && cpu == atoi(unavailable);
        if (comparison_unavailable && read_index == 1) {
            errno = EIO;
            return -1;
        }
        const char *unchanged = getenv("SMI_TEST_UNCHANGED_CPU");
        if (!unchanged || (strcmp(unchanged, "all") != 0 && cpu != atoi(unchanged))) {
            int multiplier = read_index == 1 ? 1 : 3;
            if (comparison_unavailable && read_index == 3)
                multiplier += 3;
            count += multiplier * (cpu + 1ULL);
        }
    }
    memcpy(value, &count, sizeof(count));
    return sizeof(count);
}

ssize_t pread(int fd, void *value, size_t size, off_t offset)
{
    const char *dir = getenv("SMI_TEST_MSR_DIR");
    if (dir && offset == 0x34 && size == sizeof(uint64_t)) {
        char fd_path[sizeof("/proc/self/fd/2147483647")];
        char path[PATH_MAX];
        snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", fd);
        ssize_t length = readlink(fd_path, path, sizeof(path) - 1);
        size_t dirlen = strlen(dir);
        int cpu, end = 0;
        if (length > 0) {
            path[length] = '\0';
            if (strncmp(path, dir, dirlen) == 0 &&
                    sscanf(path + dirlen, "/msr.%d%n", &cpu, &end) == 1 && end && !path[dirlen + end])
                return read_smi_count(path, cpu, value);
        }
    }
    ssize_t (*real_pread)(int, void *, size_t, off_t) = dlsym(RTLD_NEXT, "pread64");
    return real_pread(fd, value, size, offset);
}
