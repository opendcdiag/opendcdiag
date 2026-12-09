/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE
#include "sandstone_p.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>           /* memfd_create is here on FreeBSD */
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdint.h>
#include <inttypes.h>

int sandstone_generation_open(char *name_template, const char *destination)
{
    (void)destination;
#ifdef __linux__
    return mkostemp(name_template, O_CLOEXEC);
#else
    int fd = mkstemp(name_template);
    if (fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        int saved = errno;
        close(fd);
        unlink(name_template);
        errno = saved;
        return -1;
    }
    return fd;
#endif
}

int sandstone_generation_publish(const char *staging, const char *destination)
{
#if defined(__linux__) && defined(SYS_renameat2)
    return syscall(SYS_renameat2, AT_FDCWD, staging, AT_FDCWD, destination, 1 /* RENAME_NOREPLACE */);
#else
    errno = ENOTSUP;
    return -1;
#endif
}

int sandstone_generation_open_log(const char *path, const char *destination, int flags, int mode)
{
    (void)destination;
#ifdef O_NOFOLLOW
    return open(path, flags | O_NOFOLLOW, mode);
#else
    errno = ENOTSUP;
    return -1;
#endif
}

void sandstone_generation_remove(const char *path)
{
    unlink(path);
}

#if !defined(__linux__)
#  ifndef MFD_CLOEXEC
#    define memfd_create(name, flags)   -1
#  endif
#  define gettid()                      getpid()
#  ifndef MFD_NOEXEC_SEAL
#    define MFD_NOEXEC_SEAL 0
#    define MFD_EXEC 0
#  endif
#else
#  define gettid()                      syscall(SYS_gettid)

#  ifndef MFD_CLOEXEC
/* probably an old glibc */
#    ifndef __x86_64__
#      error Unsupported architecture
#    endif
#    define MFD_CLOEXEC 1U
#    define memfd_create(name, flags)     syscall(319, name, flags)
# endif
# ifndef MFD_NOEXEC_SEAL
#   define MFD_NOEXEC_SEAL 8U
#   define MFD_EXEC 0x10U
# endif
#endif

#ifndef O_TMPFILE
#  define O_TMPFILE         0
#endif

static int try_open_tmpfile(const char *dir, int ocloexec)
{
    if (dir == NULL || O_TMPFILE == 0)
        return -1;

    return open(dir, O_RDWR | O_TMPFILE | ocloexec, 0600);
}

static int try_open_regular_tmpfile(const char *dir, int ocloexec)
{
    /* opens a regular, temporary file but deletes it before returning */
    static atomic_uint seq_nr = 0;
    char *name;
    int fd;
    int saved_errno;

    if (dir == NULL)
        return -1;

    const char *tool_name = strrchr(program_invocation_name, '/');
    if (!tool_name)
        tool_name = program_invocation_name;

    if (asprintf(&name, "%s/%s.tmp.%" PRIdMAX ".%u", dir, tool_name,
                 (intmax_t)gettid(), atomic_fetch_add(&seq_nr, 1)) < 0)
        return -1;
    fd = open(name, O_RDWR | O_CREAT | O_EXCL | ocloexec, 0600);
    saved_errno = errno;
    if (fd >= 0)
        unlink(name);
    free(name);
    errno = saved_errno;
    return fd;
}

int open_memfd(enum MemfdCloexecFlag flag)
{
    int ocloexec = flag ? O_CLOEXEC : 0;
    unsigned int memfd_cloexec = flag ? MFD_CLOEXEC : 0;

    int fd = -1;
    if (MFD_NOEXEC_SEAL != 0) {
        static _Atomic(unsigned int) memfd_noexec_seal = MFD_NOEXEC_SEAL;
        unsigned int flag = atomic_load_explicit(&memfd_noexec_seal, memory_order_relaxed);
        if (flag) {
            /* try to use the flag, to avoid a kernel warning */
            fd = memfd_create("", memfd_cloexec | flag);
            if (fd >= 0)
                return fd;
            /* failed, cache the fact if the kernel didn't like the flag */
            if (errno == EINVAL)
                atomic_store_explicit(&memfd_noexec_seal, 0, memory_order_relaxed);
        }
    }

    fd = memfd_create("", memfd_cloexec);
    if (fd >= 0)
        return fd;

    // try O_TMPFILE
    static _Atomic(const char *) s_dir = 0;
    const char *dir = atomic_load_explicit(&s_dir, memory_order_acquire);
    __auto_type opener = &try_open_tmpfile;

    while (true) {
        if (dir == NULL) {
            dir = getenv("XDG_RUNTIME_DIR");
            fd = opener(dir, ocloexec);
        }
        if (fd == -1) {
            dir = getenv("TMPDIR");
            fd = opener(dir, ocloexec);
        }
        if (fd == -1) {
            dir = "/tmp";
            fd = opener(dir, ocloexec);
        }
        if (fd == -1) {
            dir = "/var/tmp";
            fd = opener(dir, ocloexec);
        }

        if (opener == try_open_regular_tmpfile)
            break;
        opener = try_open_regular_tmpfile;
        dir = NULL;
    }

    if (fd == -1) {
        fprintf(stderr, "Could not open memfd (%s) nor regular file (%m)\n",
                strerror(errno));
        abort();
    }

    atomic_store_explicit(&s_dir, dir, memory_order_release);
    return fd;
}

