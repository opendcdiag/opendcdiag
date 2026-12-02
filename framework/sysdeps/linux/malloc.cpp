/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <sandstone_p.h>

#include <errno.h>
#include <malloc.h>
#include <signal.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#ifndef __SANITIZE_ADDRESS__

// For Sandstone, we'd like to always return zeroed memory to our tests, to
// ensure they are deerministic regardless of refactorings that may have added
// or removed memory allocations or deallocations. We could that in two ways:
// - by setting mallopt(M_PERTURB) to value 0xff. See mallopt(3) for more
//   information
// - by memset'ting the block after allocation
//
// However, glibc has bugs and doesn't apply the M_PERTURB setting correctly
// (see https://sourceware.org/bugzilla/show_bug.cgi?id=26731 and I think
// realloc() has problems too). Therefore, we always memset.

#  ifndef __GLIBC__
#    error "Whoa, this code only works with glibc!"
#  endif

extern "C" {
// Declare glibc's real allocators with plain function types, not with
// decltype() of the public functions: that would carry over attributes such as
// alloc_size, which tell the compiler the block is exactly as big as requested.
// We clear up to malloc_usable_size() below, which is often larger, and with
// _FORTIFY_SOURCE=3 the fortified memset() would then abort the application.
using calloc_fn = void *(size_t, size_t);
using malloc_fn = void *(size_t);
using memalign_fn = void *(size_t, size_t);
using posix_memalign_fn = int (void **, size_t, size_t);
using pvalloc_fn = void *(size_t);
using realloc_fn = void *(void *, size_t);
using valloc_fn = void *(size_t);

#define DECLARE_OVERRIDE(FUNC)  extern FUNC ## _fn __libc_ ## FUNC

// The following lines are parsed by the buildsystem, so be careful when
// modifying them. See extract-malloc.sh.
DECLARE_OVERRIDE(calloc);
DECLARE_OVERRIDE(malloc);
DECLARE_OVERRIDE(memalign);
DECLARE_OVERRIDE(posix_memalign);
DECLARE_OVERRIDE(pvalloc);
DECLARE_OVERRIDE(realloc);
DECLARE_OVERRIDE(valloc);

#undef DECLARE_OVERRIDE
}

static void *bzero_block(void *ptr, size_t len)
{
    return memset(ptr, 0, len);
}

static __attribute__((noinline, noreturn)) void null_pointer_consumption(void *ptr, size_t size)
{
    static const char msg[] = "Out of memory condition\n";
    (void) ptr;
    IGNORE_RETVAL(write(STDERR_FILENO, msg, sizeof(msg) - 1));

    // if the size is non-silly, simulate the Linux OOM killer
    if (size < 256 * 1024 * 1024)
        raise(SIGKILL);
    abort();
}

static inline void *check_null_pointer(void *ptr, size_t size, size_t count = 1)
{
    if (__builtin_expect(!ptr, 0))
        null_pointer_consumption(ptr, size * count);
    return ptr;
}

static inline void *checked_allocation(size_t size, void *block)
{
    check_null_pointer(block, size);
    size = malloc_usable_size(block);
    return bzero_block(block, size);
}

// different from all the rest
int posix_memalign(void **newptr, size_t alignment, size_t size)
{
    *newptr = aligned_alloc(alignment, size);
    return *newptr ? 0 : errno;
}

// pvalloc is valloc rounding up to the actual page size
void *pvalloc(size_t bytes)
{
    bytes = ROUND_UP_TO_PAGE(bytes);
    return valloc(bytes);
}

void *aligned_alloc(size_t alignment, size_t size)
{
    return checked_allocation(size, __libc_memalign(alignment, size));
}

void *memalign(size_t alignment, size_t size)
{
    return checked_allocation(size, __libc_memalign(alignment, size));
}

void *valloc(size_t size)
{
    return checked_allocation(size, __libc_valloc(size));
}

void *malloc(size_t size)
{
    return checked_allocation(size, __libc_malloc(size));
}

void *calloc(size_t n, size_t size)
{
    // calloc always zeroes memory, so we don't need to do it ourselves
    return check_null_pointer(__libc_calloc(n, size), n, size);
}

void *realloc(void *ptr, size_t size)
{
    size_t oldsize = malloc_usable_size(ptr);
    void *newptr = check_null_pointer(__libc_realloc(ptr, size), size);
    size = malloc_usable_size(newptr);

    ptrdiff_t bytestoclear = size - oldsize;
    if (bytestoclear > 0)
        bzero_block(reinterpret_cast<uint8_t *>(newptr) + oldsize, bytestoclear);
    return newptr;
}
#endif // __SANITIZE_ADDRESS__
