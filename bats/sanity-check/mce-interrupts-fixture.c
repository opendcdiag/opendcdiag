/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct interrupt_stream {
    const char *baseline;
    const char *changed;
    unsigned long reads_left;
    size_t pos;
};

static ssize_t read_interrupts(void *cookie, char *buf, size_t size)
{
    struct interrupt_stream *stream = cookie;
    const char *sample = stream->reads_left ? stream->baseline : stream->changed;
    size_t left = strlen(sample + stream->pos);
    if (size > left)
        size = left;
    memcpy(buf, sample + stream->pos, size);
    stream->pos += size;
    return size;
}

static int seek_interrupts(void *cookie, off64_t *offset, int whence)
{
    struct interrupt_stream *stream = cookie;
    if (whence != SEEK_SET || *offset != 0) {
        errno = EINVAL;
        return -1;
    }

    if (stream->pos && stream->reads_left)
        --stream->reads_left;
    stream->pos = 0;
    return 0;
}

static int close_interrupts(void *cookie)
{
    free(cookie);
    return 0;
}

FILE *fopen(const char *path, const char *mode)
{
    const char *baseline = getenv("MCE_TEST_BASELINE");
    const char *changed = getenv("MCE_TEST_CHANGED");
    if (!baseline || !changed || strcmp(path, "/proc/interrupts") != 0) {
        FILE *(*real_fopen)(const char *, const char *) = dlsym(RTLD_NEXT, "fopen");
        return real_fopen(path, mode);
    }

    struct interrupt_stream *stream = calloc(1, sizeof(*stream));
    if (!stream)
        return NULL;
    stream->baseline = baseline;
    stream->changed = changed;
    /* The capability probe and both startup reads precede the first check. */
    stream->reads_left = 3;

    cookie_io_functions_t ops = { .read = read_interrupts, .seek = seek_interrupts,
                                  .close = close_interrupts };
    FILE *file = fopencookie(stream, mode, ops);
    if (!file) {
        free(stream);
        return NULL;
    }
    /* The monitor rewinds its cached stream after each sample. */
    setvbuf(file, NULL, _IONBF, 0);
    return file;
}

FILE *fopen64(const char *path, const char *mode)
{
    return fopen(path, mode);
}
