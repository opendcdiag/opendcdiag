/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE
#include "sandstone_p.h"
#include "sandstone_config.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

#include <windows.h>

int sandstone_generation_open(char *name_template)
{
    if (_mktemp_s(name_template, strlen(name_template) + 1))
        return -1;
    return _open(name_template, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY | _O_NOINHERIT,
                 _S_IREAD | _S_IWRITE);
}

int sandstone_generation_publish(const char *staging, const char *destination)
{
    if (MoveFileExA(staging, destination, 0))
        return 0;
    errno = GetLastError() == ERROR_ALREADY_EXISTS || GetLastError() == ERROR_FILE_EXISTS
            ? EEXIST : EIO;
    return -1;
}

int sandstone_generation_open_log(const char *path, int flags, int mode)
{
    (void)mode;
    DWORD creation = flags & _O_EXCL ? CREATE_NEW : OPEN_ALWAYS;
    HANDLE file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, creation,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        errno = GetLastError() == ERROR_FILE_EXISTS ? EEXIST : EIO;
        return -1;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(file, &info)
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        CloseHandle(file);
        errno = EISDIR;
        return -1;
    }
    if ((flags & _O_TRUNC) && !SetEndOfFile(file)) {
        CloseHandle(file);
        errno = EIO;
        return -1;
    }
    int fd = _open_osfhandle((intptr_t)file, _O_RDWR | _O_BINARY | _O_NOINHERIT);
    if (fd < 0)
        CloseHandle(file);
    return fd;
}

#ifndef RtlGenRandom
#  define RtlGenRandom SystemFunction036
#endif

#define WIN_TEMP_MAX_RETIRES            16

DECLSPEC_IMPORT BOOLEAN WINAPI RtlGenRandom(PVOID RandomBuffer, ULONG RandomBufferLength);

static unsigned next_random()
{
    static _Atomic(unsigned) counter = 0;

    unsigned result;
    // let's use RtlGenRandom first
    if (RtlGenRandom(&result, sizeof(result)))
        return result;

    // rand_s instead
    if (rand_s(&result) == 0)
        return result;

    // no random
    result = atomic_fetch_add_explicit(&counter, 1, memory_order_relaxed);
    return result;
}

int open_memfd(enum MemfdCloexecFlag flag)
{
    wchar_t tmpname[sizeof SANDSTONE_STRINGIFY(UINT_MAX) ".tmp"];
    wchar_t tmppath[MAX_PATH];

    HANDLE hFile = INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = (flag == MemfdInheritOnExec);
    sa.lpSecurityDescriptor = NULL;

    DWORD getTempPathRes = GetTempPathW(MAX_PATH, tmppath);

    if (getTempPathRes == 0)
        return -1;

    size_t pathlen = wcslen(tmppath);
    if (pathlen >= MAX_PATH - sizeof(tmpname))
        return -1;

    for (int i = 0; hFile == INVALID_HANDLE_VALUE && i < WIN_TEMP_MAX_RETIRES; ++i) {
        wcscat(_ultow(next_random(), tmpname, 36), L".tmp");            // yes, base 36
        DWORD access = GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE;
        DWORD sharemode = FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE;
        DWORD creation = CREATE_NEW;
        DWORD flags = FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE;

        tmppath[pathlen] = L'\0';
        hFile = CreateFileW(wcscat(tmppath, tmpname), access, sharemode, &sa, creation, flags, NULL);
    }
    if (hFile != INVALID_HANDLE_VALUE)
        return _open_osfhandle((intptr_t)hFile, _O_BINARY | (sa.bInheritHandle ? 0 : _O_NOINHERIT));

    return -1;
}
