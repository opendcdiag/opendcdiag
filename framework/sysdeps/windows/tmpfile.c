/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE
#include "sandstone_p.h"
#include "sandstone_config.h"

#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <wchar.h>

#include <windows.h>

wchar_t *sandstone_generation_decode_path(const char *path)
{
    int length = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (!length) {
        errno = EINVAL;
        return NULL;
    }
    wchar_t *wide = malloc(length * sizeof(*wide));
    if (wide && !MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, path, -1, wide, length)) {
        free(wide);
        errno = EINVAL;
        return NULL;
    }
    return wide;
}

bool sandstone_generation_same_name(const wchar_t *a, const wchar_t *b)
{
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

static bool is_separator(wchar_t ch)
{
    return ch == L'\\' || ch == L'/';
}

static bool is_device_name(const wchar_t *name, int length)
{
    // DOS device names are reserved even with an extension or spaces before it.
    static const wchar_t *const devices[] = {
        L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$", L"CLOCK$"
    };
    const wchar_t *dot = wmemchr(name, L'.', length);
    if (dot)
        length = dot - name;
    while (length && name[length - 1] == L' ')
        --length;
    if (!length)
        return false;
    for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); ++i) {
        if (CompareStringOrdinal(name, length, devices[i], -1, TRUE) == CSTR_EQUAL)
            return true;
    }
    if (length != 4 || !wcschr(L"0123456789\u00b9\u00b2\u00b3", name[3]))
        return false;
    return CompareStringOrdinal(name, 3, L"COM", 3, TRUE) == CSTR_EQUAL
            || CompareStringOrdinal(name, 3, L"LPT", 3, TRUE) == CSTR_EQUAL;
}

bool sandstone_generation_valid_path(const wchar_t *path)
{
    if (!*path)
        return false;
    if (is_separator(path[0]) && is_separator(path[1])) {
        // Reject Win32 device/extended namespaces and the special UNC device shares.
        const wchar_t *server = path + 2;
        while (is_separator(*server))
            ++server;
        if ((server[0] == L'.' || server[0] == L'?') && is_separator(server[1]))
            return false;
        const wchar_t *share = server;
        while (*share && !is_separator(*share))
            ++share;
        while (is_separator(*share))
            ++share;
        const wchar_t *end = share;
        while (*end && !is_separator(*end))
            ++end;
        int length = end - share;
        if ((length == 4 && CompareStringOrdinal(share, length, L"PIPE", 4, TRUE) == CSTR_EQUAL)
                || (length == 8 && CompareStringOrdinal(share, length, L"MAILSLOT", 8, TRUE) == CSTR_EQUAL))
            return false;
    }
    if (((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z'))
            && path[1] == L':')
        path += 2;
    while (*path) {
        if (is_separator(*path)) {
            ++path;
            continue;
        }
        const wchar_t *begin = path;
        do {
            if (*path < L' ' || wcschr(L"<>:\"|?*", *path))
                return false;
            ++path;
        } while (*path && !is_separator(*path));
        int length = path - begin;
        if ((length == 1 && begin[0] == L'.') || (length == 2 && !wmemcmp(begin, L"..", 2)))
            continue;
        if (path[-1] == L'.' || path[-1] == L' ' || is_device_name(begin, length))
            return false;
    }
    return true;
}

int sandstone_generation_check_absent(const wchar_t *path)
{
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES)
        errno = EEXIST;
    else if (GetLastError() == ERROR_FILE_NOT_FOUND)
        return 0;
    else
        errno = EIO;
    return -1;
}

static int check_destination_identity(const wchar_t *destination,
                                      const BY_HANDLE_FILE_INFORMATION *diagnostic)
{
    // A newly created log can acquire an 8.3 alias matching the previously absent destination.
    HANDLE target = CreateFileW(destination, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                                NULL);
    if (target == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : EIO;
    BY_HANDLE_FILE_INFORMATION info;
    BOOL ok = GetFileInformationByHandle(target, &info);
    CloseHandle(target);
    if (!ok)
        return EIO;
    if (info.dwVolumeSerialNumber == diagnostic->dwVolumeSerialNumber
            && info.nFileIndexHigh == diagnostic->nFileIndexHigh && info.nFileIndexLow == diagnostic->nFileIndexLow)
        return EEXIST;
    return 0;
}

static int open_generation_file(const wchar_t *path, const wchar_t *destination, int flags, bool staging)
{
    DWORD share = staging ? 0 : FILE_SHARE_READ | FILE_SHARE_WRITE;
    DWORD attrs = FILE_FLAG_OPEN_REPARSE_POINT;
    HANDLE file = INVALID_HANDLE_VALUE;
    bool created = false;
    if (!(flags & _O_EXCL))
        file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, share, NULL, OPEN_EXISTING, attrs, NULL);
    if (file == INVALID_HANDLE_VALUE && ((flags & _O_EXCL) || GetLastError() == ERROR_FILE_NOT_FOUND)) {
        // Only request DELETE for an exclusively created file; never remove an existing log.
        file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE, share, NULL, CREATE_NEW, attrs, NULL);
        created = file != INVALID_HANDLE_VALUE;
    }
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        DWORD existing = GetFileAttributesW(path);
        if (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS)
            errno = EEXIST;
        else if (!staging && existing != INVALID_FILE_ATTRIBUTES && (existing & FILE_ATTRIBUTE_DIRECTORY))
            errno = EISDIR;
        else
            errno = EIO;
        return -1;
    }

    BY_HANDLE_FILE_INFORMATION info;
    int error = EIO;
    if (GetFileType(file) == FILE_TYPE_DISK && GetFileInformationByHandle(file, &info)
            && !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        error = check_destination_identity(destination, &info);
        if (!error && (flags & _O_TRUNC) && !created && !SetEndOfFile(file))
            error = EIO;
        if (!error) {
            int fd = _open_osfhandle((intptr_t)file, _O_RDWR | _O_BINARY | _O_NOINHERIT);
            if (fd >= 0)
                return fd;
            error = errno;
        }
    }

    if (created && (staging || error == EEXIST)) {
        FILE_DISPOSITION_INFO disposition = { .DeleteFile = TRUE };
        // Delete through the same handle, not a path that another process could replace.
        if (!SetFileInformationByHandle(file, FileDispositionInfo, &disposition, sizeof(disposition)))
            error = EIO;
    }
    CloseHandle(file);
    errno = error;
    return -1;
}

int sandstone_generation_open(wchar_t *name_template, const wchar_t *destination)
{
    errno_t error = _wmktemp_s(name_template, wcslen(name_template) + 1);
    if (error) {
        errno = error;
        return -1;
    }
    return open_generation_file(name_template, destination, _O_EXCL, true);
}

int sandstone_generation_publish(const wchar_t *staging, const wchar_t *destination)
{
    if (MoveFileExW(staging, destination, 0))
        return 0;
    DWORD error = GetLastError();
    errno = error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS ? EEXIST : EIO;
    return -1;
}

int sandstone_generation_open_log(const wchar_t *path, const wchar_t *destination, int flags, int mode)
{
    (void)mode;
    return open_generation_file(path, destination, flags, false);
}

void sandstone_generation_remove(const wchar_t *path)
{
    DeleteFileW(path);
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
