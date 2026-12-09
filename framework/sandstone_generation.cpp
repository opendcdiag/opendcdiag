/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sandstone_p.h"
#include "sandstone_system.h"
#include "generation_p.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <unistd.h>

namespace {
std::filesystem::path destination;
std::filesystem::path automatic_log;
std::filesystem::path::string_type staging;
int staging_fd = -1;
pid_t owner = 0;

bool output_error(const char *operation)
{
    int error = errno;
    logging_printf(LOG_LEVEL_ERROR, "Generation %s error: %s\n", operation, strerror(error));
    errno = error;
    return false;
}

bool commit_error(const char *operation, int error)
{
    logging_generation_io_error(operation, error);
    return false;
}

std::filesystem::path input_path(const char *path)
{
#ifdef _WIN32
    std::unique_ptr<wchar_t, decltype(&std::free)> wide(sandstone_generation_decode_path(path), std::free);
    if (!wide)
        return {};
    if (!sandstone_generation_valid_path(wide.get())) {
        errno = EINVAL;
        return {};
    }
    return wide.get();
#else
    return path;
#endif
}

std::filesystem::path resolved_name(const std::filesystem::path &path, std::error_code &error)
{
    auto parent = path.parent_path();
    if (parent.empty())
        parent = ".";
    auto resolved = std::filesystem::canonical(parent, error) / path.filename();
    resolved.make_preferred();
#ifdef _WIN32
    if (!error && !sandstone_generation_valid_path(resolved.c_str()))
        error = std::make_error_code(std::errc::invalid_argument);
#endif
    return resolved;
}
}

bool generation_start(const char *path)
{
    owner = getpid();
    // Let checked diagnostic writes report EPIPE rather than interrupt generation.
    if (!signals_ignore_broken_pipe())
        return output_error("SIGPIPE setup");
    std::error_code error;
    errno = EINVAL;
    auto requested = input_path(path);
    if (requested.empty())
        return output_error("destination");
    if (requested.filename().empty() || requested.filename() == "."
            || requested.filename() == ".." || requested == "-" || requested == "stdout") {
        errno = EINVAL;
        return output_error("destination");
    }
    destination = resolved_name(requested, error);
    if (error) {
        errno = error.value();
        return output_error("destination directory");
    }
#ifdef _WIN32
    if (sandstone_generation_check_absent(destination.c_str()) < 0)
        return output_error(errno == EEXIST ? "destination must be absent" : "destination");
#else
    auto status = std::filesystem::symlink_status(destination, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        errno = error.value();
        return output_error("destination");
    }
    if (status.type() != std::filesystem::file_type::not_found) {
        errno = EEXIST;
        return output_error("destination must be absent");
    }
#endif
    staging = (destination.parent_path() / ".opendcdiag-generation-XXXXXX").native();
    staging_fd = sandstone_generation_open(staging.data(), destination.c_str());
    if (staging_fd < 0) {
        staging.clear();
        return output_error("staging open");
    }
    return true;
}

int generation_open_log(std::string &path, int flags, int mode)
{
    if (!sApp->generating || owner != getpid())
        return open(path.c_str(), flags, mode);
    errno = EINVAL;
    auto requested = input_path(path.c_str());
    if (requested.empty()) {
        output_error("diagnostic path");
        return -1;
    }
    std::error_code error;
    auto resolved = resolved_name(requested, error);
    if (error) {
        errno = error.value();
        output_error("diagnostic path");
        return -1;
    }
#ifdef _WIN32
    bool collision = sandstone_generation_same_name(resolved.c_str(), destination.c_str());
#else
    bool collision = resolved == destination;
#endif
    if (collision) {
        errno = EEXIST;
        output_error("diagnostic path collision");
        return -1;
    }
#ifndef _WIN32
    path = resolved.string();
#endif
    int fd = sandstone_generation_open_log(resolved.c_str(), destination.c_str(), flags, mode);
    // Only the automatic diagnostic log uses an exclusive create.
    if (fd >= 0 && (flags & O_EXCL))
        automatic_log = std::move(resolved);
    return fd;
}

bool generation_write_row(const char *name, const std::string &seed)
{
    const auto &result = *sApp->generation_result;
    std::string row = generation_format_row(name, seed, result);
    size_t written = 0;
    while (written < row.size()) {
        auto n = write(staging_fd, row.data() + written, row.size() - written);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (!n)
                errno = EIO;
            return output_error("write");
        }
        written += size_t(n);
    }
    return true;
}

void generation_abort()
{
    if (owner != getpid()) {
        if (staging_fd >= 0)
            close(std::exchange(staging_fd, -1));
        return;
    }
    if (staging_fd >= 0)
        close(std::exchange(staging_fd, -1));
    if (!staging.empty()) {
        sandstone_generation_remove(staging.c_str());
        staging.clear();
    }
}

bool generation_commit()
{
    // Managed diagnostics have already been closed by the caller.
    if (owner != getpid() || staging_fd < 0)
        return commit_error("commit state", EINVAL);
    if (close(std::exchange(staging_fd, -1)) < 0)
        return commit_error("close", errno);
    if (last_signal().signal)
        return commit_error("commit cancelled", EINTR);
    if (sandstone_generation_publish(staging.c_str(), destination.c_str()) < 0)
        return commit_error("no-replace commit", errno);
    staging.clear();
    if (!automatic_log.empty())
        sandstone_generation_remove(automatic_log.c_str());
    return true;
}
