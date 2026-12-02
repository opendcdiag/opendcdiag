/*
 * Copyright 2026 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sandstone_p.h"
#include "generation_p.hpp"

#include <cerrno>
#include <cstdio>
#include <filesystem>
#include <string>
#include <unistd.h>

namespace {
std::filesystem::path destination;
std::string staging;
int staging_fd = -1;
pid_t owner = 0;

bool output_error(const char *operation)
{
    logging_printf(LOG_LEVEL_ERROR, "Generation %s error: %s\n", operation, strerror(errno));
    return false;
}

bool commit_error(const char *operation, int error)
{
    logging_generation_io_error(operation, error);
    return false;
}

std::filesystem::path resolved_name(const std::filesystem::path &path, std::error_code &error)
{
    auto parent = path.parent_path();
    if (parent.empty())
        parent = ".";
    return std::filesystem::canonical(parent, error) / path.filename();
}
}

bool generation_start(const char *path)
{
    owner = getpid();
    std::error_code error;
    std::filesystem::path requested(path);
    if (requested.empty() || requested.filename().empty() || requested.filename() == "."
            || requested.filename() == ".." || requested == "-" || requested == "stdout") {
        errno = EINVAL;
        return output_error("destination");
    }
    destination = resolved_name(requested, error);
    if (error) {
        errno = error.value();
        return output_error("destination directory");
    }
    auto status = std::filesystem::symlink_status(destination, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        errno = error.value();
        return output_error("destination");
    }
    if (status.type() != std::filesystem::file_type::not_found) {
        errno = EEXIST;
        return output_error("destination must be absent");
    }
    staging = (destination.parent_path() / ".opendcdiag-generation-XXXXXX").string();
    staging_fd = sandstone_generation_open(staging.data());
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
    std::error_code error;
    auto resolved = resolved_name(path, error);
#ifdef _WIN32
    bool collision = _stricmp(resolved.string().c_str(), destination.string().c_str()) == 0;
#else
    bool collision = resolved == destination;
#endif
    if (error || collision) {
        errno = error ? error.value() : EEXIST;
        output_error("diagnostic path collision");
        return -1;
    }
    path = resolved.string();
    return sandstone_generation_open_log(path.c_str(), flags, mode);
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
        remove(staging.c_str());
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
    if (sandstone_generation_publish(staging.c_str(), destination.string().c_str()) < 0)
        return commit_error("no-replace commit", errno);
    staging.clear();
    return true;
}
