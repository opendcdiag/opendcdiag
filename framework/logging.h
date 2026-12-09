/*
 * Copyright 2025 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef INC_LOGGING_H
#define INC_LOGGING_H

#include "sandstone_chrono.h"
#include "sandstone_config.h"
#include "sandstone_iovec.h"
#include "sandstone_p.h"

#include "gitid.h"

#include <functional>
#include <optional>
#include <string>
#include <span>

// Whether only the YAML logger is compiled in. This includes the NO_LOGGING
// case, which is disabled via dead-code elimination in logging.cpp.
#define SANDSTONE_LOGGING_YAML_ONLY (!SANDSTONE_DEVICE_CPU || SANDSTONE_NO_LOGGING)

namespace SandstoneLogging {
void write_log(int fd, const void *data, size_t size);
void printf_log(int fd, const char *fmt, ...) ATTRIBUTE_PRINTF(2, 3);
void write_generation_log_vec(int fd, std::span<const iovec> vec);

template <typename... Args> static inline void write_log_vec(int fd, const Args &...args)
{
    iovec vec[] = { IoVecMaker{}(args)... };
    if (sApp->generating)
        write_generation_log_vec(fd, vec);
    else
        IGNORE_RETVAL(writev(fd, vec, std::size(vec)));
}

template <typename... Args> static inline void write_log_line(int fd, const Args &...args)
{
    write_log_vec(fd, args..., '\n');
}
}

enum class Iso8601Format : unsigned {
    WithoutMs           = 0,
    WithMs              = 1,
    FilenameCompatible  = 2,
};

class AbstractLogger
{
public:
    enum class LogTypes : uint8_t;

    struct [[gnu::packed]] LogMessage {
        uint32_t msglen;
        LogTypes type;
        LogLevelVerbosity verbosity;
        char payload[];         // C99 Flexible Array Member

        operator std::string_view() const noexcept
        { return { payload, msglen }; }
        operator std::span<const uint8_t>() const noexcept
        { return { reinterpret_cast<const uint8_t *>(payload), msglen }; }
    };

    class LogMessagesFile {
        void *base = nullptr;
        size_t size = 0;            // actual size, not rounded up to page
    public:
        struct sentinel {
            const char *end_ptr;
        };

        struct const_iterator {
            const LogMessage *ptr;

            // just enough iterator API to work for us
            using value_type = LogMessage;
            using iterator_category = std::forward_iterator_tag;

            const LogMessage &operator*() const { return *ptr; }
            const LogMessage *operator->() const { return ptr; }
            // pre-increment
            const_iterator &operator++() noexcept {
                ptr = reinterpret_cast<const LogMessage*>(ptr->payload + ptr->msglen);
                return *this;
            }

            friend auto operator<=>(const_iterator, const_iterator) = default;
            friend bool operator==(const_iterator it, sentinel end) noexcept
            {
                // the log file may be incomplete if the child crashed while
                // writing, so we need to check whether this message is fully
                // present or not.
                auto hdrend = reinterpret_cast<const char *>(it.ptr + 1);
                if (hdrend > end.end_ptr)
                    return true;                                // header incomplete
                return hdrend + it.ptr->msglen > end.end_ptr;   // payload incomplete
            }
            friend bool operator!=(const_iterator it, sentinel end) noexcept
            { return !(it == end); }
        };

        LogMessagesFile() noexcept {}
        LogMessagesFile(int fd);
        LogMessagesFile(const LogMessagesFile &) = delete;
        LogMessagesFile(LogMessagesFile &&other) = default;
        ~LogMessagesFile() { unmap(); }
        LogMessagesFile &operator=(const LogMessagesFile &) = delete;
        LogMessagesFile &operator=(LogMessagesFile &&) = delete;

        bool empty() const { return size == 0; }
        const_iterator begin() const
        { return { static_cast<const LogMessage *>(base) }; }
        sentinel end() const
        { return { bytes() + size }; }

        size_t size_bytes() const { return size; }
        const char *bytes() const { return static_cast<const char *>(base); }
        void unmap();
    };

    AbstractLogger(const struct test *test, std::span<const ChildExitStatus> state,
                   const ChildExitStatus *replay_output_digest_error);

    static constexpr char program_version[] = SANDSTONE_EXECUTABLE_NAME "-" GIT_ID;
    static int real_stdout_fd;
    static int file_log_fd;

    static const char *iso8601_time_now(Iso8601Format format);
    static std::string log_timestamp();
    static std::string get_skip_message(int thread_num);
    static const char *char_to_skip_category(int val);
    static LogMessagesFile maybe_mmap_log(const PerThreadData::Common *data);
    static void truncate_log(PerThreadData::Common *data);
    static void munmap_and_truncate_log(PerThreadData::Common *data, LogMessagesFile &r);
    static void print_child_stderr_common(std::function<void(int)> header);
    static std::string_view indent_spaces();

    static std::string format_duration(MonotonicTimePoint tp, FormatDurationOptions opts = FormatDurationOptions::WithoutUnit)
    {
        if (tp <= MonotonicTimePoint() || tp == MonotonicTimePoint::max())
            return {};

        return ::format_duration(tp - sApp->current_test_starttime, opts);
    }
    [[gnu::pure]] static const char *crash_reason(const ChildExitStatus &status);
    [[gnu::pure]] static const char *sysexit_reason(const ChildExitStatus &status);

    // device-specific interfaces
    static std::string thread_id_header_for_device(int device, LogLevelVerbosity verbosity);
    static void print_thread_header_for_device(int fd, PerThreadData::Test *thr);
    static void print_fixed_for_device();
    static void device_print_extra_info();

#ifdef SANDSTONE_DEVICE_CPU
    static std::string thread_id_header_for_cpu(LogicalProcessor lp, int device, LogLevelVerbosity verbosity);
#endif

    const struct test *test;
    MonotonicTimePoint earliest_fail = MonotonicTimePoint::max();
    std::span<const ChildExitStatus> slices;
    ChildExitStatus childExitStatus;
    TestResult testResult = TestResult::Passed;
    int pc = 0;
    bool skipInMainThread = false;

protected:
    std::optional<double> mixed_slice_fail_percent;
    bool has_replay_output_mismatch = false;
    bool has_replay_output_digest_error = false;

    LogLevelVerbosity loglevel() const;
    bool should_print_fail_info() const;
    bool is_skip_only(const LogMessagesFile &msgs) const;
    std::string operating_system_error_reason() const;

    // shared between the TAP and key-value loggers; YAML overrides
    static void format_and_print_message(int fd, std::string_view message, bool from_thread_message);
    LogLevelVerbosity print_one_thread_messages_tdata(int fd, PerThreadData::Common *data,
                                                      const LogMessagesFile &msgs, LogLevelVerbosity level);

private:
    bool slice_has_ignorable_os_error(size_t slice) const;
    void collect_mixed_slice_results();
};

class YamlLogger : public AbstractLogger
{
public:
    using AbstractLogger::AbstractLogger;

    static inline std::string get_current_time();
    static const char *quality_string(const struct test *test);

    // non-virtual override
    void print();
    static void print_header(std::string_view cmdline, Duration test_duration, Duration test_timeout);

    enum TestHeaderTime { AtStart, OnFirstFail };
    static void print_tests_header(TestHeaderTime mode);

protected:
    std::string fail_info_details();
    static void format_and_print_message(int fd, std::string_view level, std::string_view message);

private:
    bool file_printed_messages_header = false;
    bool stdout_printed_messages_header = false;

    inline void maybe_print_messages_header(int fd);
    void print_fixed();
    void print_thread_messages();
    void print_thread_header(int fd, PerThreadData::Common *data, int thread, int device, LogLevelVerbosity verbosity);
    inline bool want_slice_resource_usage(int slice);
    void maybe_print_slice_resource_usage(int fd, int slice);
    inline int print_test_knobs(int fd, const LogMessagesFile &msgs);
    static void format_and_print_skip_reason(int fd, std::string_view message);
    LogLevelVerbosity print_one_thread_messages(int fd, const LogMessagesFile &msgs, LogLevelVerbosity level);
    void print_result_line();

    static void maybe_print_virt_state();
};

#if SANDSTONE_NO_LOGGING
inline std::string AbstractLogger::thread_id_header_for_device(int device, LogLevelVerbosity verbosity)
{ __builtin_unreachable(); return {}; }
inline void AbstractLogger::print_thread_header_for_device(int fd, PerThreadData::Test *thr)
{ __builtin_unreachable(); }
inline void AbstractLogger::print_fixed_for_device()
{ __builtin_unreachable(); }
inline void AbstractLogger::device_print_extra_info()
{ __builtin_unreachable(); }

#  ifdef SANDSTONE_DEVICE_CPU
inline std::string AbstractLogger::thread_id_header_for_cpu(LogicalProcessor, int, LogLevelVerbosity)
{ __builtin_unreachable(); return {}; }
#  endif
#endif

#endif /* INC_LOGGING_H */
