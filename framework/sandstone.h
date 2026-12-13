/*
 * Copyright 2022 Intel Corporation.
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef __INCLUDE_GUARD_SANDSTONE_H_
#define __INCLUDE_GUARD_SANDSTONE_H_

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#ifdef __x86_64__
#pragma GCC diagnostic push
#  ifndef __clang__
#    pragma GCC diagnostic ignored "-Wuninitialized"
#    pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#  endif
#include <immintrin.h>
#pragma GCC diagnostic pop
#endif

#include "device/device.h"

#include "sandstone_config.h"
#include "sandstone_data.h"
#include <sandstone_test_groups.h>
#include "sandstone_short_ids.h"
#include "test_knobs.h"

#ifdef __cplusplus
#include <array>
#include <atomic>
#include <functional>
#include <memory>
#include <ranges>
#include <span>
#include <string>
#include <type_traits>
#include <vector>
using std::atomic_int;
extern "C" {
#else
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#define thread_local _Thread_local
#define noexcept __attribute__((__nothrow__))
#endif

#define SANDSTONE_STRINGIFY(name)       SANDSTONE_STRINGIFY2(name)
#define SANDSTONE_STRINGIFY2(name)      #name

#define SANDSTONE_CONCAT(a, b)          SANDSTONE_CONCAT2(a, b)
#define SANDSTONE_CONCAT2(a, b)         a ## b

#define MAX_HWTHREADS_PER_CORE  4

#ifdef __APPLE__
#  define SANDSTONE_SECTION_PREFIX              "__DATA,"
#else
#  define SANDSTONE_SECTION_PREFIX
#endif

// Requested thread stack size for our test threads:
// We have some tests that do deep recursion, so we need a stable value
#define THREAD_STACK_SIZE   (8192*1024)

#define SANDSTONE_LOG_ERROR     "E> "
#define SANDSTONE_LOG_WARNING   "W> "
#define SANDSTONE_LOG_INFO      "I> "
#define SANDSTONE_LOG_DEBUG     "d> "

/// logs a formatted error message to the logfile.  log_error accepts a constant format string
/// followed by 0 or more arguments that provide data for the format string.
#define log_error(...)          log_message(thread_num, SANDSTONE_LOG_ERROR __VA_ARGS__)
/// logs a formatted warning message to the logfile.  log_warning accepts a constant format string
/// followed by 0 or more arguments that provide data for the format string.
#define log_warning(...)        log_message(thread_num, SANDSTONE_LOG_WARNING __VA_ARGS__)
/// logs a formatted info message to the logfile.  log_info accepts a constant format string
/// followed by 0 or more arguments that provide data for the format string.
#define log_info(...)           log_message(thread_num, SANDSTONE_LOG_INFO __VA_ARGS__)
/// logs a formatted debug message to the logfile.  log_debug accepts a constant format string
/// followed by 0 or more arguments that provide data for the format string.  The message
/// is only logged in debug builds.  This macro has no effect in release builds and generates
/// no code.
#ifndef NDEBUG
#  define log_debug(...)        log_message(thread_num, SANDSTONE_LOG_DEBUG __VA_ARGS__)
#else
#  define log_debug( ...)       __extension__({ if (true) {} else log_message(thread_num, SANDSTONE_LOG_DEBUG __VA_ARGS__); })
#endif

// skip categories
typedef enum SkipCategory {
    CpuNotSupportedSkipCategory = 1,
    CpuTopologyIssueSkipCategory,
    TestResourceIssueSkipCategory,
    OSResourceIssueSkipCategory,
    OsNotSupportedSkipCategory,
    DeviceNotFoundSkipCategory,
    DeviceNotConfiguredSkipCategory,
    UnknownSkipCategory,
    IgnoredMceCategory,
    RuntimeSkipCategory,
    TestObsoleteSkipCategory,
    SelftestSkipCategory,
} SkipCategory;

/// Values to be used in the test's .quality_level field
typedef enum TestQuality {
    /// test should not be run (ever)
    TEST_QUALITY_SKIP               = -1,
    /// test is a beta test (default) and should be run only if --beta is used
    TEST_QUALITY_BETA               = 0,
    /// test is a production test and should be run by default
    TEST_QUALITY_PROD               = 2,
} test_quality;

/// logs a skip message to the logfile. log_skip accepts the category to which the skip belongs to
/// and accepts a constant format string followed by 0 or more arguments that provide data for the
/// format string.
#define log_skip(skip_category, ...)          log_message_skip(thread_num, skip_category, __VA_ARGS__)

#if defined(__clang__) && !SANDSTONE_NO_LOGGING
#  define ATTRIBUTE_PRINTF(x, y)    __attribute__((__format__(printf, x, y)))
#elif defined(__GNUC__) && !SANDSTONE_NO_LOGGING
#  define ATTRIBUTE_PRINTF(x, y)    __attribute__((__format__(gnu_printf, x, y)))
#else
#  define ATTRIBUTE_PRINTF(x, y)
#endif

#ifdef __cplusplus
#define IGNORE_RETVAL(call)     std::ignore = call
#else
#define IGNORE_RETVAL(call)                     \
    __extension__ ({                            \
        __auto_type __return_value__  = call;   \
        (void)__return_value__;                 \
    })
#endif

/// to be used in the test_run function of a test.  TEST_LOOP executes its body continuously until it is
/// asked to terminate by the OpenDCDiag framework. The second parameter, N, specifies the
/// granularity of the loop.  On each iteration of the loop, the body is executed N times.  The
/// framework then checks to see if the test's time slot has elapsed.  If it has, the loop terminates.
/// If it has not, the body is executed another N times before another check is made.
/// By convention, the second parameter to TEST_LOOP is always a power of two.
#define TEST_LOOP(test, N)                          \
    static_assert(N > 0, "N must be positive");     \
    test_loop_start();                              \
    for (int _loop_i_ = 0; _loop_i_ == 0; test_loop_end(), _loop_i_ = 1)          \
        for ( ; _loop_i_ < N || (_loop_i_ = 0, test_loop_condition(N)); ++_loop_i_)

/// used in a test's test_init function to indicate that a test should be skipped.
#define EXIT_SKIP               -255

/// The `_testid_<shortid>` symbol carries no data; it exists solely so the linker
/// reports a multiple-definition error if two tests hash to the same short ID.
/// Force the alignment so the compiler won't try to (un)helpfully overalign it.
#define DECLARE_TEST_SECTION(test_id, test_short_id) \
    extern const char SANDSTONE_CONCAT(_testid_, test_short_id); \
    __attribute__((used)) const char SANDSTONE_CONCAT(_testid_, test_short_id) = 0; \
    __attribute__((aligned(alignof(struct test)), used, section(SANDSTONE_SECTION_PREFIX "tests")))

#define DECLARE_TEST_STRUCT(test_id, test_id_str, test_short_id, test_description) \
    struct test _test_ ## test_id = {                                   \
        .compiler_minimum_device = device_compiler_features,            \
        .shortid = 0x ## test_short_id,                                 \
        .id = SANDSTONE_STRINGIFY(test_id_str),                         \
        .description = test_description,

#if SANDSTONE_NO_TEST_NAMES
#  define DECLARE_TEST_INNER(test_id, test_short_id, test_description)  \
    DECLARE_TEST_STRUCT(test_id, test_short_id, test_short_id, NULL)
#else
#  define DECLARE_TEST_INNER(test_id, test_short_id, test_description)  \
    DECLARE_TEST_STRUCT(test_id, test_id, test_short_id, test_description)
#endif
#define DECLARE_TEST(test_id, test_description)                         \
    DECLARE_TEST_SECTION(test_id, TEST_ID_ ## test_id)                  \
    DECLARE_TEST_INNER(test_id, TEST_ID_ ## test_id, test_description)

#define DECLARE_MANUAL_TEST(test_id, test_description)                  \
    DECLARE_TEST_INNER(test_id, TEST_ID_ ## test_id, test_description)

#define DECLARE_TEST_GROUPS(...)                                      \
    __extension__ (const struct test_group* const[]){ __VA_ARGS__, NULL }

#define END_DECLARE_TEST   };

/// Variadic macros to count the number of arguments passed to other macro.
/// @see OVERLOAD()
#define NARGN(\
            em, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10,n11,n12,n13,n14,n15,n16,n17,n18,n19,n20,n21,n22,n23,n24,n25,n26,n27,n28,n29,n30,n31,\
            n32,n33,n34,n35,n36,n37,n38,n39,n40,n41,n42,n43,n44,n45,n46,n47,n48,n49,n50,n51,n52,n53,n54,n55,n56,n57,n58,n59,n60,n61,n62,n63,\
            N, ...) \
        N

#define APPEND_NON_EMPTY(...) ,##__VA_ARGS__
#define NARG_(...) NARGN(__VA_ARGS__)
#define NARGS(...) NARG_( \
            -1 APPEND_NON_EMPTY(__VA_ARGS__),\
            63,62,61,60,59,58,57,56,55,54,53,52,51,50,49,48,47,46,45,44,43,42,41,40,39,38,37,36,35,34,33,32,\
            31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,16,15,14,13,12,11,10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0)

static_assert(NARGS() == 0, "Empty list");
static_assert(NARGS(a1) == 1, "single element");
static_assert(NARGS(a1, a2) == 2, "two elements");
static_assert(NARGS(a1, a2, a3, a4, a5, a6, a7, a8) == 8, "8 elements");

static_assert(NARGS(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15) == 63, "63 elements");

/**
 * Variadic macro to alias functions in C/macros.
 * Example instantiation:
 * `#define V(...)   OVERLOAD(V,NARGS(__VA_ARGS__))(__VA_ARGS__)`
 * with appropriate Vs() definitions:
 * `#define V1(a)    build_float((a))`
 * `#define V2(a, b) build_rational((a), (b))`
 * after expansion V might be used with single (e.g. where float value is passed)
 * or with two arguments (e.g. where number might be expressed as rational number)
 * All possible expressions must be defined, otherwise the code won't compile.
 */
#define OVERLOAD_(name,num) name##num
#define OVERLOAD(name,num) OVERLOAD_(name,num)

/**
 * Variadic macro to suppress warnings on unused arguments/variables
 */
#define UNUSED_ARGS_0()
#define UNUSED_ARGS_1(e)       ((void) (e));
#define UNUSED_ARGS_2(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_1(__VA_ARGS__)
#define UNUSED_ARGS_3(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_2(__VA_ARGS__)
#define UNUSED_ARGS_4(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_3(__VA_ARGS__)
#define UNUSED_ARGS_5(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_4(__VA_ARGS__)
#define UNUSED_ARGS_6(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_5(__VA_ARGS__)
#define UNUSED_ARGS_7(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_6(__VA_ARGS__)
#define UNUSED_ARGS_8(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_7(__VA_ARGS__)
#define UNUSED_ARGS_9(e, ...)  UNUSED_ARGS_1(e) UNUSED_ARGS_8(__VA_ARGS__)
#define UNUSED_ARGS_10(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_9(__VA_ARGS__)
#define UNUSED_ARGS_11(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_10(__VA_ARGS__)
#define UNUSED_ARGS_12(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_11(__VA_ARGS__)
#define UNUSED_ARGS_13(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_12(__VA_ARGS__)
#define UNUSED_ARGS_14(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_13(__VA_ARGS__)
#define UNUSED_ARGS_15(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_14(__VA_ARGS__)
#define UNUSED_ARGS_16(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_15(__VA_ARGS__)
#define UNUSED_ARGS_17(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_16(__VA_ARGS__)
#define UNUSED_ARGS_18(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_17(__VA_ARGS__)
#define UNUSED_ARGS_19(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_18(__VA_ARGS__)
#define UNUSED_ARGS_20(e, ...) UNUSED_ARGS_1(e) UNUSED_ARGS_19(__VA_ARGS__)

#define UNUSED_ARGS(...) do { OVERLOAD(UNUSED_ARGS_,NARGS(__VA_ARGS__))(__VA_ARGS__) } while(0)

/// Macro to check if pointer is properly aligned. Alignment must be a valid power of 2.
#define IS_ALIGNED(ptr, alignment) ((((uint64_t) (ptr)) & ((alignment) - 1)) == 0)

/// Macro to build mask value for particular number of bits.
#define MASK(bits) (((bits) == 64) ? 0xffffffffffffffffULL : ((1ULL << ((bits == 64) ? 0 : (bits))) - 1))

struct test;

typedef int (*initfunc)(struct test *test);
typedef int (*cleanupfunc)(struct test *test);

typedef int (*runfunc)(struct test *test, int thread);

typedef enum test_flag {
    /// Lets the framework heuristically choose the best slicing technique for
    /// the threads.
    test_schedule_default           = 0,

    /// Asks the framework to run the threads sequentially, instead of all in
    /// parallel.
    test_schedule_sequential        = 1,

    /// Asks the framework to run all the threads for all logical processors in
    /// one single process.
    test_schedule_fullsystem        = 2,

    /// Asks the framework to run one child process per each socket in the
    /// system, with all cores.
    test_schedule_isolate_socket    = 3,

#ifdef SANDSTONE_DEVICE_CPU
    /// Asks the framework to run one child process per core group in each
    /// socket in the system. Core groups can be:
    /// - NUMA domains
    /// - CPU dies or die groups
    /// - core types (efficiency/performance)
    test_schedule_isolate_coregroup = 4,
    test_schedule_isolate_numa_domain [[deprecated("use test_schedule_isolate_coregroup")]]
        = test_schedule_isolate_coregroup,
#elif defined(SANDSTONE_DEVICE_GPU)
    /// Asks the framework to run one child process per NUMA domain in each
    /// socket in the system, with all devices.
    test_schedule_isolate_numa_domain = 4,
#endif

    test_schedule_mask              = 0x0f,

    /// Tells the --test-tests mode to ignore memory consumption for this test
    test_flag_ignore_memory_use     = 0x0010,

    /// Tells the --test-tests mode to ignore this test's full run time being
    /// over 25% more than the requested duration.
    test_flag_ignore_test_overtime  = 0x0020,

    /// Tells the --test-tests mode to ignore this test's full run time being
    /// under 25% below the requested duration. Note: set the test's
    /// .desired_duration to -1 if it is not expected to loop.
    test_flag_ignore_test_undertime = 0x0040,

    /// Tells the --test-tests mode to ignore this test's inner loop timing.
    /// This suppresses the error too short or too long a loop.
    test_flag_ignore_loop_timing    = 0x0080,

    /// Tells the --test-tests mode to ignore the detection that this test
    /// may have called test_time_condition() before doing any work.
    test_flag_ignore_do_while       = 0x0100,

    /// Indicates that a test can only attribute failure to a particular
    /// package and not to threads or cores.
    test_failure_package_only       = 0x1000,

    /// Indicates the test is optional and only to be run with --include-optional in
    /// command line
    test_is_optional                = 0x2000,

    /// Indicates test requires to have Simultaneous Multi-Threading(SMT)/Hyperthreading(HT)
    /// support
    test_requires_smt               = 0x4000,

    /// Indicates the test's init function should be run in the parent, to log
    /// the state. Do not cause a "memory" effect between tests, and do not use
    /// the random generator.
    test_init_in_parent             = 0x10000,

    /// Indicates that test will be run entirely in parent, regardless of mode selected
    /// from the command line.
    test_in_parent                  = 0x20000,
} test_flags;

struct test_data_per_thread
{
    /* private fields for test use only */
    void *data;
};

struct kvm_ctx;
typedef struct kvm_ctx kvm_ctx_t;
struct kvm_config;
typedef struct kvm_config kvm_config_t;
typedef const kvm_config_t *(*kvmconfigfunc)(void);

struct test {
    /* metadata */
    /// filled in by the DECLARE_TEST macro
    device_features_t compiler_minimum_device;

    /// Short identifier of the test. Unique, generated.
    uint32_t shortid;
    // 32 bits of padding unused here

    /// Identifier of the test.  Each test must have a unique string identifier
    const char *id;
    /// A one line description of the test.
    const char *description;
    /// An array of pointers to group instances.
    const struct test_group * const *groups;

    /* methods */
    initfunc test_preinit;        ///! called from the parent (once per application run)
    initfunc test_init;           ///! called from the child's main thread (unless set otherwise with test_init_in_parent flag)
    runfunc test_run;             ///! called from the child, per device
    cleanupfunc test_cleanup;     ///! called from the child's main thread
    cleanupfunc test_postcleanup; ///! called from the child's main thread (once per application run)

    /// kvm_config for kvm test type
    kvmconfigfunc test_kvm_config;

    /* generic data for test running */
    /* filled in by framework, used by framework and tests */

    /// minimum device required to be run, skipped if too old
    device_features_t minimum_cpu; // we need to keep that name for legacy reasons, ideally should be `minimum_device_to_run`

    /// duration (in ms) the test wants to run for
    /// Special values:
    /// INT_MAX runs forever and must be killed
    ///  0      default (no preference)
    ///  <0     no looping, test is run only once
    int desired_duration;

    /// duration (in ms) that is the upper bound of time for this test
    /// Special values:
    ///  0      default (no limit)
    int minimum_duration;

    /// duration (in ms) that is the upper bound of time for this test to have value
    /// Special values:
    ///  0      default (no limit)
    int maximum_duration;

    /// fracture the test time into smaller runs
    /// Special values:
    ///  <0         never
    ///  0      default (automatic)
    ///  >1     always; value is the inner loop count value at which to fracture the run
    int fracture_loop_count;

    /// whether to enable this test
    test_quality quality_level;

    /// flags for this test. See enum for possible values
    test_flags flags;

    /* private fields for test use only */

    /// can be used by tests to store a pointer to test specific resources whose lifetime
    /// is valid for the entire test.  Typically, tests will allocate
    /// such resources in the test_init function, store a pointer to them in this
    /// field, retrieve and use the resources in the test_run function and optionally
    /// free them in the test_cleanup function.
    /// For tests that skipped in preinit, this pointer points to a string with skip message.
    void *data;
    struct test_data_per_thread *per_thread;
};

/* internal functions; see C macro and C++ templates at the end of this file */
extern bool _memcmp_or_fail_check_fmt(const char *fmt, ...);
extern bool _memcmp_fail_check_cb(char *(*cb)(void *token, ptrdiff_t), void *, size_t);
extern void _memcmp_fail_report_cb(const void *actual, const void *expected, size_t size,
                                   enum DataType, char *(*cb)(void *token, ptrdiff_t), void *)
    __attribute__((cold, noreturn));
extern void _memcmp_fail_report(const void *actual, const void *expected, size_t size, enum DataType, const char *fmt, ...)
    ATTRIBUTE_PRINTF(5, 6) __attribute__((cold, noreturn));

/// Installs @p cb and will call it (with @p token as a parameter) the first
/// time this thread logs an error (with memcmp_or_fail(), log_error(),
/// report_fail_msg(), throwing an exception, or by returning with error from
/// the test's run function). The callback is called at most once per thread.
///
/// This function must be called from the main thread (usually, from the test's
/// init function). The @p cleanup callback, if not a null pointer, will be
/// called from the main thread between after the test's cleanup function.
extern void install_failure_callback(void (*cb)(void *), void *token, void (*cleanup)(void *));

/// can be called from a test's test_run function to fail the test.
/// This macro will kill the calling thread and cause the test to
/// exit.
#define report_fail(test)       _report_fail(test, __FILE__, __LINE__)
/// can be called from a test's test_run function to fail the test.
/// The failure will be annotated by the provided format string.
/// This macro will kill the calling thread and cause the test to
/// exit.
#define report_fail_msg(...)    _report_fail_msg(__FILE__, __LINE__, __VA_ARGS__)
extern void _report_fail(const struct test *test, const char *file, int line) __attribute__((noreturn));
extern void _report_fail_msg(const char *file, int line, const char *msg, ...)
    ATTRIBUTE_PRINTF(3, 4) __attribute__((noreturn));

/// @internal function called by TEST_LOOP
extern void test_loop_start(void) noexcept;
/// @internal function called by TEST_LOOP
extern void test_loop_end(void) noexcept;

/// may be called inside a test's test_run function.  It returns a
/// non-zero value if time remains in the test's time slot and the
/// test should continue to execute.
extern bool test_time_condition() noexcept;
#define test_time_condition(test)       test_time_condition()

/// Called from the TEST_LOOP macro to determine if loop should continue.
/// Argument N is the requested number of loop iterations. If idle cycle
/// injection is configured, this function will issue usleep() for calculated time.
extern bool test_loop_condition(int N) noexcept;

/// Returns true if this is a retry.
bool test_is_retry() noexcept __attribute__((pure));

/// outputs msg to the logs, prefixing it with the string "Platform issue:"
/// This function is usually used to log a warning when an error is detected
/// in a test's test_init or test_run functions that is due to a platform issue
/// rather than a problem with the device.  Examples, of such errors include
/// failures to allocate memory or create a file.
extern void log_platform_message(const char *msg, ...) ATTRIBUTE_PRINTF(1, 2);
extern void log_message(int thread_num, const char *msg, ...) ATTRIBUTE_PRINTF(2, 3);
extern void log_message_skip(int thread_num, SkipCategory c, const char *msg, ...)
    ATTRIBUTE_PRINTF(3, 4) __attribute__((cold));
/// logs binary data to the logs.  The data is specified in the data
/// parameter and the size of the data in bytes in the size parameter.
/// The message parameter provides a description of the data which
/// precedes it in the log file.  The data is output in hexadecimal.
extern void log_data(const char *message, const void *data, size_t size);
/// Logs the thread's context information (e.g., device this thread is assigned
/// to test). This must be the first logged message in the thread, ahead of
/// log_skip() if any.
/// @a msg must be a single line of properly-formatted YAML.
extern void log_thread_context(const char *msg, ...) ATTRIBUTE_PRINTF(1, 2);
/// Logs pre-formatted YAML to the logs.
extern void log_yaml(char levelchar, const char *yaml);
#define log_yaml(level, ...)        log_yaml(level[0], __VA_ARGS__)

/// retrieves the physical address of a given pointer.  Currently
/// this function is only supported on Linux and requires root
/// privileges.
uint64_t retrieve_physical_address(const volatile void *ptr);

/// Returns the error message after the last mmap() call failed. This function
/// must be called before anything overwrites @c errno or @c GetLastError().
/// This is for mmap() because we implement a compatibility layer for Windows.
const char *strerror_for_mmap();

#if defined(__linux__) && defined(__x86_64__)
/// reads the value of the MSR, specified by msr, of CPU cpu.
/// The value is returned in the value parameter.  The function
/// returns true if the value can be read and false otherwise.
/// This function is only supported on Linux and requires root
/// privileges.
bool read_msr(int cpu, uint32_t msr, uint64_t *value);
/// writes the value specified by value to the MSR, specified by msr,
/// of CPU cpu.  The function returns true if the value can be written
/// and false otherwise.   This function is only supported on Linux and
/// requires root privileges.
bool write_msr(int cpu, uint32_t msr, uint64_t value);
#else
static inline bool read_msr(int cpu, uint32_t msr, uint64_t *value)
{
    (void) cpu; (void) msr; (void) value;
    return false;
}
static inline bool write_msr(int cpu, uint32_t msr, uint64_t value)
{
    (void) cpu; (void) msr; (void) value;
    return false;
}
#endif

/// Interface for C-based tests
struct DeviceScheduler;
extern struct DeviceScheduler *device_scheduler;
void reschedule_internal(struct DeviceScheduler *) __attribute__((nonnull));
static inline void reschedule(void)
{
    if (device_scheduler)
        reschedule_internal(device_scheduler);
}

/// Calls aligned_alloc but first checks to see whether size is a multiple
/// of alignment.  If it is not, the requested size of the allocation is increased
/// so that size is a multiple of alignment ensuring that the pre-requisites of
/// aligned_alloc are met.
static inline void *aligned_alloc_safe(size_t alignment, size_t size)
{
    extern void *aligned_alloc(size_t, size_t); // in case it isn't defined
    if (alignment < sizeof(void*))
        alignment = sizeof(void*);
    size_t aligned_size = (size / alignment) * alignment;
    if (aligned_size < size)
        aligned_size += alignment;
    return aligned_alloc(alignment, aligned_size);
}

/// Returns a random unsigned 32 bit integer.
extern uint32_t random32(void);
/// Returns a random unsigned 64 bit integer.
extern uint64_t random64(void);
/// Returns a random unsigned 128 bit integer.
extern __uint128_t random128(void);
/// Sets each byte in the buffer pointed to by dest to a random value.
/// The size of the buffer in bytes is provided by the n parameter.
extern void *memset_random(void *dest, size_t n);
/// Generates a random, positive 32 bit floating point number between
/// 0.0 and scale.
extern float frandomf_scale(float scale);
/// Generates a random, positive 64 bit floating point number between
/// 0.0 and scale.
extern double frandom_scale(double scale);
/// Generates a random, positive 80 bit floating point number between
/// 0.0 and scale.
extern long double frandoml_scale(long double scale);
/// Generates a random, positive 32 bit floating point number between
/// 0.0 and 1.0.
static inline float frandomf()
{
    return frandomf_scale(1.0);
}
/// Generates a random, positive 64 bit floating point number between
/// 0.0 and 1.0.
static inline double frandom()
{
    return frandom_scale(1.0);
}
/// Generates a random, positive 80 bit floating point number between
/// 0.0 and 1.0.
static inline long double frandoml()
{
    return frandoml_scale(1.0L);
}

/// Returns a 64 bit unsigned integer in which num_bits_to_set of the
/// first bitwidth bits are randomly set.  For example,
/// set_random_bits(2, 8) would return a uint64_t in which 2 of the
/// least significant 8 bits are randomly set and all other bits are 0.
uint64_t set_random_bits(unsigned num_bits_to_set, uint32_t bitwidth);

extern device_features_t device_features;

/// thread_num always contains the integer identifier for the executing
/// thread.  It can be used to index the device_info array and is equivalent
/// to the thread parameter in the test_run function.
#ifdef __llvm__
extern thread_local int thread_num;
#else
extern __thread int thread_num __attribute__((tls_model("initial-exec")));
#endif

/// Returns the number of hardware threads available to a
/// test.  It is equal to the number of test threads the framework runs.
/// Normally, this value is equal to the number of CPU threads in the
/// device under test but the value can be lower if --cpuset option
/// is used, the tests specifies a value for test.max_threads or the OS
/// restricts the number of CPUs sandstone can see.
int thread_count() __attribute__((pure));

/// Returns the number of devices (CPUs or GPUs) available to a test.
/// Normally equal to thread_count(), but tracked separately.
int device_count() __attribute__((pure));

/// Returns the number of physical CPU packages (a.k.a. sockets) available to a
/// test.
int num_packages() __attribute__((pure));

extern int8_t sandstone_verbosity_level() __attribute__((pure));

#ifdef __cplusplus
}

template <typename T, size_t E> inline void memset_random(std::span<T, E> span)
{
    memset_random(span.data(), span.size_bytes());
}

template <typename T, size_t N> inline void memset_random(std::array<T, N> &arr)
{
    memset_random(std::span(arr));
}

template <typename T> inline void memset_random(std::vector<T> &vec)
{
    memset_random(std::span(vec));
}

extern void log_thread_context(std::string_view msg);

constexpr inline test_flags operator|(test_flag f1, test_flag f2)
{
    return test_flags(unsigned(f1) | unsigned(f2));
}

template <typename Callback> void install_failure_callback(Callback cb)
    requires std::is_invocable_v<Callback>
{
    using Stateless = void (*)();
    if constexpr (std::is_constructible_v<Stateless, Callback>) {
        install_failure_callback(reinterpret_cast<void (*)(void *)>(+cb), nullptr, nullptr);
    } else {
        auto call_cb = [](void *token) {
            (*static_cast<Callback *>(token))();
        };
        auto cleanup_cb = [](void *token) {
            delete static_cast<Callback *>(token);
        };
        auto copy = new Callback(std::forward<Callback>(cb));
        install_failure_callback(call_cb, copy, cleanup_cb);
    }
}

namespace SandstoneDataDetails {

// range_value_t<T> must itself be a ValidDataType (not merely trivially
// copyable), because the comparison is reported through a DataType tag and
// an opaque struct (padding, pointer members, etc.) cannot be soundly
// compared via raw memcmp just because it happens to be trivially copyable.
template <typename T>
concept ContiguousComparable =
    std::ranges::contiguous_range<T> &&
    std::ranges::sized_range<T> &&
    ValidDataType<std::ranges::range_value_t<T>> &&
    requires (const T &range) {
        { std::ranges::data(range) } -> std::convertible_to<const std::ranges::range_value_t<T> *>;
        std::ranges::size(range);
    };

} // namespace SandstoneDataDetails

namespace SandstoneMemcmpOrFail {
using namespace SandstoneDataDetails;
template <typename Callback> concept FormatterFunction =
        std::is_invocable_r_v<std::string, Callback>
        || std::is_invocable_r_v<std::string, Callback, ptrdiff_t>
        || std::is_null_pointer_v<Callback>;

using FormatterCallback = std::string (*)(const void *token1, void *token2, ptrdiff_t idx);
[[noreturn, gnu::cold]] void
report(const void *, const void *, size_t, DataType, FormatterCallback,
       const void * = nullptr, void * = nullptr);
bool test_formatter(std::function<std::string ()> cb, size_t max);
bool test_formatter(std::function<std::string (ptrdiff_t)> cb, size_t max);

template <FormatterFunction Fn> static inline auto make_formatter_cb(const Fn &formatter)
{
    struct R {
        FormatterCallback cb;
        const void *token;
    } result = {};
    if constexpr (!std::is_null_pointer_v<Fn> && !SandstoneConfig::NoLogging) {
        result.token = &formatter;
        result.cb = [](const void *token, void *, ptrdiff_t idx) -> std::string {
            auto formatter = static_cast<const Fn *>(token);
            if constexpr (std::is_invocable_v<Fn>)
                return (*formatter)();
            else
                return (*formatter)(idx);
        };
    }
    return result;
}

/// compares the arrays actual and expected, both of which are expected to have
/// count elements, and fails the test if the two arrays are not equal. In the
/// case of a mismatch the calling thread will exit and diagnostic information
/// will be output to the logs to indicate the first mismatch detected. The
/// callback @p formatter will be called with the index of where in the array
/// the mismatch was detected and is supposed to return a string with
/// information to include in the logs.
template <ValidDataType T, FormatterFunction Fn>
static inline void memcmp_or_fail(const T *actual, const T *expected, size_t count, Fn formatter)
{
    constexpr DataType type = TypeToDataType<T>::Type;
    size_t elemSize = 1;
    if constexpr (!std::is_same_v<T, void>)
        elemSize = sizeof(T);
    if (memcmp_equal<type>(actual, expected, count * elemSize)) [[likely]] {
        if constexpr (!std::is_null_pointer_v<Fn>)
            assert(test_formatter(formatter, count));
        return;         // no mismatch!
    }

    auto [cb, token] = make_formatter_cb(formatter);
    report(actual, expected, count * elemSize, type, cb, token);
    __builtin_unreachable();
}

template <ValidDataType T> static inline void
memcmp_or_fail(const T *actual, const T *expected, size_t count)
{
    return memcmp_or_fail(actual, expected, count, nullptr);
}

// Container overload with a formatter. It compares two contiguous ranges of
// the same element type and reports a mismatch through the formatter. The
// element type is already guaranteed to be a ValidDataType by
// ContiguousComparable, because the failure path reports a DataType tag.
template <ContiguousComparable T, FormatterFunction Fn>
static inline void memcmp_or_fail(const T &actual, const T &expected, Fn formatter)
{
    using U = std::ranges::range_value_t<T>;
    size_t n_actual = std::ranges::size(actual);
    size_t n_expected = std::ranges::size(expected);
    // TODO: a size mismatch does not identify which call failed when a test
    // makes several of these calls.
    if (n_actual != n_expected)
        report_fail_msg("container size mismatch: %zu vs %zu", n_actual, n_expected);

    constexpr DataType type = TypeToDataType<U>::Type;
    const void *actualData = std::ranges::data(actual);
    const void *expectedData = std::ranges::data(expected);
    if (memcmp_equal<type>(actualData, expectedData, n_actual * sizeof(U))) [[likely]] {
        if constexpr (!std::is_null_pointer_v<Fn>)
            assert(test_formatter(formatter, n_actual));
        return;         // no mismatch!
    }

    auto [cb, token] = make_formatter_cb(formatter);
    report(actualData, expectedData, n_actual * sizeof(U), type, cb, token);
    __builtin_unreachable();
}

// Container overload without a formatter.
template <ContiguousComparable T>
static inline void memcmp_or_fail(const T &actual, const T &expected)
{
    return memcmp_or_fail(actual, expected, nullptr);
}

/// Checks that the array pointed to by actual (which has count elements of type
/// T) is entirely filled with copies of pattern, and fails the test otherwise.
/// This complements memcmp_or_fail() for tests that expect a buffer to hold a
/// single repeated value (e.g. a fill/eviction marker) instead of a golden
/// reference array. Additional overloads for other pattern types can be added
/// by calling this template directly.
template <ValidDataType T, typename TesterFn, typename ReportFailureFn>
static inline void memcmp_pattern_or_fail_common(const T *actual, T pattern, size_t count,
                                                 TesterFn tester_fn, ReportFailureFn report_failure_fn)
{
    constexpr DataType type = TypeToDataType<T>::Type;
    size_t elem_size = sizeof(T);

    // self-comparison trick: every element equals actual[0], and actual[0]
    // equals pattern; avoids allocating a full reference buffer on the (common)
    // success path
    bool matches = count == 0
            || (memcmp_equal<type>(actual, &pattern, elem_size)
                && (count == 1 || memcmp_equal<type>(actual, actual + 1, (count - 1) * elem_size)));
    if (matches) [[likely]] {
        tester_fn();
        return;
    }

    // mismatch found: build a reference buffer so the existing reporting/logging code,
    // which diffs two equally-sized buffers, can be reused unchanged
    auto expected = std::make_unique<T[]>(count);
    for (size_t i = 0; i < count; ++i)
        memcpy(&expected[i], &pattern, elem_size);

    report_failure_fn(expected.get());
}

template <ValidDataType T, FormatterFunction Fn>
static inline void memcmp_pattern_or_fail(const T *actual, T pattern, size_t count, Fn formatter)
{
    constexpr DataType type = TypeToDataType<T>::Type;
    memcmp_pattern_or_fail_common(actual, pattern, count, [&] {
        if constexpr (!std::is_null_pointer_v<Fn>)
            assert(test_formatter(formatter, count));
    }, [&](const T *expected) {
        auto [cb, token] = make_formatter_cb(formatter);
        report(actual, expected, count * sizeof(T), type, cb, token);
    });
}

template <ValidDataType T> static inline void
memcmp_pattern_or_fail(const T *actual, T pattern, size_t count)
{
    memcmp_pattern_or_fail(actual, pattern, count, nullptr);
}

/// Checks that the buffer pointed to by actual is entirely filled with count
/// copies of the byte value pattern, and fails the test otherwise. Convenience
/// wrapper around memcmp_pattern_or_fail<uint8_t>() for the common case of
/// validating byte-filled buffers.
template <FormatterFunction Fn>
static inline void memcmp_byte_or_fail(const void *actual, uint8_t pattern, size_t count, Fn formatter)
{
    memcmp_pattern_or_fail(static_cast<const uint8_t *>(actual), pattern, count, formatter);
}

static inline void memcmp_byte_or_fail(const void *actual, uint8_t pattern, size_t count)
{
    memcmp_byte_or_fail(actual, pattern, count, nullptr);
}
}

using SandstoneMemcmpOrFail::memcmp_or_fail;
using SandstoneMemcmpOrFail::memcmp_pattern_or_fail;
using SandstoneMemcmpOrFail::memcmp_byte_or_fail;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-security"
template <SandstoneDataDetails::ValidDataType T, typename... FmtArgs>
static inline void memcmp_pattern_or_fail(const T *actual, T pattern, size_t count, const char *fmt, FmtArgs &&... args)
{
    if (SandstoneConfig::NoLogging)
        fmt = nullptr;

    if (!fmt)
        return memcmp_pattern_or_fail(actual, pattern, count);

    constexpr DataType type = SandstoneDataDetails::TypeToDataType<T>::Type;
    SandstoneMemcmpOrFail::memcmp_pattern_or_fail_common(actual, pattern, count, [&] {
        assert(_memcmp_or_fail_check_fmt(fmt, std::forward<FmtArgs>(args)...));
    }, [&](const T *expected) {
        _memcmp_fail_report(actual, expected, count * sizeof(T), type, fmt, std::forward<FmtArgs>(args)...);
    });
}

/// compares the arrays actual and expected, both of which are expected to have count elements,
/// and fails the test if the two arrays are not equal.  In the case of a mismatch the calling
/// thread will exit and diagnostic information will be output to the logs to indicate the
/// first mismatch detected.  The fmt and args arguments can be used to provide additional
/// information about the comparison being performed.  These fields are useful if a test performs
/// more than one array comparison.  Note count is the number of elements in each array and
/// not the number of bytes they contain.
template <typename T, typename... FmtArgs> static inline std::enable_if_t<SandstoneDataDetails::TypeToDataType<T>::IsValid>
memcmp_or_fail(const T *actual, const T *expected, size_t count, const char *fmt, FmtArgs &&... args)
{
    constexpr DataType type = SandstoneDataDetails::TypeToDataType<T>::Type;
    size_t elemSize = 1;
    if constexpr (!std::is_same_v<T, void>)
        elemSize = sizeof(T);

    if (SandstoneConfig::NoLogging)
        fmt = nullptr;
    if (!fmt)
        return memcmp_or_fail(actual, expected, count);

    // printf style instead
    if (!SandstoneDataDetails::memcmp_equal<type>(actual, expected, count * elemSize))
        _memcmp_fail_report(actual, expected, count * elemSize, type, fmt, std::forward<FmtArgs>(args)...);
    assert(_memcmp_or_fail_check_fmt(fmt, std::forward<FmtArgs>(args)...));
}
#pragma GCC diagnostic pop

template <typename... FmtArgs>
static inline void memcmp_byte_or_fail(const void *actual, uint8_t pattern, size_t count, const char *fmt, FmtArgs &&... args)
{
    memcmp_pattern_or_fail(static_cast<const uint8_t *>(actual), pattern, count, fmt, std::forward<FmtArgs>(args)...);
}

#else
#define memcmp_fail_report(actual, expected, size, fmt, ...)        \
    __extension__ ({                                                \
        enum DataType _type = DATATYPEFORTYPE(*(_actual));          \
        size_t _size2 = sizeof(*_actual) * (size);                  \
        _Pragma("GCC diagnostic push");                             \
        _Pragma("GCC diagnostic ignored \"-Wformat-security\"");    \
        _Pragma("GCC diagnostic ignored \"-Wunused-variable\"");    \
        _memcmp_fail_report((actual), (expected), _size2, _type,    \
                            *(fmt) ? (fmt) : NULL, ##__VA_ARGS__);  \
        _Pragma("GCC diagnostic pop");                              \
    })

#define _memcmp_or_fail(actual, expected, size, fmt, ...)           \
    __extension__ ({                                                \
        __auto_type _actual = (actual);                             \
        __auto_type _expected = (expected);                         \
        size_t _size = sizeof(*_actual) * (size);                   \
        if (!SANDSTONE_MEMCMP_EQUAL(_actual, _expected, _size))     \
            memcmp_fail_report(_actual, _expected, (size), fmt, ##__VA_ARGS__); \
        assert(_memcmp_or_fail_check_fmt((fmt), ##__VA_ARGS__));    \
    })
#define memcmp_or_fail(actual, expected, size, ...) \
    _memcmp_or_fail(actual, expected, size, "" __VA_ARGS__)

#define _memcmp_or_fail_cb(actual, expected, size, cb, token)       \
    __extension__ ({                                                \
        __auto_type _actual = actual;                               \
        __auto_type _expected = expected;                           \
        size_t _size = sizeof(*_actual) * size;                     \
        enum DataType _type = DATATYPEFORTYPE(*_actual);            \
        if (__builtin_expect(!SANDSTONE_MEMCMP_EQUAL(_actual, _expected, _size), 0)) \
            _memcmp_fail_report_cb(_actual, _expected, _size, _type,\
                                   cb, token);                      \
        _Pragma("GCC diagnostic push")                              \
        _Pragma("GCC diagnostic ignored \"-Waddress\"")             \
        assert(!cb || _memcmp_fail_check_cb(cb, token, size));      \
        _Pragma("GCC diagnostic pop")                               \
    })
#define memcmp_or_fail_cb(actual, expected, size, cb, token)        \
    _memcmp_or_fail_cb((actual), (expected), (size), (cb), (token))
#endif

#if SANDSTONE_NO_LOGGING
#  undef log_data
#  undef log_error
#  undef log_warning
#  undef log_info
#  undef log_yaml
#  undef report_fail
#  undef report_fail_msg

#  define install_failure_callback(cb, ...)     (void)cb

#  define log_data(message, data, size)     (void)0
#  define log_error(...)                    log_message(thread_num, SANDSTONE_LOG_ERROR "")
#  define log_warning(...)                  (void)0
#  define log_info(...)                     (void)0
#  define log_yaml(level, ...)              log_yaml(level[0], NULL)
#  define report_fail(test)                 _report_fail(test, NULL, 0)
#  define report_fail_msg(...)              _report_fail_msg(NULL, 0, NULL)

#  define log_message(thrnum, msg, ...)     ({ if (msg[0] == SANDSTONE_LOG_ERROR[0]) log_message(thrnum, SANDSTONE_LOG_ERROR); })
#  define log_platform_message(msg, ...)    ({ if (msg[0] == SANDSTONE_LOG_ERROR[0]) log_platform_message(SANDSTONE_LOG_ERROR); })
#  define log_message_skip(thr, cat, ...)   log_message_skip(thr, cat, NULL)

#  ifdef memcmp_fail_report
#    define _memcmp_fail_report(actual, expected, size, type, ...) \
        _memcmp_fail_report(actual, expected, size, type, NULL)
#  endif
#  undef memcmp_or_fail_cb
#  define memcmp_or_fail_cb(actual, expected, size, cb, token)     \
    _memcmp_or_fail_cb((actual), (expected), (size), NULL, NULL)
#endif

#ifdef __cplusplus
/**
 * @brief Static C++ test runner to instantiate appropriate test class
 *
 * The runner handles two modes of operation:
 * - N is provided - the runner will run TEST_LOOP with N iterations with the
 *   context built by per_cpu_context().
 *   The context is supported but optional, if per_cpu_context() is not defined,
 *   the runner will run() N-loops without context;
 * - N is not provided - the runner will call run() once, and it is the class's
 *   duty to run TEST_LOOP properly (including context handling if needed).
 *
 * @warning All init()/run()/cleanup() static functions must be added to the test
 * declaration to properly handle test class lifecycle.
 */
template<class T, uint32_t N = 0>
class TestRunner
{
public:
    // prevent instantiation of the runner class itself
    TestRunner(void) = delete;
    ~TestRunner(void) = delete;

    // test context
    static int init(struct test *test)
    {
        assert((test->data == nullptr) && (!!"Test runner already initialized"));
        T* t;
        if constexpr (requires { new T(test); }) {
            t = new T(test);
        } else {
            t = new T();
        }
        test->data = t;
        int ret;
        if constexpr (requires { t->init(test); }) {
            ret = t->init(test);
        } else if constexpr (requires { t->init(); }) {
            ret = t->init();
        } else {
            ret = EXIT_SUCCESS;
        }
        // if initialization hasn't succeeded, the cleanup() won't be called.
        // It is required to release the resources here
        if (ret != EXIT_SUCCESS) {
            test->data = nullptr;
            delete t;
        }
        return ret;
    }

    static int run(struct test *test, int cpu)
    {
        assert((test->data != nullptr) && (!!"Test runner not initialized"));
        T* t = static_cast<T*>(test->data);
        int ret = EXIT_SKIP;

        if constexpr (N != 0) {
            if constexpr (requires { t->per_cpu_context(test, cpu); }) {
                auto context = t->per_cpu_context(test, cpu);
                if constexpr (requires { t->run(context); }) {
                    TEST_LOOP(test, N) {
                        ret = t->run(context);
                        if (ret != EXIT_SUCCESS) {
                            break;
                        }
                    }
                } else {
                    static_assert(false, "Test class must have run(context) method if per_cpu_context() is defined");
                }
            } else if constexpr (requires { t->per_cpu_context(cpu); }) {
                auto context = t->per_cpu_context(cpu);
                if constexpr (requires { t->run(context); }) {
                    TEST_LOOP(test, N) {
                        ret = t->run(context);
                        if (ret != EXIT_SUCCESS) {
                            break;
                        }
                    }
                } else {
                    static_assert(false, "Test class must have run(context) method if per_cpu_context() is defined");
                }
            } else if constexpr (requires { t->per_cpu_context(); }) {
                auto context = t->per_cpu_context();
                if constexpr (requires { t->run(context); }) {
                    TEST_LOOP(test, N) {
                        ret = t->run(context);
                        if (ret != EXIT_SUCCESS) {
                            break;
                        }
                    }
                } else {
                    static_assert(false, "Test class must have run(context) method if per_cpu_context() is defined");
                }
            } else {
                if constexpr (requires { t->run(test, cpu); }) {
                    TEST_LOOP(test, N) {
                        ret = t->run(test, cpu);
                        if (ret != EXIT_SUCCESS) {
                            break;
                        }
                    }
                } else if constexpr (requires { t->run(cpu); }) {
                    TEST_LOOP(test, N) {
                        ret = t->run(cpu);
                        if (ret != EXIT_SUCCESS) {
                            break;
                        }
                    }
                } else if constexpr (requires { t->run(); }) {
                    TEST_LOOP(test, N) {
                        ret = t->run();
                        if (ret != EXIT_SUCCESS) {
                            break;
                        }
                    }
                } else {
                    static_assert(false, "Test class must have run(test, cpu) or run(cpu) or run() method");
                }
            }
        } else {
            // N is not provided to the runner, it is the class's duty to run TEST_LOOP properly.
            // The context is not supported in this mode, it is expected to be handled by run() itself
            if constexpr (requires { t->run(test, cpu); }) {
                ret = t->run(test, cpu);
            } else if constexpr (requires { t->run(cpu); }) {
                ret = t->run(cpu);
            } else if constexpr (requires { t->run(); }) {
                ret = t->run();
            } else {
                static_assert(false, "Test class must have run(test, cpu) or run(cpu) or run() method");
            }
        }
        return ret;
    }

    static int cleanup(struct test *test)
    {
        assert((test->data != nullptr) && (!!"Test runner not initialized"));
        T* t = static_cast<T*>(test->data);
        int ret;
        if constexpr (requires { t->cleanup(test); }) {
            ret = t->cleanup(test);
        } else if constexpr (requires { t->cleanup(); }) {
            ret = t->cleanup();
        } else {
            ret = EXIT_SUCCESS;
        }
        test->data = nullptr;
        delete t;
        return ret;
    }
};

// TestRunner idiom, N (number of iterations) is the first argument
template<uint32_t N, class T>
using TestRunnerN = TestRunner<T, N>;

class CpuNotSupported
{
public:
    int init() {
        log_skip(CpuNotSupportedSkipCategory, "Not supported on this platform");
        return EXIT_SKIP;
    }

    int run() {
        __builtin_unreachable();
    }
};

class OsNotSupported
{
public:
    int init() {
        log_skip(OsNotSupportedSkipCategory, "Not supported on this OS");
        return EXIT_SKIP;
    }

    int run() {
        __builtin_unreachable();
    }
};
#endif // __cplusplus

#endif  /* __INCLUDE_GUARD_SANDSTONE_H_ */
