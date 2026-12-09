# Copyright 2022 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0

# Changes from Qualcomm Technologies, Inc. are provided under the following license:
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
# SPDX-License-Identifier: BSD-3-Clause-Clear

# Usage model for the framework is that it is included by the application
# (e.g., OpenDCDiag) using Meson's `subdir()` command. This allows for elevating
# the framework's code to the directory level of the application.
# However, this implicitly creates an API contract where the application needs
# to supply certain variables to the framework before the `subdir()` command is
# invoked. Following ensures that all required variables are set before the
# framework is included. This is mostly for the application developer's benefit,
# because without these variables, the compilation will fail either way.

fs = import('fs')

# Required variables, assert if not set
assert(is_variable('top_incdir'), 'top_incdir is not set!')
assert(is_variable('python'), 'python interpreter not found!')
assert(is_variable('perl'), 'perl interpreter not found!')
assert(is_variable('cc'), 'C compiler not configured!')
assert(is_variable('cpp'), 'C++ compiler not configured!')
assert(is_variable('boost_dep'), 'boost dependency not found!')

# Optional variables, set default values if not set
if is_variable('unittests_sources') == false
    unittests_sources = []
endif

if is_variable('device_type') == false
    # Defaults to 'cpu'. Choices: 'cpu', 'gpu' (defined in the application's meson_options)
    device_type = 'cpu'
endif
if is_variable('debug_c_flags') == false
    debug_c_flags = []
endif
if is_variable('march_flags') == false
    march_flags = []
endif
if is_variable('march_generic_flags') == false
    march_generic_flags = []
endif
if is_variable('default_cpp_flags') == false
    default_cpp_flags = []
endif
if is_variable('default_cpp_warn') == false
    default_cpp_warn = []
endif

framework_config = configuration_data()
framework_config.set10('SANDSTONE_STATIC', false) # sysdeps may override

if device_type == 'cpu'
    framework_config.set10('SANDSTONE_DEVICE_CPU', true)
    framework_config.set10(
        'SANDSTONE_FREQUENCY_MANAGER',
        not get_option('framework_options').contains('restricted-cmdline')
    )
elif device_type == 'gpu'
    framework_config.set10('SANDSTONE_DEVICE_GPU', true)
elif device_type == 'idxd'
    framework_config.set10('SANDSTONE_DEVICE_IDXD', true)
else
    error('Unknown device type: ' + device_type)
endif

sysdeps_dir = 'sysdeps' / target_machine.system()
devicedeps_dir = 'device' / device_type
devicedeps_sys_dir = ''
if fs.is_dir(devicedeps_dir / 'sysdeps' / target_machine.system())
    devicedeps_sys_dir = devicedeps_dir / 'sysdeps' / target_machine.system()
endif

if target_machine.system() == 'cygwin'
    sysdeps_dir = 'sysdeps/windows'
endif

framework_incdir = [
    top_incdir,
    include_directories(
        [
            '.',
            sysdeps_dir,
            devicedeps_dir,
            devicedeps_sys_dir,
        ],
    ),
]

framework_files = files()
generated_files = files()
extra_objects = []
premain_files = []

# Run device-specific build steps early to ensure that any auto-generated
# file is available before anything else.
subdir(devicedeps_dir)

if meson.current_source_dir() == join_paths(meson.project_source_root(), 'framework')
    configure_file(
        input: [
            'scripts/make-gitid.pl',
        ],
        output: 'gitid.h',
        encoding: 'ascii',
        command: [
            perl,
            '@INPUT0@',
            '@OUTPUT@',
            'opendcdiag',
            get_option('version_suffix'),
        ],
    )
else
    message('opendcdiag: not generating gitid.h -- likely included as subdir')
endif

builtin_test_list_inputs = get_option('builtin_test_list')
generated_files += custom_target(
    'sandstone_test_lists.h',
    input: [],
    output: [
        'sandstone_test_lists.h',
        'sandstone_test_lists.cpp',
    ],
    command: [
        python,
        files('scripts/generate_test_list.py'),
        '@OUTPUT@',
        meson.project_source_root(),
        builtin_test_list_inputs,
    ],
)

if cc.has_type('_Float16') and cpp.has_type('_Float16')
    framework_config.set('SANDSTONE_FP16_TYPE', '_Float16')
elif cc.has_type('__fp16') and cpp.has_type('__fp16')
    framework_config.set('SANDSTONE_FP16_TYPE', '__fp16')
endif

framework_config.set10('SANDSTONE_BUILTIN_TEST_LIST', get_option('builtin_test_list') != '')
framework_config.set_quoted('SANDSTONE_EXECUTABLE_NAME', get_option('executable_name'))
framework_config.set_quoted('SANDSTONE_FALLBACK_EXEC', get_option('fallback_exec'))

default_exec_mode = get_option('default_exec_mode')
if default_exec_mode == 'auto'
    default_exec_mode = host_machine.system() == 'windows' ? 'exec' : 'fork'
endif
framework_config.set(
    'SANDSTONE_DEFAULT_FORK_MODE',
    'ForkMode::' + {
        'no' : 'no_fork',
        'fork' : 'fork_each_test',
        'exec' : 'exec_each_test',
    }[default_exec_mode],
)

framework_config.set10('SANDSTONE_NO_LOGGING', get_option('logging_format') == 'no_output')
framework_config.set(
    'SANDSTONE_DEFAULT_LOGGING',
    'TestConfig::OutputFormat::' + get_option('logging_format'),
)
framework_config.set10(
    'SANDSTONE_NO_TEST_NAMES',
    get_option('framework_options').contains('no-test-names') or
    get_option('logging_format') == 'no_output'
)
framework_config.set10(
    'SANDSTONE_RESTRICTED_CMDLINE',
    get_option('framework_options').contains('restricted-cmdline'),
)
framework_config.set10(
    'SANDSTONE_ALLOW_STDOUT_FROM_TESTS',
    get_option('framework_options').contains('allow-stdout-from-tests')
)
if get_option('framework_options').contains('no-child-debug')
    framework_config.set10('SANDSTONE_CHILD_DEBUG_CRASHES', false)
    framework_config.set10('SANDSTONE_CHILD_DEBUG_HANGS', false)
    framework_config.set10('SANDSTONE_CHILD_BACKTRACE', false)
else
    framework_config.set10(
        'SANDSTONE_CHILD_DEBUG_CRASHES',
        not get_option('framework_options').contains('no-child-debug-crashes'),
    )
    framework_config.set10(
        'SANDSTONE_CHILD_DEBUG_HANGS',
        not get_option('framework_options').contains('no-child-debug-hangs'),
    )
    framework_config.set10(
        'SANDSTONE_CHILD_BACKTRACE',
        not get_option('framework_options').contains('no-child-backtrace'),
    )
endif

framework_config.set10(
    'SANDSTONE_ULOG',
    not get_option('framework_options').contains('no-ulog'),
)

framework_config.set10('SANDSTONE_SSL_BUILD', get_option('ssl_link_type') != 'none')
framework_config.set10(
    'SANDSTONE_SSL_LINKED',
    get_option('ssl_link_type') == 'static'
    or get_option('ssl_link_type') == 'dynamic',
)

framework_files += files(
    'Floats.cpp',
    'crosscheck.cpp',
    'crosscheck_state.cpp',
    'generated_vectors.c',
    'logging.cpp',
    'random.cpp',
    'random_engine.cpp',
    'sandstone.cpp',
    'sandstone_chrono.cpp',
    'sandstone_context_dump.cpp',
    'sandstone_data.cpp',
    'sandstone_opts.cpp',
    'sandstone_run.cpp',
    'sandstone_generation.cpp',
    'sandstone_test_groups.cpp',
    'sandstone_tests.cpp',
    'sandstone_thread.cpp',
    'sandstone_ulog.cpp',
    'sandstone_utils.cpp',
    'static_vectors.c',
    'test_knobs.cpp',
)

if framework_config.get('SANDSTONE_SSL_BUILD') == 1
  # Look for libcrypto
  crypto_dep = dependency('libcrypto',
                        version: '>= 3.0',
                        required: false,
                        static: get_option('ssl_link_type') == 'static')
  if crypto_dep.found()
      framework_files += ['sandstone_ssl.cpp', 'sandstone_ssl_rand.cpp']

        if framework_config.get('SANDSTONE_SSL_LINKED') == 0
            # If we're trying to dlopen() only, we need to be more careful
            crypto_dep = crypto_dep.partial_dependency(
                compile_args: true,
                includes: true,
                link_args: false,
                links: false,
            )
        endif
        unittests_sources += files('sandstone_ssl.cpp')
        unittests_deps += [crypto_dep, dl_dep]
    else
        # If we cannot find libcrypto, disable SSL build
        framework_config.set10('SANDSTONE_SSL_BUILD', 0)
    endif
endif

if get_option('selftests')
    framework_files += files(
        'selftest.c',
        'selftest.cpp',
        'selftest_crosscheck_inputs.c',
        'selftest_crosscheck_outputs.cpp',
        'selftest_crosscheck_outputs.c',
        'selftest_crosscheck_outputs_peer.cpp',
        'selftest_crosscheck_outputs_conflict.c',
    )
else
    default_c_flags += [
        '-DNO_SELF_TESTS',
    ]
    default_cpp_flags += [
        '-DNO_SELF_TESTS',
    ]
endif

if get_option('fuzzing') == true
    framework_files += files('fuzzing.c')

    afl_dir = get_option('afl_inc')
    lookup_dirs = []
    if afl_dir != ''
        lookup_dirs += afl_dir
    endif
    find_program('afl-fuzz', required: true, dirs: lookup_dirs)
    cc = meson.get_compiler('c')
    afl_header = cc.check_header(
        'afl-fuzz.h',
        include_directories: include_directories(lookup_dirs),
        required: true,
    )
    framework_incdir += include_directories(afl_dir)
endif

if target_machine.system() != 'windows' and target_machine.system() != 'cygwin'
    framework_files += [
        'forkfd/forkfd.c',
    ]
endif
if target_machine.system() == 'darwin'
    framework_files += [
        'sandstone_sections.S',
    ]
endif

framework_extra_cpp_args = []

if target_machine.system() != 'windows' and target_machine.system() != 'cygwin'
    subdir('sysdeps/unix')
endif
subdir(sysdeps_dir)

if premain_files.length() > 0
    framework_main_a = static_library(
        'framework_main',
        premain_files,
        build_by_default: false,
        include_directories: [
            framework_incdir,
        ],
        cpp_args: [
            debug_c_flags,
            march_generic_flags,
            default_cpp_flags,
            default_cpp_warn,
        ],
    )
    extra_objects += framework_main_a.extract_all_objects(recursive: false)
endif

configure_file(
    input: 'sandstone_config.h.in',
    output: 'sandstone_config.h',
    configuration: framework_config,
)

framework_a = static_library(
    'framework',
    framework_files,
    generated_files,
    build_by_default: false,
    include_directories: [
        framework_incdir,
    ],
    objects: extra_objects,
    dependencies: [
        boost_dep,
    ],
    c_args: [
        debug_c_flags,
        march_flags,
        default_c_flags,
        default_c_warn,
    ],
    cpp_args: [
        debug_c_flags,
        march_flags,
        default_cpp_flags,
        default_cpp_warn,
        framework_extra_cpp_args,
    ],
)

unittests_sources += files(
    'random_engine.cpp',
    'unit-tests/random_tests.cpp',
    'crosscheck_state.cpp',
    'sandstone_chrono.cpp',
    'sandstone_data.cpp',
    'sandstone_opts.cpp',
    'test_knobs.cpp',
    'unit-tests/tests_dummy.cpp',
    'unit-tests/test_knob_tests.cpp',
    'unit-tests/crosscheck_input_tests.c',
    'unit-tests/crosscheck_input_tests.cpp',
    'unit-tests/crosscheck_output_peer.cpp',
    'unit-tests/crosscheck_output_tests.cpp',
    'unit-tests/generation_tests.cpp',
    'unit-tests/opts_parser_tests.cpp',
    'unit-tests/sandstone_test_utils_tests.cpp',
    'unit-tests/topology_tests.cpp',
)

if host_machine.cpu_family() == 'x86_64'
    unittests_sources += files(
        'sandstone_utils.cpp',
        'Floats.cpp',
        'unit-tests/sandstone_contiguous_comparable_tests.cpp',
        'unit-tests/sandstone_report_stubs.cpp',
        'unit-tests/sandstone_data_tests.cpp',
        'unit-tests/sandstone_utils_tests.c',
        'unit-tests/sandstone_utils_tests.cpp',
    )
endif

unittests_flags += [
    '-DSANDSTONE_UNITTESTS',
]
