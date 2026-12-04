#!/usr/bin/bats
# -*- mode: sh -*-
# Copyright 2022 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0
load ../testenv
load helpers

@test "time parse negative" {
    # positive parsing with the YAML header below
    run $SANDSTONE -t xyzzy
    ((status == 64))
    [[ "$output" = *": invalid time \"xyzzy\": could not parse"* ]]

    run $SANDSTONE -t 1yr
    ((status == 64))
    [[ "$output" = *": invalid time \"1yr\": unknown time unit"* ]]

    run $SANDSTONE -t 1d
    ((status == 64))
    [[ "$output" = *": invalid time \"1d\": unknown time unit"* ]]

    run $SANDSTONE -t 1000us
    ((status == 64))
    [[ "$output" = *": invalid time \"1000us\": unknown time unit"* ]]

    out_of_range() {
        local t=$1
        run $SANDSTONE -t $t
        ((status == 64))
        [[ "$output" = *": invalid time \"$t\": time out of range"* ]]
    }
    out_of_range 597h
    out_of_range 35792min
    out_of_range 21474837s
    out_of_range 2147483648ms
    out_of_range 2147483648
}

@test "TAP output @positive" {
    # make an associative array:
    #  tests=([selftest_pass]=1 [selftest_logs]=1 ...)
    eval local -A tests=\( \
         $($SANDSTONE --selftests --list-group-members @positive | \
               sed -E 's/^/[/; s/\r?$/]=1/') \
         \)

    # Run without the timeedpass tests to run more quickly
    run $SANDSTONE -n$MAX_PROC --output-format=tap --selftests --quick --timeout=15s --disable='*timedpass*' -e @positive
    [[ "$status" -eq 0 ]]
    while read line; do
        printf "# %s\n" "$line"
        case "$line" in
            \#* | " "*)
                continue
                ;;
            "not ok"*)
                return 1
                ;;
            ok*)
                if [[ "$line" =~ 'ok '[\ 0-9]+\ ([^#\ ]+)\ *#' (beta test)'? ]]; then
                    test=${BASH_REMATCH[1]}
                    if [[ "${tests[$test]}" != 1 ]]; then
                        echo Unexpected test: "$test" >&2
                        return 1
                    fi
                else
                    echo "bad line: $line" >&2
                    return 1
                fi
                ;;
            "exit: pass")
                ;;
            "exit: *")
                return 1
                ;;
        esac
    done <<<"$output"
}

tap_negative_check() {
    local line
    local test=$1
    local suffix=$2
    local exit_line=${3-"exit: fail"}
    notok=0
    while read line; do
        case "$line" in
            \#* | \
                "$exit_line" | \
                "THIS IS AN UNOPTIMIZED BUILD"* | \
                "ok"*"mce_check" | \
                "ok"*"smi_count"*)
                # acceptable line
                ;;
            "not ok"*)
                # inspect a little more
                if ! [[ "$line" =~ 'not ok '[\ 0-9]+\ ([^#\ ]+)\ *$suffix ]] ||
                        ! [[ "${BASH_REMATCH[1]}" = "$test" ]]; then
                    echo "bad line: $line" >&2
                    return 1
                fi
                notok=$((notok + 1))
                ;;
            "---")
                # beginning of YAML output, scan until its end
                while read line; do
                    if [[ "$line" = --- ]]; then
                        break
                    fi
                done
                ;;
            *)
                echo "bad line: $line" >&2
                return 1
                ;;
        esac
    done
}

@test "TAP output fails" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "TAP skipped for non CPU"
    fi
    # not all tests
    for test in selftest_failinit selftest_fail; do
        local notok
        run $SANDSTONE --output-format=tap --selftests --retest-on-failure=4 --on-crash=kill -e $test -o /dev/null -v
        [[ $status -eq 1 ]]
        sed 's/\r$//' <<<"$output" | {
            tap_negative_check "$test" ''
            [[ $notok -eq 5 ]]
        }
    done
}

@test "TAP output crash" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "TAP skipped for non CPU"
    fi
    if $is_asan; then
        skip "Crashing tests skipped with ASAN"
    fi

    # not all tests
    local -a crashtests=(selftest_abortinit selftest_abort selftest_sigsegv)
    if $is_windows; then
        crashtests+=(selftest_fastfail)
    fi
    ulimit -Sc 0                # disable core dumps
    for test in ${crashtests[@]}; do
        run $SANDSTONE --output-format=tap --selftests --retest-on-failure=0 --on-crash=kill -e $test -o /dev/null -v
        [[ $status -eq 1 ]]
        sed 's/\r$//; /^wine: Unhandled/d' <<<"$output" | \
            tap_negative_check "$test" '# (Killed|Core Dumped):.*'
    done
}

@test "TAP output OS error" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "TAP skipped for non CPU"
    fi
    run $SANDSTONE --output-format=tap --selftests --retest-on-failure=0 --on-crash=kill -e selftest_oserror -o /dev/null -v
    [[ $status -eq 2 ]]
    sed 's/\r$//' <<<"$output" | \
        tap_negative_check selftest_oserror '# Operating system error:.*' "exit: invalid"
}

@test "TAP silent output" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "TAP skipped for non CPU"
    fi
    local -a opts=(--output-format=tap --quick --selftests --quiet -e @positive)
    if ! $is_windows; then
        # tests not defined for windows
        opts+=(--disable="*fork")
    fi
    $SANDSTONE "${opts[@]}" > $BATS_TEST_TMPDIR/output.tap

    sed -i -e 's/\r$//' $BATS_TEST_TMPDIR/output.tap
    {
        read line
        echo line 1: $line
        [[ "$line" = "# ${SANDSTONE##*/} ${opts[@]}" ]]

        read line
        echo line 2: $line
        [[ "$line" = "Ran "*" tests without error"* ]]

        read line
        echo line 3: $line
        [[ "$line" = "exit: pass" ]]

        # There's no line 4
        ! read line
    } < $BATS_TEST_TMPDIR/output.tap
}

@test "YAML silent output" {
    local -a opts=(-Y --quick --selftests --quiet -e @positive)
    if ! $is_windows; then
        # tests not defined for windows
        opts+=(--disable="*fork")
    fi
    $SANDSTONE "${opts[@]}" > $BATS_TEST_TMPDIR/output.yaml

    sed -i -e 's/\r$//' $BATS_TEST_TMPDIR/output.yaml
    {
        read line
        echo line 1: $line
        [[ "$line" = "command-line: '${SANDSTONE##*/} ${opts[@]}'" ]]

        read line
        echo line 2: $line
        [[ "$line" = "version: "* ]]

        read line
        echo line 3: $line

        [[ "$line" = "exit: pass" ]]

        # There's no line 4
        ! read line
    } < $BATS_TEST_TMPDIR/output.yaml
}

@test "YAML header output" {
    declare -A yamldump
    local args="-e selftest_pass -Y4 -e selftest_skip -t 1234 --timeout=12345"
    sandstone_selftest $args    # yes, no quotes
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/command-line" ".* $args"
    test_yaml_regexp "/version" '.*'

    if $is_windows; then
        test_yaml_regexp "/os" 'Windows (Server )?v[0-9.]+'
        test_yaml_regexp "/runtime" 'MSVCRT|UCRT'
    else
        test_yaml_regexp "/os" "`uname -s` .*"
        [[ "${yamldump[/os]}" = "`uname -sr`" ]]    # exact match
        test_yaml_regexp "/runtime" '.*'            # free form, but must exist
    fi
    test_yaml_regexp "/openssl" "{'version':.*|None"
    test_yaml_numeric "/timing/duration" 'value == 1234'
    test_yaml_numeric "/timing/timeout" 'value == 12345'

    if vm=`cat /sys/hypervisor/type 2>/dev/null`; then
        test_yaml_expr "/virtualization-state/vm" = "$vm"
    fi
    if container=`cat /run/host/container-manager 2>/dev/null`; then
        test_yaml_expr "/virtualization-state/container" = "$container"
    fi

    if [[ "$SANDSTONE_DEVICE_TYPE" = "CPU" ]]; then
        # just verify these exist
        local machine=`uname -m`
        for ((i = 0; i < MAX_PROC; ++i)); do
            if $is_windows; then
                test_yaml_numeric "/cpu-info/$i/logical-group" 'value >= 0'
            fi
            test_yaml_numeric "/cpu-info/$i/logical" 'value >= 0'
            test_yaml_numeric "/cpu-info/$i/package" 'value >= 0'
            test_yaml_numeric "/cpu-info/$i/numa_node" 'value >= -1'
            test_yaml_numeric "/cpu-info/$i/module" 'value >= 0'
            test_yaml_numeric "/cpu-info/$i/core" 'value >= 0'
            test_yaml_numeric "/cpu-info/$i/thread" 'value >= 0'
            if [[ $machine = x86_64 ]]; then
                test_yaml_numeric "/cpu-info/$i/family" 'value >= 0'
                test_yaml_numeric "/cpu-info/$i/model" 'value >= 0'
                test_yaml_numeric "/cpu-info/$i/stepping" 'value >= 0'
                test_yaml_regexp "/cpu-info/$i/microcode" '(None|[0-9]+)'
                test_yaml_regexp "/cpu-info/$i/ppin" '(None|[0-9a-f]{16})'
            fi
        done
    # else
    #     # TODO
    fi

    # check some more timing parse
    sandstone_selftest -e selftest_pass -t 12ms --timeout 20s
    [[ "$status" -eq 0 ]]
    test_yaml_numeric "/timing/duration" 'value == 12'
    test_yaml_numeric "/timing/timeout" 'value == 20000'

    sandstone_selftest -e selftest_pass -t 1min --timeout 5h
    [[ "$status" -eq 0 ]]
    test_yaml_numeric "/timing/duration" 'value == 60000'
    test_yaml_numeric "/timing/timeout" 'value == 5*60*60*1000'
}

selftest_pass() {
    declare -A yamldump
    sandstone_selftest "$@"
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_pass
    test_yaml_regexp "/tests/0/details/quality" production
    test_yaml_regexp "/tests/0/details/description" 'Just pass'
    test_yaml_regexp "/tests/0/state/seed" '\w+:\w+'
    test_yaml_numeric "/tests/0/state/iteration" 'value == 0'
    test_yaml_regexp "/tests/0/state/retry" False
    test_yaml_regexp "/tests/0/result" pass
    test_yaml_numeric "/tests/0/time-at-start/elapsed" 'value >= 0'
    test_yaml_numeric "/tests/0/time-at-end/elapsed" 'value >= 0'
    test_yaml_numeric "/tests/0/test-runtime" 'value >= 0'
    test_yaml_absent "/tests/0/messages"    # no messages
}

@test "selftest_pass" {
    selftest_pass -e selftest_pass
}

@test "selftest_pass wildcard" {
    # This should run ONLY selftest_pass, not any of the others, not even mention them
    declare -A yamldump
    selftest_pass -e 'selftest_pass*'
    [[ ${yamldump[/tests]} != *selftest_pass_low_quality* ]]
    [[ ${yamldump[/tests]} != *selftest_pass_beta* ]]
}

@test "selftest_pass_beta" {
    # This should SKIP selftest_pass_beta
    declare -A yamldump
    sandstone_selftest -e selftest_pass_beta -e selftest_pass
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_pass_beta
    test_yaml_regexp "/tests/0/details/quality" beta
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" TestResourceIssue
    test_yaml_regexp "/tests/0/skip-reason" '.*BETA quality.*'
}

@test "selftest_pass_low_quality" {
    # This should NOT run selftest_pass_low_quality
    declare -A yamldump
    selftest_pass -e 'selftest_pass_low_quality' -e selftest_pass
    [[ ${yamldump[/tests]} != *selftest_pass_low_quality* ]]
}

@test "selftest_pass group" {
    # This should run selftest_pass,
    # skip selftest_pass_beta and not mention selftest_pass_low_quality
    declare -A yamldump
    sandstone_selftest -e '@selftest_passes'
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_pass
    test_yaml_regexp "/tests/0/result" pass
    test_yaml_regexp "/tests/1/test" selftest_pass_beta
    test_yaml_regexp "/tests/1/result" skip
}

@test "selftest_pass YAML has main thread and loop-count at -vvv" {
    # Verify that at least 1 main thread exists with runtime
    # and resource-usage when running at -vvv verbosity.
    # Also confirm loop-count is printed for silent threads.
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_pass
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_numeric "/tests/0/threads/0/runtime" 'value >= 0'
    if ! $is_windows; then
        test_yaml_regexp "/tests/0/threads/0/resource-usage" '\{.*\}'
    fi
    for ((i = 1; i <= MAX_PROC; ++i)); do
        test_yaml_numeric "/tests/0/threads/$i/loop-count" 'value >= 0'
    done
}

@test "selftest_pass TAP has main thread and loop-count at -vvv" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "TAP skipped for non CPU"
    fi
    # Verify that at least 1 main thread exists with runtime
    # and resource-usage when running at -vvv verbosity.
    # Also confirm loop-count is printed for silent threads.
    run $SANDSTONE --selftests --retest-on-failure=0 --on-crash=kill -o /dev/null \
        -e selftest_pass --output-format=tap -vvv
    [[ "$status" -eq 0 ]]

    tap_output=$(echo "$output" | sed 's/\r$//')
    [[ "$tap_output" = *"Main thread:"* ]]

    for ((i = 0; i < MAX_PROC; ++i)); do
        [[ "$tap_output" = *"Thread $i on CPU"* ]]
        echo "$tap_output" | grep -A1 "Thread $i on CPU" | grep -q "loop-count:"
    done
}

@test "selftest_pass Key-value has main thread and loop-count at -vvv" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "Key-value skipped for non CPU"
    fi
    # Verify that at least 1 main thread exists with runtime
    # and resource-usage when running at -vvv verbosity.
    # Also confirm loop-count is printed for silent threads.
    run $SANDSTONE --selftests --retest-on-failure=0 --on-crash=kill -o /dev/null \
        -e selftest_pass --output-format=key-value -vvv
    [[ "$status" -eq 0 ]]
    key_val_output=$(echo "$output" | sed 's/\r$//')

    for ((i = 0; i < MAX_PROC; ++i)); do
        [[ "$key_val_output" = *"selftest_pass_messages_thread_${i}_cpu = "* ]]
        [[ "$key_val_output" = *"selftest_pass_thread_${i}_loop_count = "* ]]
    done
}

@test "selftest_preinit" {
    declare -A yamldump
    sandstone_selftest -e selftest_preinit
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_preinit
}

@test "selftest_crosscheck_input all pass" {
    local tests=($($SANDSTONE --selftests --list-tests |
                      sed -n 's/\r$//; /^selftest_crosscheck_input_.*_pass$/p'))
    [[ ${#tests[@]} -gt 0 ]]
    declare -A yamldump
    local test
    for test in "${tests[@]}"; do
        sandstone_selftest -e "$test"
        [[ "$status" -eq 0 ]]
        test_yaml_regexp "/exit" pass
        test_yaml_regexp "/tests/0/test" "$test"
        test_yaml_regexp "/tests/0/result" pass
    done
}

@test "selftest_crosscheck_input resets between no-fork passes" {
    declare -A yamldump
    sandstone_selftest -fno -e selftest_crosscheck_input_containers_pass \
        -e selftest_crosscheck_input_long_double_pass -e selftest_crosscheck_input_c_pass \
        -e selftest_crosscheck_input_containers_pass -e selftest_crosscheck_input_long_double_pass \
        -e selftest_crosscheck_input_c_pass
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_numeric "/tests@len" 'value == 6'
    local i
    for ((i = 0; i < 6; ++i)); do
        test_yaml_regexp "/tests/$i/result" pass
    done
}

@test "selftest_crosscheck_input duplicate is invalid" {
    declare -A yamldump
    sandstone_selftest -n1 -fexec --ignore-os-errors -e selftest_crosscheck_input_duplicate
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result crash
    test_yaml_expr /tests/0/threads/0/messages/0/text = \
        'E> Cross-check invalid execution: input name already set in this attempt'
}

@test "selftest_crosscheck_input early init exits release no-fork storage" {
    declare -A yamldump
    sandstone_selftest -fno -e selftest_crosscheck_input_skip_init \
        -e selftest_crosscheck_input_containers_pass -e selftest_crosscheck_input_error_init \
        -e selftest_crosscheck_input_containers_pass
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_numeric "/tests@len" 'value == 4'
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/1/result" pass
    test_yaml_regexp "/tests/2/result" fail
    test_yaml_regexp "/tests/3/result" pass
}

@test "selftest_crosscheck_input setting in run is invalid" {
    $is_debug || skip "Phase assertions require a debug build"
    declare -A yamldump
    sandstone_selftest -n1 -fexec --ignore-os-errors -e selftest_crosscheck_input_set_run
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result crash
}

@test "selftest_crosscheck_input missing is invalid" {
    declare -A yamldump
    sandstone_selftest -n1 -fexec --ignore-os-errors -e selftest_crosscheck_input_missing
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result crash
    test_yaml_expr /tests/0/threads/1/messages/0/text = \
        'E> Cross-check invalid execution: input was not set in this attempt'
}

@test "selftest_crosscheck_input type mismatch is invalid" {
    declare -A yamldump
    sandstone_selftest -n1 -fexec --ignore-os-errors -e selftest_crosscheck_input_type_mismatch
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result crash
    test_yaml_expr /tests/0/threads/1/messages/0/text = \
        'E> Cross-check invalid execution: input key has a different element type'
}

@test "selftest_cxxthrowcatch" {
    # Note: we want to test with the crash handler enabled (--on-crash)
    declare -A yamldump
    sandstone_selftest --on-crash=context -e selftest_cxxthrowcatch
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_cxxthrowcatch
    test_yaml_regexp "/tests/0/result" pass
}

@test "selftest_skip" {
    declare -A yamldump
    sandstone_selftest -e selftest_skip
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_skip
    test_yaml_regexp "/tests/0/result" skip
    i=$((-1 + yamldump[/tests/0/threads/0/messages@len]))
    test_yaml_regexp "/tests/0/threads/0/messages/$i/level" info
    test_yaml_regexp "/tests/0/threads/0/messages/$i/text" '.*skip.*'
}

@test "selftest_skip_minimum_cpu" {
    declare -A yamldump
    sandstone_selftest -e selftest_skip_minimum_cpu
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_skip_minimum_cpu
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" CpuNotSupported
    test_yaml_regexp "/tests/0/skip-reason" '.*test requires.*'
}

function selftest_log_skip_init_common() {
    local testname=$1
    local skipmsg=${2-'.*skip in init'}
    declare -A yamldump
    sandstone_selftest -e $testname
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" "$testname"
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" Selftest
    test_yaml_regexp "/tests/0/skip-reason" "$skipmsg"
    test_yaml_absent "/tests/0/threads@len"
}

@test "selftest_log_skip_init" {
    selftest_log_skip_init_common selftest_log_skip_init
}

@test "selftest_log_skip_preinit" {
    selftest_log_skip_init_common selftest_log_skip_preinit '.*skip from preinit'
}

@test "selftest_true_skip_in_preinit" {
    selftest_log_skip_init_common selftest_true_skip_in_preinit '.*true skip from preinit'
}

@test "selftest_log_skip_init_mainproc" {
    selftest_log_skip_init_common selftest_log_skip_init_mainproc
}

@test "selftest_log_skip_init_from_group" {
    selftest_log_skip_init_common selftest_log_skip_init_from_group '.*skip from the group init'
}

@test "selftest_skip_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_skip_cleanup
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_skip_cleanup
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" Runtime
    test_yaml_regexp "/tests/0/skip-reason" 'SKIP requested in cleanup'
}

@test "selftest_oserror_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_oserror_cleanup
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_oserror_cleanup
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" Runtime
    test_yaml_regexp "/tests/0/skip-reason" 'Unexpected OS error in cleanup.*'
}

@test "selftest_skipmsg_success_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_skipmsg_success_cleanup
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_skipmsg_success_cleanup
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" Selftest
    test_yaml_regexp "/tests/0/skip-reason" 'SUCCESS after skipmsg from cleanup'
}

@test "selftest_skipmsg_skip_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_skipmsg_skip_cleanup
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_skipmsg_skip_cleanup
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" Selftest
    test_yaml_regexp "/tests/0/skip-reason" 'SKIP after skipmsg from cleanup'
}

@test "selftest_log_skip_run_all_threads" {
    declare -A yamldump
    sandstone_selftest -e selftest_log_skip_run_all_threads
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_log_skip_run_all_threads
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" Runtime
    test_yaml_regexp "/tests/0/skip-reason" '.*test_run().*'
    for ((i = 0; i < MAX_PROC; ++i)); do
        test_yaml_regexp "/tests/0/threads/$i/messages/0/level" skip
        test_yaml_regexp "/tests/0/threads/$i/messages/0/text" '.*Skipping.*'
    done
}

@test "selftest_log_skip_run_even_threads" {
    if [[ "$MAX_PROC" -gt 1 ]]; then
        declare -A yamldump
        sandstone_selftest -e selftest_log_skip_run_even_threads
        [[ "$status" -eq 0 ]]
        test_yaml_regexp "/exit" pass
        test_yaml_regexp "/tests/0/test" selftest_log_skip_run_even_threads
        test_yaml_regexp "/tests/0/result" pass
        for ((i = 0; i < yamldump[/tests/0/threads@len]; ++i)); do
            test_yaml_regexp "/tests/0/threads/$i/messages/0/level" skip
            test_yaml_regexp "/tests/0/threads/$i/messages/0/text" '.*Skipping.*'
        done
    fi
}

@test "selftest_log_skip_newline" {
    declare -A yamldump
    sandstone_selftest -e selftest_log_skip_newline
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_log_skip_newline
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" Selftest
    test_yaml_regexp "/tests/0/skip-reason" $'.*\n.*\n.*'
}

@test "selftest_skip --fatal-skips" {
    declare -A yamldump
    sandstone_selftest -e selftest_skip --fatal-skips
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/test" selftest_skip
    test_yaml_regexp "/tests/0/result" skip
    # There can't be other tests
    test_yaml_numeric "/tests@len" "value == 1"
}

@test "selftest_timedpass -t 250" {
    declare -A yamldump
    sandstone_selftest -e selftest_timedpass -t 250
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
    test_yaml_numeric "/tests/0/test-runtime" 'value >= 250'
}

@test "selftest_timedpass -t 25 -T 250" {
    declare -A yamldump
    sandstone_selftest -e selftest_timedpass -t 25 -T 250
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    local test_count=${yamldump[/tests@len]}
    local i
    for ((i = 0; i < test_count; ++i)); do
        test_yaml_regexp "/tests/$i/result" pass
        test_yaml_numeric "/tests/$i/test-runtime" 'value >= 25'
    done
    test_yaml_numeric "/tests/$((i-1))/time-at-start/elapsed" 'value < 250'
}

@test "selftest_timedpass -t 490 fracturing" {
    # With over 100 ms, we should see fracturing
    # Note: this test depends on the selftest_timedpass_run() function being
    # run with 10ms sleep times.
    declare -A yamldump
    sandstone_selftest -e selftest_timedpass -t 490 --max-test-loop-count=10
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    last_seed="Wontmatch"
    for ((i = 0; i < yamldump[/tests@len]; ++i)); do
        test_yaml_regexp "/tests/$i/test" selftest_timedpass
        test_yaml_regexp "/tests/$i/state/seed" '\w+:\w+'
        test_yaml_regexp "/tests/$i/state/retry" False
        test_yaml_numeric "/tests/$i/state/iteration" "value == $i"
        test_yaml_regexp "/tests/$i/result" pass

        # verify that the random generator seed is changing
        extract_from_yaml "/tests/$i/state/seed"
        [[ "$value" != "$last_seed" ]]
        last_seed=$value

        # The runtime must be bigger than at least one loop
        test_yaml_numeric "/tests/$i/test-runtime" 'value >= 10'

        local test_start_time=${yamldump[/tests/$i/time-at-start/elapsed]%.*}
        # The first fracture must definitely have run for 100 ms
        if ((i == 0)); then
            test_yaml_numeric "/tests/$i/test-runtime" 'value >= 100'
        elif ((test_start_time < 400)); then
            # Any fractures started before elapsed=400 must too
            test_yaml_numeric "/tests/$i/test-runtime" 'value >= 100'
        else
            # the last fracture has a shorter time
            test_yaml_numeric "/tests/$i/test-runtime" "value >= 500 - $test_start_time"
        fi
    done
}

@test "selftest_timedpass --max-test-loop-count=1" {
    # With just one loop, this should have very predictable timing
    declare -A yamldump
    sandstone_selftest -e selftest_timedpass --max-test-loop-count=1 -vvv
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
    # FIXME: how to ensure this in a slow CI runner?
    #test_yaml_numeric "/tests/0/test-runtime" 'value < 20'
    for ((i = 1; i <= MAX_PROC; ++i)); do
        test_yaml_numeric "/tests/0/threads/$i/loop-count" 'value == 1'
    done
}

lifecycle_fork_modes() {
    local mode
    for mode in no yes exec; do
        if $is_windows && [[ "$mode" == yes ]]; then
            continue
        fi
        "$@" -f "$mode"
    done
}

result_sequence_entry() {
    local entry=$1 result=$2 iteration=$3 retry=$4
    test_yaml_regexp "/tests/$entry/test" selftest_result_sequence
    test_yaml_regexp "/tests/$entry/result" "$result"
    test_yaml_numeric "/tests/$entry/state/iteration" "value == $iteration"
    test_yaml_regexp "/tests/$entry/state/retry" "$retry"
    test_yaml_regexp "/tests/$entry/threads/1/messages/0/text" "I> Retry: ${retry,,}"
}

result_sequence_fork_modes() {
    local mode
    for mode in no yes exec; do
        if $is_windows && [[ "$mode" == yes ]]; then
            continue
        fi
        "$@" -f "$mode"
    done
}

lifecycle_callbacks() {
    declare -A yamldump
    sandstone_selftest -n2 --no-slicing -e selftest_lifecycle -e selftest_lifecycle \
        -e selftest_lifecycle_no_init -e selftest_lifecycle_no_cleanup \
        -e selftest_lifecycle_sequential -e selftest_lifecycle_parent "$@"
    [[ "$status" -eq 0 ]]
    test_yaml_numeric "/tests@len" 'value == 6'
    local i
    for ((i = 0; i < 6; ++i)); do
        test_yaml_regexp "/tests/$i/result" pass
    done
    [[ $(grep -c 'I> Lifecycle init' "$outputfile") -eq 5 ]]
    [[ $(grep -c 'I> Lifecycle cleanup' "$outputfile") -eq 5 ]]
    [[ $(grep -c 'I> Lifecycle callback destroyed' "$outputfile") -eq 5 ]]
}

@test "lifecycle: callbacks, omitted callbacks, sequential workers, and repeated attempts" {
    lifecycle_fork_modes lifecycle_callbacks
}

lifecycle_init_result() {
    local test=$1 ret=$2 result=$3
    shift 3
    declare -A yamldump
    sandstone_selftest -n1 --no-slicing --max-messages=10 -e "$test" -e "$test" \
        -O "$test.init_result=$ret" "$@"
    if [[ "$result" == fail ]]; then
        [[ "$status" -eq 1 ]]
    else
        [[ "$status" -eq 0 ]]
    fi
    test_yaml_numeric "/tests@len" 'value == 2'
    test_yaml_regexp "/tests/0/result" "$result"
    test_yaml_regexp "/tests/1/result" "$result"
    ! grep -q 'I> Lifecycle worker\|I> Lifecycle cleanup' "$outputfile"
    if [[ "$test" == selftest_lifecycle ]]; then
        [[ $(grep -c 'I> Lifecycle callback destroyed' "$outputfile") -eq 2 ]]
    fi
}

@test "lifecycle: init failure and skip reset without workers or cleanup" {
    lifecycle_fork_modes lifecycle_init_result selftest_lifecycle 1 fail
    lifecycle_fork_modes lifecycle_init_result selftest_lifecycle -1 skip
}

@test "lifecycle: init-only parent failure and skip reset" {
    lifecycle_fork_modes lifecycle_init_result selftest_lifecycle_init_parent 1 fail
    lifecycle_fork_modes lifecycle_init_result selftest_lifecycle_init_parent -1 skip
}

lifecycle_worker_failure() {
    declare -A yamldump
    sandstone_selftest -n1 --no-slicing -e selftest_lifecycle \
        -O selftest_lifecycle.run_result=1 --retest-on-failure=1 --total-retest-on-failure=2 "$@"
    [[ "$status" -eq 1 ]]
    test_yaml_numeric "/tests@len" 'value == 2'
    test_yaml_regexp "/tests/0/result" fail
    test_yaml_regexp "/tests/1/result" fail
    [[ $(grep -c 'I> Lifecycle cleanup' "$outputfile") -eq 2 ]]
    [[ $(grep -c 'I> Lifecycle callback destroyed' "$outputfile") -eq 2 ]]
}

@test "lifecycle: cleanup after worker failure and retries" {
    lifecycle_fork_modes lifecycle_worker_failure
}

result_sequence_skip_fracture() {
    declare -A yamldump
    sandstone_selftest -n1 --no-slicing -e selftest_result_sequence -t 10s \
        -O selftest_result_sequence.later=-1 --retest-on-failure=2 --fatal-skips "$@"
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_numeric "/tests@len" 'value == 2'
    result_sequence_entry 0 pass 0 False
    result_sequence_entry 1 skip 1 False
}

result_sequence_fail_fracture() {
    declare -A yamldump
    sandstone_selftest -n1 --no-slicing -e selftest_result_sequence -t 10s \
        -O selftest_result_sequence.later=1 "$@"
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_numeric "/tests@len" 'value == 2'
    result_sequence_entry 0 pass 0 False
    result_sequence_entry 1 fail 1 False
}

@test "result sequence: skip after a passing fracture stops immediately" {
    result_sequence_fork_modes result_sequence_skip_fracture
}

@test "result sequence: failure after a passing fracture remains failed" {
    result_sequence_fork_modes result_sequence_fail_fracture
}

result_sequence_retries() {
    local retry_result=$1 expected_result=$2
    shift 2
    declare -A yamldump
    sandstone_selftest -n1 --no-slicing -e selftest_result_sequence \
        -O selftest_result_sequence.first=1 -O "selftest_result_sequence.retry=$retry_result" \
        --retest-on-failure=1 --total-retest-on-failure=2 "$@"
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    # Nonfailing retries consume the doubled budget without erasing the failure.
    test_yaml_numeric "/tests@len" 'value == 3'
    result_sequence_entry 0 fail 0 False
    result_sequence_entry 1 "$expected_result" 1 True
    result_sequence_entry 2 "$expected_result" 2 True
}

@test "result sequence: passing retries preserve failure and consume budget" {
    result_sequence_fork_modes result_sequence_retries 0 pass
}

@test "result sequence: skipped retries preserve failure and consume budget" {
    result_sequence_fork_modes result_sequence_retries -1 skip
}

result_sequence_reset() {
    declare -A yamldump
    sandstone_selftest -n1 --no-slicing -e selftest_result_sequence \
        -e selftest_result_sequence -O selftest_result_sequence.first=1 \
        -O selftest_result_sequence.retry=0 --retest-on-failure=1 --total-retest-on-failure=2 "$@"
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_numeric "/tests@len" 'value == 4'
    result_sequence_entry 0 fail 0 False
    result_sequence_entry 1 pass 1 True
    result_sequence_entry 2 pass 2 True
    result_sequence_entry 3 fail 0 False
}

@test "result sequence: resets the iteration after retries" {
    result_sequence_fork_modes result_sequence_reset
}

@test "selftest_timedpass_no_fracture --max-test-loop-count=1" {
    # With just one loop, this should have very predictable timing
    declare -A yamldump
    sandstone_selftest -e selftest_timedpass_no_fracture --max-test-loop-count=1 -vvv
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass

    for ((i = 1; i <= MAX_PROC; ++i)); do
        test_yaml_numeric "/tests/0/threads/$i/loop-count" 'value == 1'
    done
}

@test "selftest_timedpass_no_fracture -t 250" {
    # With just one loop, this should have very predictable timing
    declare -A yamldump
    sandstone_selftest -e selftest_timedpass_no_fracture -t 250 -vvv
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
    test_yaml_numeric "/tests/0/test-runtime" 'value >= 250'

    for ((i = 1; i <= MAX_PROC; ++i)); do
        test_yaml_numeric "/tests/0/threads/$i/loop-count" 'value > 1'
    done
}

@test "selftest_pass --sync-thread-start" {
    # The --sync-thread-start barrier must not hang under normal operation:
    # the run should complete and pass just like without the option.
    declare -A yamldump
    selftest_pass -e selftest_pass --sync-thread-start
}

@test "selftest_timedpass -t 200 --sync-thread-start" {
    # Exercise the barrier with a timed, looping test (so threads actually
    # synchronize and run) and confirm it finishes within the timeout (no hang)
    # and passes.
    declare -A yamldump
    sandstone_selftest -e selftest_timedpass -t 200 --sync-thread-start
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/test" selftest_timedpass
    test_yaml_regexp "/tests/0/result" pass
}

@test "selftest_logs" {
    # Run the test twice to ensure one run doesn't clobber the next
    declare -A yamldump
    sandstone_selftest -e selftest_logs -e selftest_logs
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    check_test() {
        local testnr=$1
        test_yaml_regexp "/tests/$testnr/result" pass
        test_yaml_regexp "/tests/$testnr/threads/0/thread" main
        test_yaml_regexp "/tests/$testnr/threads/0/messages" '.*init function.*'
        for ((i = 1; i <= MAX_PROC; ++i)); do
            test_yaml_numeric "/tests/$testnr/threads/$i/thread" "value == $i - 1"
            test_yaml_regexp "/tests/$testnr/threads/$i/id" '\{.*\}'
            test_yaml_numeric "/tests/$testnr/threads/$i/loop-count" 'value == 0'
            test_yaml_regexp "/tests/$testnr/threads/$i/messages/0/level" '(debug|info|warning|error)'
            test_yaml_regexp "/tests/$testnr/threads/$i/messages/0/text" '.> .+'

            # Confirm some aspects of the messages
            test_yaml_regexp "/tests/$testnr/threads/$i/messages" '.*W> This is a .*warning.*'
            test_yaml_regexp "/tests/$testnr/threads/$i/messages" '.*I> This is a .*info.*'
            if $SANDSTONE --is-debug >/dev/null 2>/dev/null; then
                test_yaml_regexp "/tests/$testnr/threads/$i/messages" '.*d> This is a .*debug.*'
            fi
        done

        if ! $is_asan; then
            # ASAN builds don't catch stderr
            test_yaml_regexp "/tests/$testnr/stderr messages" '.* stderr .*'
        fi

        i=2
        [[ MAX_PROC -gt 1 ]] || i=1
        test_yaml_regexp "/tests/$testnr/threads/$i/messages" '.*message from cpu '$((i - 1))'.*'
    }
    check_test 0
    check_test 1
}

function selftest_log_yaml_common() {
    declare -A yamldump
    sandstone_selftest -e $1
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
    for ((i = 0; i < MAX_PROC; ++i)); do
        test_yaml_regexp "/tests/0/threads/$i/messages/0/level" info
        test_yaml_regexp "/tests/0/threads/$i/messages/0/text" 'Some details from the test'
        test_yaml_numeric "/tests/0/threads/$i/messages/0/details/cpu" "value == $i"
        test_yaml_regexp "/tests/0/threads/$i/messages/0/details/random" '.*'
        test_yaml_regexp "/tests/0/threads/$i/messages/0/details/text" 'foo bar'
    done
}

@test "selftest_log_raw_yaml" {
    selftest_log_yaml_common selftest_log_raw_yaml
}
@test "selftest_log_formatted_yaml" {
    selftest_log_yaml_common selftest_log_formatted_yaml
}

@test "selftest_logdata" {
    declare -A yamldump
    sandstone_selftest -e selftest_logdata
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
    for ((i = 0; i < MAX_PROC; ++i)); do
        test_yaml_regexp "/tests/0/threads/$i/messages/0/level" info
        test_yaml_regexp "/tests/0/threads/$i/messages/0/text" '.*'
        test_yaml_regexp "/tests/0/threads/$i/messages/0/data" '[0-9a-f ]+'
    done
}

@test "selftest_logs_options" {
    declare -A yamldump
    sandstone_selftest -vvv --max-messages=0 -e selftest_logs_options
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass

    # with no -O, there should be no test-options
    test_yaml_absent "/tests/0/test-options"

    # but there should be if we set something
    sandstone_selftest -vvv --max-messages=0 -e selftest_logs_options -O dummy=dummy
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
    test_yaml_regexp "/tests/0/test-options/selftest_logs_options.StringValue" 'DefaultValue'
    test_yaml_regexp "/tests/0/test-options/selftest_logs_options.NullStringValue" None
    test_yaml_numeric "/tests/0/test-options/selftest_logs_options.UIntValue" 'value == 0'
    test_yaml_numeric "/tests/0/test-options/selftest_logs_options.IntValue" 'value == -1'
    test_yaml_numeric "/tests/0/test-options/selftest_logs_options.DoubleValue" 'value == 2.5'
    test_yaml_numeric "/tests/0/threads/0/messages@len" "value == 1"
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" '.*StringValue = DefaultValue'

    sandstone_selftest -vvv --max-messages=0 -e selftest_logs_options \
                       -O selftest_logs_options.NullStringValue=0x1 \
                       -O selftest_logs_options.UIntValue=0x1 \
                       -O selftest_logs_options.IntValue=0x1001 \
		       -O selftest_logs_options.DoubleValue=-8.125
    test_yaml_regexp "/tests/0/test-options/selftest_logs_options.StringValue" 'DefaultValue'
    test_yaml_regexp "/tests/0/test-options/selftest_logs_options.NullStringValue" "0x1"
    test_yaml_numeric "/tests/0/test-options/selftest_logs_options.UIntValue" 'value == 1'
    test_yaml_numeric "/tests/0/test-options/selftest_logs_options.IntValue" 'value == 4097'
    test_yaml_numeric "/tests/0/test-options/selftest_logs_options.DoubleValue" 'value == -8.125'
    test_yaml_numeric "/tests/0/threads/0/messages@len" "value == 4"
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" '.*StringValue = DefaultValue'
    test_yaml_regexp "/tests/0/threads/0/messages/1/text" '.*NullStringValue = 0x1'
    test_yaml_regexp "/tests/0/threads/0/messages/2/text" '.*Numbers: 1 4097'
    test_yaml_regexp "/tests/0/threads/0/messages/3/text" '.*Double: -8.125'
}

@test "positive_with_cb" {
    # Ensure that the positive tests *don't* run the callback
    declare -A yamldump
    sandstone_selftest -vvv --quick --max-messages=0 -e "@positive"
    for ((i = 0; i < ${yamldump[/tests@len]}; ++i)); do
        test_yaml_regexp "/tests/$i/result" 'pass|skip'
        for ((j = 0; j < ${yamldump[/tests/$i/messages@len]-0}; ++j)); do
            test_yaml_expr "tests/$i/messages/$j/level" != error
            [[ "${yamldump[/tests/$i/messages/$j/text]}" != *'Callback in thread'* ]]
        done
    done
}

@test "selftest_logs_random_init" {
    declare -A yamldump
    sandstone_selftest -e selftest_logs_random_init -e selftest_preinit_random -s Constant:1234
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" "I> 1234 1234 1234 1234"

    sandstone_selftest -e selftest_logs_random_init -e selftest_preinit_random -s LCG:1348219713
    [[ "$status" -eq 0 ]]
    test_yaml_expr "/tests/0/state/seed" = "LCG:1348219713"
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" "I> 421843888 386376794 2046232626 184745881"

    sandstone_selftest -e selftest_logs_random_init -s LCG:
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/tests/0/state/seed" "LCG:[0-9]+"

    sandstone_selftest -e selftest_logs_random_init -s LCG
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/tests/0/state/seed" "LCG:[0-9]+"

    run $SANDSTONE -s list
    [[ "$status" -eq 0 ]]
    [[ "$output" = *'  Constant'* ]]
    [[ "$output" = *'  LCG'* ]]
    if [[ "$output" = *'  AES'* ]]; then
        sandstone_selftest -e selftest_logs_random_init \
            -s AES:87608d752b11fb972c8f0b4c19cdecf7789f728ad4ee0468d370f4b3e6321308
        [[ "$status" -eq 0 ]]
        test_yaml_regexp "/tests/0/state/seed" "AES:87608d752b11fb972c8f0b4c19cdecf7789f728ad4ee0468d370f4b3e6321308"
        test_yaml_regexp "/tests/0/threads/0/messages/0/text" "I> 1242137224 1378217084 1525375882 474233533"

        sandstone_selftest -e selftest_logs_random_init -s AES:
        [[ "$status" -eq 0 ]]
        test_yaml_regexp "/tests/0/state/seed" "AES:[0-9a-f]+"

        sandstone_selftest -e selftest_logs_random_init -s AES
        [[ "$status" -eq 0 ]]
        test_yaml_regexp "/tests/0/state/seed" "AES:[0-9a-f]+"
    fi
}

@test "selftest_logs_random seed advances between tests" {
    declare -A yamldump
    sandstone_selftest -e selftest_logs_random_init -e selftest_logs_random
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # By default, seeds must differ between tests
    local seed0="${yamldump[/tests/0/state/seed]}"
    local seed1="${yamldump[/tests/1/state/seed]}"
    [[ -n "$seed0" ]]
    if [[ "$seed0" == "$seed1" ]]; then
        echo "Seeds are identical ('$seed0') but should differ" >&2
        false
    fi
}

@test "selftest_logs_random --random-control=fixed-seed" {
    declare -A yamldump
    sandstone_selftest -e selftest_logs_random_init -e selftest_logs_random \
        --random-control=fixed-seed
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # Both tests must have started with the same seed
    local seed0="${yamldump[/tests/0/state/seed]}"
    local seed1="${yamldump[/tests/1/state/seed]}"
    [[ -n "$seed0" ]]
    if [[ "$seed0" != "$seed1" ]]; then
        echo "Seeds differ: test 0 had '$seed0', test 1 had '$seed1'" >&2
        false
    fi
}

@test "selftest_timedpass --random-control=fixed-seed does not advance seed between fractures" {
    declare -A yamldump
    # Use a duration long enough to force at least two fractures (auto-fracture runs 40 inner
    # loops of 10 ms each = ~400 ms per fracture; 900 ms gives at least two fractures)
    sandstone_selftest -e selftest_timedpass -t 900 --random-control=fixed-seed
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # We need at least 2 fractures to verify the behavior
    if [[ "${yamldump[/tests@len]}" -lt 2 ]]; then
        skip "Only one fracture produced; cannot verify fixed-seed behavior across fractures"
    fi

    # All fractures of selftest_timedpass must have started with the same seed
    local ref_seed="${yamldump[/tests/0/state/seed]}"
    [[ -n "$ref_seed" ]]
    for ((i = 1; i < yamldump[/tests@len]; ++i)); do
        [[ "${yamldump[/tests/$i/test]}" == "selftest_timedpass" ]] || break
        local this_seed="${yamldump[/tests/$i/state/seed]}"
        if [[ "$this_seed" != "$ref_seed" ]]; then
            echo "Fracture $i seed ('$this_seed') differs from fracture 0 ('$ref_seed')" >&2
            false
        fi
    done
}

@test "selftest_logs_random --random-control=uniform-thread-seed" {
    declare -A yamldump
    sandstone_selftest -e selftest_logs_random --random-control=uniform-thread-seed
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # All threads must produce the same random output
    local first="${yamldump[/tests/0/threads/0/messages/0/text]}"
    [[ -n "$first" ]]
    for ((i = 1; i < yamldump[/tests/0/threads@len]; ++i)); do
        local other="${yamldump[/tests/0/threads/$i/messages/0/text]}"
        if [[ "$first" != "$other" ]]; then
            echo "Thread $i output ($other) differs from thread 0 ($first)" >&2
            false
        fi
    done
}

@test "selftest_logs_random --random-control=uniform-thread-seed,fixed-seed" {
    local -r SEED=LCG:1348219713
    declare -A yamldump
    sandstone_selftest -e selftest_logs_random_init -e selftest_logs_random \
        -s $SEED --random-control=uniform-thread-seed,fixed-seed
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # Both tests must report the exact seed we passed with -s
    test_yaml_expr "/tests/0/state/seed" = "$SEED"
    test_yaml_expr "/tests/1/state/seed" = "$SEED"

    # All threads in the second test must produce the same random output
    local first="${yamldump[/tests/1/threads/0/messages/0/text]}"
    [[ -n "$first" ]]
    for ((i = 1; i < yamldump[/tests/1/threads@len]; ++i)); do
        local other="${yamldump[/tests/1/threads/$i/messages/0/text]}"
        if [[ "$first" != "$other" ]]; then
            echo "Thread $i output ($other) differs from thread 0 ($first)" >&2
            false
        fi
    done
}

test_random() {
    if ! $is_debug; then
        skip "Test only works with Debug builds (to mock the topology)"
    fi
    local results=()
    local devices=()
    seed=$1
    shift
    for device; do
        r=${random_results[$device]}
        [[ -n "$r" ]]
        results+=("$r")
        devices+=($device)
    done

    declare -A yamldump
    SANDSTONE_MOCK_TOPOLOGY="${devices[*]}" sandstone_selftest -e selftest_logs_random -s $seed
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    #test_yaml_regexp "/tests/0/result" pass
    #test_yaml_regexp "/tests/0/threads/0/messages/0/text" "I> [0-9]+ [0-9]+ [0-9]+ [0-9]+"

    # Compare the printed numbers to what was expected
    for ((i = 0; i < yamldump[/tests/0/threads@len]; ++i)); do
        numbers=${yamldump[/tests/0/threads/$i/messages/0/text]}
        numbers=${numbers#I> }
        if [[ "$numbers" != "${results[$i]}" ]]; then
            echo "Random numbers for CPU ${devices[$i]} ($numbers) don't match expected (${results[$i]})" >&2
            false
        fi
    done
}

@test "selftest_logs_random_lcg" {
    if [[ "$SANDSTONE_DEVICE_TYPE" = "IDXD" ]]; then
        skip "mock topology not supported for IDXD"
    fi

    local -r SEED=LCG:1348219713

    if [[ "$SANDSTONE_DEVICE_TYPE" = "CPU" ]]; then
        local -Ar random_results=(
            [p0c0t0]="2008263207 1313955870 34286625 1487267185"
            [p0c0t1]="1704585366 1204267381 955907608 1782506326"
            [p0c1t0]="1719058115 1886149085 1585783823 316322718"
            [p0c1t1]="151737293 1591634133 1396278971 1007948046"
            [p0c2t0]="1775100370 1272444970 2011359023 428234716"
            [p0c3t0]="1929298235 1379265883 107930352 110693770"
            [p1c0t0]="1694270094 1491978773 1295765691 296967739"
            [p2c0t0]="566941671 1457287120 1732228388 1973237556"
            [p3c0t0]="235862816 1523178389 1946393080 1930808430"
        )

        # Mocking 4 sockets of 1 core each
        test_random $SEED p0c0t0 p1c0t0 p2c0t0 p3c0t0

        # Mocking 1 socket of 4 single-thread cores
        test_random $SEED p0c0t0 p0c1t0 p0c2t0 p0c3t0

        # Mocking 1 socket of 4 hyperthreaded cores
        test_random $SEED p0c0t0 p0c0t1 p0c1t0 p0c1t1
    else

        local -Ar random_results=(
            [0000:19:00.0]="1138815635 483121179 1217508736 179228007"
            [1234:55:66.7]="945355282 1364802319 2016901430 1677790785"
            [1111:00:11.0]="1181093213 1154624167 1220074666 1632667158"
            [9876:55:44.3]="1855020762 81573543 1298969202 314824636"
        )

        # we need >1 for the duration of this selftest
        local max_proc_old=$MAX_PROC
        MAX_PROC=`nproc`

        # Mocking 4 GPUs
        test_random $SEED 0000:19:00.0 1234:55:66.7 1111:00:11.0 9876:55:44.3

        MAX_PROC=$max_proc_old
    fi
}

@test "selftest_logs_random_aes" {
    if [[ "$SANDSTONE_DEVICE_TYPE" = "IDXD" ]]; then
        skip "mock topology not supported for IDXD"
    fi
    run $SANDSTONE -s list
    if ! [[ "$output" = *'  AES'* ]]; then
        skip "AES engine is not present in this build"
    fi

    local -r SEED=AES:87608d752b11fb972c8f0b4c19cdecf7789f728ad4ee0468d370f4b3e6321308

    if [[ "$SANDSTONE_DEVICE_TYPE" = "CPU" ]]; then
        local -Ar random_results=(
            [p0c0t0]="1442152966 848034066 1178242204 1152613460"
            [p0c0t1]="801863574 1764783886 468436526 1150421294"
            [p0c1t0]="1318899296 1591921602 1551294054 1334527618"
            [p0c1t1]="517627017 379261874 2001880952 937361294"
            [p0c2t0]="1041439551 1150890517 375859362 2139318920"
            [p0c3t0]="563921477 676951712 16315069 1235380647"
            [p1c0t0]="672773493 1071973933 867607355 1164627367"
            [p2c0t0]="65707667 538845702 2142028653 158189198"
            [p3c0t0]="647518054 617961218 490776568 784171714"
        )

        # Mocking 4 sockets of 1 core each
        test_random $SEED p0c0t0 p1c0t0 p2c0t0 p3c0t0

        # Mocking 1 socket of 4 single-thread cores
        test_random $SEED p0c0t0 p0c1t0 p0c2t0 p0c3t0

        # Mocking 1 socket of 4 hyperthreaded cores
        test_random $SEED p0c0t0 p0c0t1 p0c1t0 p0c1t1
    else
        local -Ar random_results=(
            [0000:19:00.0]="1801315994 1428042404 1906386045 648907624"
            [1234:55:66.7]="1043019765 489305543 1649509585 1525138440"
            [1111:00:11.0]="2064196841 141036801 666473059 1756577774"
            [9876:55:44.3]="1219182571 577652178 1203741544 709846939"
        )

        # we need >1 for the duration of this selftest
        local max_proc_old=$MAX_PROC
        MAX_PROC=`nproc`

        # Mocking 4 GPUs
        test_random $SEED 0000:19:00.0 1234:55:66.7 1111:00:11.0 9876:55:44.3

        MAX_PROC=$max_proc_old
    fi
}

@test "--disable" {
    local expected=selftest_pass
    declare -A yamldump

    sandstone_selftest $($SANDSTONE --selftests --list-tests | sed -e /$expected/d -e 's/\r$//; s/^/--disable=/')
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # Confirm we've run the test we expected to run
    test_yaml_regexp "/tests/0/test" selftest_pass
}

@test "--disable non-existing test" {
    run $SANDSTONE --selftests --disable=non_existing_test
    [[ "$status" -eq 64 ]]
    [[ "$output" = *"Cannot find matching tests for 'non_existing_test' to disable"* ]]
}

@test "--disable non-existing pattern (pre)" {
    run $SANDSTONE --selftests '--disable=*non_existing_test'
    [[ "$status" -eq 64 ]]
    [[ "$output" = *"Cannot find matching tests for '*non_existing_test' to disable"* ]]
}

@test "--disable non-existing pattern (post)" {
    run $SANDSTONE --selftests '--disable=non_existing_test*'
    [[ "$status" -eq 64 ]]
    [[ "$output" = *"Cannot find matching tests for 'non_existing_test*' to disable"* ]]
}

@test "--enable non-existing test" {
    run $SANDSTONE --selftests --enable=non_existing_test
    [[ "$status" -eq 64 ]]
    [[ "$output" = *"Cannot find matching tests for 'non_existing_test'"* ]]
}

@test "wildcard --enable" {
    local tests=($($SANDSTONE --selftests --list-group-members @positive | sed -n '/^selftest_logs/{s/\r$//; p}'))
    [[ ${#tests[@]} -gt 0 ]]

    declare -A yamldump
    sandstone_selftest "--disable=@negative" -e 'selftest_logs*'
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # Confirm we've run the tests we expected to run
    test_yaml_numeric "/tests@len" 'value == '${#tests[@]}
    for ((i = 0; i < ${#tests[@]}; ++i)); do
        test_yaml_regexp "/tests/$i/test" "${tests[$i]}"
    done
}

@test "wildcard --disable" {
    declare -A yamldump

    # Note: order matters!
    sandstone_selftest --disable 'selftest_logs?*' -e 'selftest_logs*'
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # Confirm we've run the test we expected to run
    test_yaml_regexp "/tests/0/test" selftest_logs
    test_yaml_numeric '/tests@len' 'value == 1'
}

@test "--ignore-unknown-tests" {
    local invalid_test=this_test_does_not_exist
    declare -A yamldump

    # Confirm it doesn't exist
    set -- -e $invalid_test -e selftest_pass
    run $SANDSTONE --selftest "$@"
    ((status == 64))
    [[ "$output" = *\'$invalid_test\'* ]]

    # Now check we can ignore it
    selftest_pass --ignore-unknown-test "$@"

    # Ditto on ignoring it
    selftest_pass --ignore-unknown-test --disable=$invalid_test "$@"
}

@test "--test-list-file non-existent" {
    export LC_ALL=C.UTF-8   # We don't do setlocale(), but just in case
    fname=/dev/this/does/not/exist.txt
    run $SANDSTONE --test-list-file $fname
    ((status == 64))
    [[ "$output" = *"$fname:"*"No such file or directory" ]]
}

test_list_file_common() {
    declare -A yamldump
    local listcontents=$1
    local extraargs=()
    shift
    while [[ $# -gt 0 ]]; do
        if [[ "$1" = -- ]]; then
            shift
            break
        fi
        extraargs+=("$1")
        shift
    done

    local testlistfile=`mktempfile list.XXXXXX`
    echo "=== test list ==="
    printf "$listcontents" | tee "$testlistfile"
    echo "=== ==="

    sandstone_selftest --test-list-file "$testlistfile" "${extraargs[@]}"

    rm -f -- "$testlistfile"
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # confirm each test
    local -i i=0
    local entry
    for entry; do
        test_yaml_regexp "/tests/$i/result" "pass"
        test_yaml_regexp "/tests/$i/test" "${entry%:*}"

        # was there a duration?
        local -i duration=${entry#*:}
        if (( duration > 0 )); then
            test_yaml_numeric "/tests/$i/test-runtime" "value >= $duration"
            if (( 2 * duration < yamldump[/timing/duration] )); then
               test_yaml_numeric "/tests/$i/test-runtime" "value <= "${yamldump[/timing/duration]}
            fi
        fi

        i=$((i + 1))
    done
    test_yaml_numeric "/tests@len" "value = $i"
}

test_list_file() {
    local listcontents
    local -a expectedtests=()
    local arg
    for arg; do
        listcontents="$listcontents$arg\\n"
        arg=${arg%#*}
        if [[ "$arg" != "" ]]; then
            expectedtests+=("$arg")
        fi
    done
    test_list_file_common "$listcontents" -- "${expectedtests[@]}"
}

@test "--test-list-file with 1 test" {
    test_list_file selftest_pass
}

@test "--test-list-file with duplicate test" {
    test_list_file selftest_pass selftest_logs selftest_pass
}

@test "--test-list-file with duration" {
    test_list_file selftest_pass:default selftest_timedpass:250 selftest_timedpass:10 \
        '' 'selftest_timedpass: 10' '' "$(printf "selftest_timedpass:\t10")"
}

@test "--test-list-file with comments and empty lines" {
    test_list_file_common '# a file list\n\nselftest_pass\nselftest_pass:\nselftest_pass:   \nselftest_pass :  # default duration\n\n# the end!\n' \
        -- selftest_pass selftest_pass selftest_pass selftest_pass
}

@test "--test-list-file replay complete grammar and lexical seed preservation" {
    local file=$(mktempfile list.XXXXXX) row
    local hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    # Disable the replay row: loading validates grammar, not seed semantics or SSL.
    for row in \
        "selftest_replay seed=not:an:engine in=${hash^^}" \
        "selftest_replay:default seed=LCG:1 in=$hash" \
        "selftest_replay : 100 seed=Constant:1 in=$hash" \
        "selftest_replay :100 seed=AES:verbatim in=$hash" \
        "selftest_replay seed=not:an:engine in=$hash out=${hash^^}" \
        "selftest_replay : 100 seed=LCG:1 in=$hash out=$hash" \
        "selftest_replay: 100 seed=$(printf '%05000d' 1) in=$hash # comment"; do
        printf '\n \t # leading comment\n\t\n%s\nselftest_pass\n' "$row" > "$file"
        declare -A yamldump=()
        sandstone_selftest --test-list-file "$file" --disable=selftest_replay
        [[ "$status" -eq 0 ]]
        test_yaml_numeric /tests@len 'value == 1'
        test_yaml_regexp /tests/0/test selftest_pass
    done
}

@test "--test-list-file replay rejects partial reordered malformed and stray fields" {
    local file=$(mktempfile list.XXXXXX) fields
    local hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    for fields in \
        'seed=LCG:1' "in=$hash" "in=$hash seed=LCG:1" \
        "seed= in=$hash" "seed=LCG:1 input=$hash" \
        "seed=LCG:1 in=${hash:1}" "seed=LCG:1 in=${hash}0" \
        "seed=LCG:1 in=z${hash:1}" 'seed=LCG:1 in=' \
        "out=$hash" "in=$hash out=$hash" "seed=LCG:1 out=$hash" \
        "seed=LCG:1 out=$hash in=$hash" "seed=LCG:1 in=$hash out=" \
        "seed=LCG:1 in=$hash out=${hash:1}" "seed=LCG:1 in=$hash out=${hash}0" \
        "seed=LCG:1 in=$hash out=z${hash:1}" "seed=LCG:1 in=$hash out=$hash extra" \
        ": 100 seed=LCG:1 in=$hash out=$hash out=$hash" \
        ": 100 seed=LCG:1 in=$hash extra" \
        'foo' ': seed=LCG:1' 'foo : 100' ": 100 : seed=LCG:1 in=$hash"; do
        printf 'selftest_replay %s\n' "$fields" > "$file"
        run $SANDSTONE --selftests --test-list-file "$file"
        [[ "$status" -eq 64 ]]
        [[ "$output" = *"Syntax error: line 1: selftest_replay $fields"* ]]
    done
    for fields in ':' ':100' ' : 100'; do
        printf '%s\n' "$fields" > "$file"
        run $SANDSTONE --selftests --test-list-file "$file"
        [[ "$status" -eq 64 ]]
        [[ "$output" = *"Syntax error: line 1: $fields"* ]]
    done
}

@test "--test-list-file with --disable" {
    test_list_file_common 'selftest_pass\nselftest_logs' --disable=selftest_logs -- selftest_pass
}

replay_fixture() {
    echo "$BATS_TEST_DIRNAME/../sanity-check/replay-fixtures/$1.list"
}

replay_run() {
    sandstone_selftest --max-messages=100 "$@"
    output=$(<"$outputfile")
}

replay_available() {
    replay_supported=true
    run $SANDSTONE --selftests --disable @postexec -n"$MAX_PROC" -Y -o - "$1" -vvv \
        --test-list-file "$(replay_fixture lcg1-input)" --max-test-loop-count=1 --retest-on-failure=0
    if [[ "$status" -eq 65 ]]; then
        [[ "$output" = *"Replay hashing error: SSL support disabled at build time"* ||
           "$output" = *"Replay hashing error: OpenSSL runtime initialization failed"* ]]
        [[ "$output" != *"Replay fixture worker started"* ]]
        replay_supported=false
        return
    fi
    [[ "$status" -eq 0 ]]
    [[ "$output" = *"Replay fixture worker started"* ]]
}

replay_process_mode() {
    local mode=$1 i
    replay_available "$mode"
    if ! $replay_supported; then return; fi
    replay_run "$mode" -vvv --test-list-file "$(replay_fixture mixed-input)" --max-test-loop-count=1
    [[ "$status" -eq 0 ]]
    test_yaml_numeric /tests@len 'value == 5'
    for i in 0 1 2 3 4; do test_yaml_regexp /tests/$i/result pass; done
    test_yaml_regexp /tests/0/state/seed 'LCG:1'
    test_yaml_regexp /tests/1/state/seed 'LCG:2'
    test_yaml_regexp /tests/4/state/seed 'LCG:1'
    [[ "$output" = *"Replay fixture init seed LCG:1"* ]]
    [[ "$output" = *"Replay fixture init seed LCG:2"* ]]
    [[ "$output" != *"Replay input mismatch"* ]]
    [[ "$output" = *"output callback cleanup released captures"* ]]

    local file=$(mktempfile replay.XXXXXX)
    sed 's/in=9/in=0/' "$(replay_fixture lcg1-input)" > "$file"
    replay_run "$mode" -vvv --test-list-file "$file" --max-test-loop-count=1
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result fail
    [[ "$output" = *"Replay input mismatch: expected 0f8b"*"actual 9f8b"* ]]
    [[ "$output" != *"Replay fixture worker started"* ]]
    [[ "$output" = *"Replay fixture cleanup retained storage"* ]]
    [[ "$output" = *"output callback cleanup released captures"* ]]
}

@test "replay automatic verification fork entries and mismatches" {
    if $is_windows; then skip "Requires fork support"; fi
    declare -A yamldump
    replay_process_mode -fyes
}

@test "replay automatic verification exec entries and mismatches" {
    declare -A yamldump
    replay_process_mode -fexec
}

@test "replay automatic verification no-fork entries and mismatches" {
    declare -A yamldump
    replay_process_mode -fno
}

replay_output_process_mode() {
    local mode=$1 i
    replay_available "$mode"
    if ! $replay_supported; then return; fi
    replay_run "$mode" -vvv --test-list-file "$(replay_fixture mixed-output)" --max-test-loop-count=1
    [[ "$status" -eq 0 ]]
    test_yaml_numeric /tests@len 'value == 5'
    for i in 0 1 2 3 4; do test_yaml_regexp /tests/$i/result pass; done
    test_yaml_regexp /tests/1/test selftest_pass
    test_yaml_regexp /tests/0/state/seed 'LCG:1'
    test_yaml_regexp /tests/3/state/seed 'LCG:2'
    test_yaml_regexp /tests/4/state/seed 'LCG:2'
    [[ "$output" != *"Replay output mismatch"* ]]

    local file=$(mktempfile replay.XXXXXX)
    sed 's/out=9/out=0/' "$(replay_fixture lcg1-output)" > "$file"
    replay_run "$mode" -vvv -n1 --test-list-file "$file" --max-test-loop-count=1 --ud-on-failure
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result fail
    [[ "$output" = *"Replay fixture worker started"* ]]
    [[ "$output" = *"Replay output mismatch: expected 0aca"*"actual 9aca"* ]]
    [[ "$output" != *"output failure callback fired"* ]]
    [[ "$output" = *"output callback cleanup released captures"* ]]
    if [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]]; then
        test_yaml_regexp /tests/0/fail/cpu-mask None
    else
        test_yaml_absent /tests/0/fail/cpu-mask
    fi
    test_yaml_absent /tests/0/fail/dev-mask

    replay_run "$mode" -vvv -n1 --no-slicing --test-list-file "$file" --retest-on-failure=2 --max-test-loop-count=1
    [[ "$status" -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 3'
    for i in 0 1 2; do
        test_yaml_regexp /tests/$i/result fail
        test_yaml_regexp /tests/$i/state/seed 'LCG:1'
    done
    [[ $(grep -c 'Replay output mismatch: expected 0aca.*actual 9aca' "$outputfile") -eq 3 ]]
}

@test "replay output verification fork entries and mismatches" {
    if $is_windows; then skip "Requires fork support"; fi
    declare -A yamldump
    replay_output_process_mode -fyes
}

@test "replay output verification exec entries and mismatches" {
    declare -A yamldump
    replay_output_process_mode -fexec
}

@test "replay output verification no-fork entries and mismatches" {
    declare -A yamldump
    replay_output_process_mode -fno
}

@test "replay verifies output on a later fracture and on a retry after a worker failure" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX)
    # The fixture caps each fracture at two loops and only changes output after the first.
    sed 's/selftest_replay:10/selftest_replay:10000/' "$(replay_fixture lcg1-output)" > "$file"
    replay_run -fexec -vvv -n1 --no-slicing --test-list-file "$file" -O selftest_replay.later=1
    [[ "$status" -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 2'
    test_yaml_regexp /tests/0/result pass
    test_yaml_regexp /tests/1/result fail
    test_yaml_numeric /tests/1/state/iteration 'value == 1'
    test_yaml_regexp /tests/1/state/retry False
    test_yaml_regexp /tests/1/state/seed 'LCG:1'
    [[ $(grep -c 'Replay output mismatch: expected 9aca.*actual cde1' "$outputfile") -eq 1 ]]

    replay_run -fexec -vvv -n1 --no-slicing --test-list-file "$(replay_fixture lcg1-output)" \
        --max-test-loop-count=1 --retest-on-failure=1 --total-retest-on-failure=1 \
        -O selftest_replay.worker=retry_output
    [[ "$status" -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 2'
    test_yaml_regexp /tests/0/result fail
    test_yaml_regexp /tests/1/result fail
    test_yaml_regexp /tests/0/state/retry False
    test_yaml_regexp /tests/1/state/retry True
    test_yaml_regexp /tests/1/state/seed 'LCG:1'
    [[ $(grep -c 'Replay output mismatch: expected 9aca.*actual cde1' "$outputfile") -eq 1 ]]
}

@test "replay verifies output in a non-first exec slice" {
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "Tests specific to CPU"
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local -a args=(-fexec -vvv --max-cores-per-slice=1 --max-test-loop-count=1
                   --test-list-file "$(replay_fixture lcg1-output)")
    replay_run "${args[@]}"
    [[ "$status" -eq 0 ]]
    test_yaml_regexp /tests/0/result pass
    [[ $(grep -c 'Replay fixture worker started' "$outputfile") -eq ${yamldump[/cpu-info@len]} ]]
    (( yamldump[/test-plans/heuristic@len] > 1 )) || skip "Requires two slices"

    replay_run "${args[@]}" -O selftest_replay.nonfirst_slice=1
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result fail
    test_yaml_regexp /tests/0/fail/cpu-mask None
    [[ "$output" = *"Replay output mismatch: expected 9aca"*"actual cde1"* ]]
}

@test "replay output list selection cycles and randomization retain independent references" {
    declare -A yamldump
    replay_available -fno
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX) i count=0
    sed 's/out=04DA/out=F4DA/' "$(replay_fixture mixed-output)" > "$file"
    local -a args=(-fno -vvv -n1 --test-list-file "$file" --max-test-loop-count=1)
    replay_run "${args[@]}" --disable selftest_pass
    [[ "$status" -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 4'
    test_yaml_regexp /tests/2/state/seed 'LCG:2'
    test_yaml_regexp /tests/2/result pass
    test_yaml_regexp /tests/3/result fail
    [[ $(grep -c 'Replay output mismatch: expected f4da.*actual 04da' "$outputfile") -eq 1 ]]

    replay_run "${args[@]}" -e selftest_pass
    [[ "$status" -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 6'
    test_yaml_regexp /tests/0/test selftest_pass
    test_yaml_regexp /tests/4/result pass
    test_yaml_regexp /tests/5/result fail
    [[ $(grep -c 'Replay output mismatch: expected f4da.*actual 04da' "$outputfile") -eq 1 ]]

    replay_run "${args[@]}" -T 10s --max-test-count=10
    [[ "$status" -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 10'
    for i in 0 5; do
        test_yaml_regexp /tests/$i/state/seed 'LCG:1'
        test_yaml_regexp /tests/$((i+1))/test selftest_pass
        test_yaml_regexp /tests/$((i+3))/result pass
        test_yaml_regexp /tests/$((i+4))/result fail
    done
    [[ $(grep -c 'Replay output mismatch: expected f4da.*actual 04da' "$outputfile") -eq 2 ]]

    replay_run "${args[@]}" --test-list-randomize -s LCG:17
    [[ "$status" -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 5'
    for i in 0 1 2 3 4; do
        case ${yamldump[/tests/$i/result]} in
            fail) test_yaml_regexp /tests/$i/state/seed 'LCG:2'; ((++count));;
            pass) ;;
            *) return 1;;
        esac
    done
    [[ "$count" -eq 1 ]]
    [[ $(grep -c 'Replay output mismatch: expected f4da.*actual 04da' "$outputfile") -eq 1 ]]
}

@test "replay worker outcomes and local crosscheck comparisons precede output hashes" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX) outcome
    sed 's/out=9/out=0/' "$(replay_fixture lcg1-output)" > "$file"
    for outcome in skip skip_flag error error_flag return_failure negative failure; do
        replay_run -fexec -vvv -n1 --test-list-file "$file" --max-test-loop-count=1 -O "selftest_replay.worker=$outcome"
        [[ "$output" != *"Replay output mismatch"* ]]
        if [[ "$outcome" = skip* || "$outcome" = negative ]]; then
            [[ "$status" -eq 0 ]]
            test_yaml_regexp /tests/0/result skip
        else
            [[ "$status" -eq 1 ]]
            test_yaml_regexp /tests/0/result fail
        fi
    done
    if [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] && ((MAX_PROC >= 2)); then
        replay_run -fexec -vvv -n2 --no-slicing --test-list-file "$file" --max-test-loop-count=1 -O selftest_replay.bad=1
        [[ "$status" -eq 1 ]]
        [[ "$output" = *"no strict majority; conflicting peer"* ]]
        [[ "$output" != *"Replay output mismatch"* ]]
    fi
    local -a args=(-fexec -vvv -n1 --test-list-file "$file" --max-test-loop-count=1)
    replay_run "${args[@]}" -O selftest_replay.init_output=1 -O selftest_replay.bad=1
    [[ "$status" -eq 1 ]]
    [[ "$output" = *"later submission vs first submission"* ]]
    [[ "$output" != *"Replay output mismatch"* ]]
    replay_run "${args[@]}" -O selftest_replay.bad=2
    [[ "$status" -eq 1 ]]
    [[ "$output" = *"later submission vs first submission"* ]]
    [[ "$output" != *"Replay output mismatch"* ]]
}

@test "replay empty output map matches empty reference and rejects non-empty reference" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX)
    local empty=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    local nonempty=9aca28350bde09ca70545d40172fea843a0369784c8f618c1af56a170dbadc8e
    printf 'selftest_pass seed=LCG:1 in=%s out=%s\n' "$empty" "$empty" > "$file"
    replay_run -fexec -vvv --test-list-file "$file" --max-test-loop-count=1
    [[ "$status" -eq 0 ]]
    test_yaml_regexp /tests/0/result pass
    [[ "$output" != *"Replay input mismatch"* && "$output" != *"Replay output mismatch"* ]]

    printf 'selftest_pass seed=LCG:1 in=%s out=%s\n' "$empty" "$nonempty" > "$file"
    replay_run -fexec -vvv --test-list-file "$file" --max-test-loop-count=1
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result fail
    [[ "$output" = *"Replay output mismatch: expected $nonempty, actual $empty"* ]]

    replay_run -fexec -vvv -n1 --test-list-file "$(replay_fixture lcg1-output)" --max-test-loop-count=1 \
        -O selftest_replay.init_output=1 -O selftest_replay.missing=1
    [[ "$status" -eq 0 ]]
    test_yaml_regexp /tests/0/result pass
}

@test "replay compares all keys in name order regardless of submission order" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local -a args=(-fexec -vvv -n1 --max-test-loop-count=1 --test-list-file "$(replay_fixture lcg1-output-multi)")
    replay_run "${args[@]}" -O selftest_replay.two_names=1
    [[ "$status" -eq 0 ]]
    test_yaml_regexp /tests/0/result pass

    replay_run "${args[@]}"
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result fail
    [[ "$output" = *"Replay output mismatch: expected 5f7f"*"actual 9aca"* ]]
}

@test "replay rejects a successful empty worker alongside a matching worker" {
    ((MAX_PROC >= 2)) || skip "Requires two selected CPUs"
    declare -A yamldump
    local mode
    local -a modes=(-fno -fexec)
    if ! $is_windows; then modes+=(-fyes); fi
    for mode in "${modes[@]}"; do
        replay_available "$mode"
        if ! $replay_supported; then return; fi
        replay_run "$mode" -vvv -n2 --no-slicing --test-list-file "$(replay_fixture lcg1-output)" \
            --max-test-loop-count=1 -O selftest_replay.missing=1 -O selftest_replay.bad_worker=1
        [[ "$status" -eq 1 ]]
        test_yaml_regexp /tests/0/result fail
        if [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]]; then
            test_yaml_regexp /tests/0/fail/cpu-mask None
        else
            test_yaml_absent /tests/0/fail/cpu-mask
        fi
        [[ $(grep -c 'Replay fixture worker started' "$outputfile") -eq 2 ]]
        [[ $(grep -c 'Replay output mismatch' "$outputfile") -eq 1 ]]
        [[ "$output" = *"Replay output mismatch"*"actual e3b0c442"*"(worker 1)"* ]]
        [[ "$output" != *"output failure callback fired"* ]]
    done
}

@test "replay ignores a skipped worker's additional output key alongside a matching worker" {
    ((MAX_PROC >= 2)) || skip "Requires two selected CPUs"
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    replay_run -fexec -vvv -n2 --no-slicing --test-list-file "$(replay_fixture lcg1-output)" \
        --max-test-loop-count=1 -O selftest_replay.worker=skip_with_output -O selftest_replay.bad_worker=1
    [[ "$status" -eq 0 ]]
    test_yaml_regexp /tests/0/result pass
    [[ $(grep -c 'Replay fixture worker started' "$outputfile") -eq 2 ]]
    [[ "$output" = *"Replay fixture worker skip"* && "$output" != *"Replay output mismatch"* ]]
}

@test "replay genuinely nonreturning workers retain timeout instead of output hash mismatch" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local mode file=$(mktempfile replay.XXXXXX)
    local -a modes=(-fexec)
    if ! $is_windows; then modes+=(-fyes); fi
    sed 's/out=9/out=0/' "$(replay_fixture lcg1-output)" > "$file"
    for mode in "${modes[@]}"; do
        replay_run "$mode" -vvv -n1 --test-list-file "$file" --timeout=2s --on-hang=kill \
            --on-crash=kill -O selftest_replay.worker=freeze
        [[ "$status" -eq 2 ]]
        test_yaml_regexp /tests/0/result 'timed out'
        [[ "$output" = *"Replay fixture worker started"* ]]
        [[ "$output" != *"Replay output mismatch"* ]]
    done
}

@test "replay fractures retries headers and slices retain the row seed" {
    declare -A yamldump
    local mode i
    local -a modes=(-fno -fexec)
    if ! $is_windows; then modes+=(-fyes); fi
    for mode in "${modes[@]}"; do
        replay_available "$mode"
        if ! $replay_supported; then return; fi
        local file=$(mktempfile replay.XXXXXX)
        sed 's/selftest_replay:10/selftest_replay:200/' "$(replay_fixture lcg1-input)" > "$file"
        replay_run "$mode" -vvv --test-list-file "$file"
        [[ "$status" -eq 0 ]]
        test_yaml_numeric /tests@len 'value > 1'
        for ((i=0; i<${yamldump[/tests@len]}; ++i)); do
            test_yaml_regexp /tests/$i/result pass
            test_yaml_regexp /tests/$i/state/seed 'LCG:1'
        done
        sed 's/in=9/in=0/' "$(replay_fixture lcg1-input)" > "$file"
        replay_run "$mode" -vvv --no-slicing --test-list-file "$file" --retest-on-failure=2 --max-test-loop-count=1
        [[ "$status" -eq 1 ]]
        test_yaml_numeric /tests@len 'value == 3'
        for i in 0 1 2; do
            test_yaml_regexp /tests/$i/result fail
            test_yaml_regexp /tests/$i/state/seed 'LCG:1'
        done
        [[ $(grep -c 'Replay input mismatch' "$outputfile") -eq 3 ]]
        [[ "$output" != *"Replay fixture worker started"* ]]
    done
    for mode in "${modes[@]:1}"; do
        replay_run "$mode" -vvv --test-list-file "$(replay_fixture lcg1-input)" --max-test-loop-count=1 --max-cores-per-slice=1
        [[ "$status" -eq 0 ]]
        test_yaml_regexp /tests/0/result pass
        [[ $(grep -c 'Replay fixture init seed LCG:1' "$outputfile") -eq ${yamldump[/test-plans/heuristic@len]} ]]
        [[ $(grep -c 'Replay fixture worker started' "$outputfile") -eq ${yamldump[/cpu-info@len]} ]]
    done
}

@test "replay rejected input cleanup is sticky and init outcomes take precedence" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX) outcome
    sed 's/in=9/in=0/' "$(replay_fixture lcg1-input)" > "$file"
    for outcome in skip error negative; do
        replay_run -fexec -vvv --test-list-file "$file" --max-test-loop-count=1 -O "selftest_replay.cleanup=$outcome"
        [[ "$status" -eq 1 ]]
        test_yaml_regexp /tests/0/result fail
        [[ "$output" = *"Replay input mismatch"* ]]
        [[ "$output" != *"Replay fixture worker started"* ]]
        [[ $(grep -c 'Replay fixture cleanup retained storage' "$outputfile") -eq 1 ]]
        [[ "$output" = *"output callback cleanup released captures"* ]]
    done
    for outcome in skip skip_flag error error_flag return_failure negative; do
        replay_run -fexec -vvv --test-list-file "$file" --max-test-loop-count=1 -O "selftest_replay.init=$outcome"
        [[ "$output" != *"Replay input mismatch"* && "$output" != *"Replay fixture worker started"* ]]
        [[ "$output" != *"Replay fixture cleanup retained storage"* ]]
        [[ "$output" = *"output callback cleanup released captures"* ]]
        if [[ "$outcome" = skip* || "$outcome" = negative ]]; then
            [[ "$status" -eq 0 ]]
            test_yaml_regexp /tests/0/result skip
        else
            [[ "$status" -eq 1 ]]
            test_yaml_regexp /tests/0/result fail
        fi
    done
}

@test "replay invalid seeds are controlled data errors without callbacks" {
    local seed file=$(mktempfile replay.XXXXXX)
    for seed in LCG:0 LCG:2147483647 LCG:1junk Constant:0x100000000 AES:00 help list /dev/urandom Unknown:1; do
        sed "s|seed=LCG:1|seed=$seed|" "$(replay_fixture lcg1-input)" > "$file"
        run $SANDSTONE --selftests --ignore-mce-errors --disable @postexec -Y -o - --test-list-file "$file"
        [[ "$status" -eq 65 ]]
        [[ "$output" = *"Replay seed error: invalid"* ]]
        [[ "$output" != *"Replay fixture init"* && "$output" != *"Replay fixture worker started"* ]]
    done
}

@test "replay semantic validation occurs at activation not as a whole-file preflight" {
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX)
    printf 'selftest_replay:10\n' > "$file"
    sed 's/seed=LCG:1/seed=LCG:0/' "$(replay_fixture lcg1-input)" >> "$file"
    run $SANDSTONE --selftests --disable @postexec -Y -o - -vvv -fexec --test-list-file "$file" \
        --max-test-loop-count=1 --retest-on-failure=2
    [[ "$status" -eq 65 ]]
    [[ "$output" = *"Replay fixture worker started"* ]]
    [[ "$output" = *"Replay seed error: invalid"* ]]
    [[ $(grep -c '^ *- test: selftest_replay' <<< "$output") -eq 1 ]]
}

@test "replay SSL runtime and exec child initialization errors do not run callbacks" {
    if $is_windows; then skip "Loaded SSL mode is not supported on Windows"; fi
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    if ldd "$SANDSTONE_BIN" | grep -q libcrypto; then skip "Requires loaded SSL mode"; fi
    command -v cc >/dev/null || skip "Requires a C compiler for an unavailable-library fixture"
    local libdir="$BATS_TEST_TMPDIR/ssl"
    mkdir "$libdir"
    printf 'int replay_ssl_unavailable;\n' | cc -shared -fPIC -x c -o "$libdir/libcrypto.so.3" -
    run env LD_LIBRARY_PATH="$libdir" $SANDSTONE --selftests --disable @postexec -Y -o - \
        -fexec --test-list-file "$(replay_fixture lcg1-input)" --retest-on-failure=2
    [[ "$status" -eq 65 ]]
    [[ "$output" = *"Replay hashing error: OpenSSL runtime initialization failed"* ]]
    [[ "$output" != *"Replay fixture init"* && "$output" != *"Replay fixture worker started"* ]]

    run $SANDSTONE --selftests --disable @postexec -Y -o - -fexec \
        --test-list-file "$(replay_fixture lcg1-input)" --retest-on-failure=2 --ignore-os-errors \
        --wrapper-script "LD_LIBRARY_PATH='$libdir' exec \"\$0\" \"\$@\""
    [[ "$status" -eq 65 ]]
    [[ "$output" = *"Replay child hashing error: OpenSSL runtime initialization failed"* ]]
    [[ "$output" != *"Replay fixture init"* && "$output" != *"Replay fixture worker started"* ]]
}

@test "replay linked SSL checks the initialization result" {
    if $is_windows; then skip "Requires Linux LD_PRELOAD"; fi
    replay_available -fexec
    if ! $replay_supported; then return; fi
    if ! ldd "$SANDSTONE_BIN" | grep -q libcrypto; then skip "Requires linked SSL mode"; fi
    command -v cc >/dev/null || skip "Requires a C compiler for an initialization-error fixture"
    local library="$BATS_TEST_TMPDIR/init-error.so"
    printf '#include <stdint.h>\nint OPENSSL_init_crypto(uint64_t flags, const void *settings) { return 0; }\n' |
        cc -shared -fPIC -x c -o "$library" -
    run env LD_PRELOAD="$library" $SANDSTONE --selftests --disable @postexec -Y -o - \
        --test-list-file "$(replay_fixture lcg1-input)" --retest-on-failure=2
    [[ "$status" -eq 65 ]]
    [[ "$output" = *"Replay hashing error: OpenSSL runtime initialization failed"* ]]
    [[ "$output" != *"Replay fixture init"* && "$output" != *"Replay fixture worker started"* ]]
}

replay_digest_error_library() {
    if $is_windows; then skip "Requires Linux LD_PRELOAD"; fi
    replay_available -fexec
    if ! $replay_supported; then return; fi
    if ! ldd "$SANDSTONE_BIN" | grep -q libcrypto; then skip "Requires linked SSL mode"; fi
    command -v cc >/dev/null || skip "Requires a C compiler for a digest-error fixture"
    cc -shared -fPIC -x c -o "$1" - -ldl <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
int EVP_Digest(const void *data, size_t count, unsigned char *digest, unsigned int *size,
               const EVP_MD *type, ENGINE *engine)
{
    static const char name[] = "replay_output";
    /* Match the fixture's single output frame, not the order of digest calls. */
    if (!getenv("REPLAY_DIGEST_OUTPUT") ||
            (count == 16 + sizeof(name) && memcmp((const char *)data + 8, name, sizeof(name) - 1) == 0))
        return 0;
    int (*real_digest)(const void *, size_t, unsigned char *, unsigned int *, const EVP_MD *, ENGINE *);
    real_digest = dlsym(RTLD_NEXT, "EVP_Digest");
    return real_digest(data, count, digest, size, type, engine);
}
EOF
}

@test "replay input digest-call errors are not data mismatches" {
    local library="$BATS_TEST_TMPDIR/digest-error.so"
    replay_digest_error_library "$library"
    if ! $replay_supported; then return; fi
    local trap_option
    for trap_option in '' --ud-on-failure; do
        run env LD_PRELOAD="$library" $SANDSTONE --selftests --disable @postexec -n"$MAX_PROC" \
            -Y -o - -fexec -vvv --test-list-file "$(replay_fixture lcg1-input)" --max-test-loop-count=1 \
            --retest-on-failure=2 --ignore-os-errors ${trap_option:+"$trap_option"}
        [[ "$status" -eq 65 ]]
        [[ "$output" = *"Replay input SHA-256 digest error"* ]]
        [[ "$output" != *"Replay input mismatch"* && "$output" != *"Replay fixture worker started"* ]]
        [[ "$output" = *"Replay fixture cleanup retained storage"* ]]
        [[ "$output" = *"output callback cleanup released captures"* ]]
        [[ $(grep -c '^ *- test: selftest_replay' <<< "$output") -eq 1 ]]
    done
}

replay_assert_output_digest_error() {
    [[ "$status" -eq 65 ]]
    [[ "$output" = *"Replay output SHA-256 digest error (worker "* ]]
    [[ "$output" = *"Replay fixture worker started"* ]]
    [[ "$output" = *"Replay fixture cleanup retained storage"* ]]
    [[ "$output" = *"output callback cleanup released captures"* ]]
    [[ "$output" != *"Replay output mismatch"* && "$output" != *"output failure callback fired"* ]]
}

replay_assert_output_digest_yaml() {
    [[ "$output" = *"result: operating system error"*"code: 65, reason: 'Replay output SHA-256 digest error'"* ]]
    [[ $(grep -c '^ *- test: selftest_replay' <<< "$output") -eq 1 ]]
    local report="$BATS_TEST_TMPDIR/replay-output-digest-error.yaml"
    printf '%s\n' "$output" > "$report"
    python3 "$BATS_TEST_COMMONDIR/yamltest.py" "$report" "$SANDSTONE_DEVICE_TYPE"
}

@test "replay output digest-call errors are not data mismatches" {
    local library="$BATS_TEST_TMPDIR/digest-error.so"
    replay_digest_error_library "$library"
    if ! $replay_supported; then return; fi
    run env LD_PRELOAD="$library" REPLAY_DIGEST_OUTPUT=1 $SANDSTONE --selftests --disable @postexec \
        -n1 -Y -o - -fexec -vvv --test-list-file "$(replay_fixture lcg1-output)" \
        --max-messages=100 --max-test-loop-count=1 --retest-on-failure=2 --ignore-os-errors --ud-on-failure \
        -O selftest_replay.cleanup=skip
    replay_assert_output_digest_error
    replay_assert_output_digest_yaml
    [[ "$output" = *"Replay fixture cleanup skip"* ]]
}

replay_require_direct_exec_slices() {
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "Tests specific to CPU"
    if $is_windows; then skip "Requires a POSIX exec wrapper"; fi
    if [[ "$SANDSTONE" != "$SANDSTONE_BIN" && "$SANDSTONE" != "$SANDSTONE_BIN "* ]]; then
        skip "Not executing directly (executing '$SANDSTONE')"
    fi
}

@test "replay output digest error takes precedence over another exec slice's OS error" {
    replay_require_direct_exec_slices
    declare -A yamldump
    local library="$BATS_TEST_TMPDIR/digest-error.so"
    replay_digest_error_library "$library"
    if ! $replay_supported; then return; fi
    local -a args=(-fexec -vvv --max-cores-per-slice=1 --max-test-loop-count=1
                   --test-list-file "$(replay_fixture lcg1-output)")
    replay_run "${args[@]}"
    [[ "$status" -eq 0 ]]
    (( yamldump[/test-plans/heuristic@len] > 1 )) || skip "Requires two slices"

    local ignore
    for ignore in '' --ignore-os-errors; do
        run env LD_PRELOAD="$library" REPLAY_DIGEST_OUTPUT=1 $SANDSTONE \
            --selftests --disable @postexec -n"$MAX_PROC" -Y -o - \
            "${args[@]}" --max-messages=100 --timeout=20s --retest-on-failure=2 \
            --wrapper-script 'if [ "$2" -eq 0 ]; then exit 69; fi; exec "$0" "$@"' ${ignore:+"$ignore"}
        replay_assert_output_digest_error
        replay_assert_output_digest_yaml
    done
}

@test "replay reports both exec activation rejection and output digest error" {
    replay_require_direct_exec_slices
    declare -A yamldump
    local library="$BATS_TEST_TMPDIR/digest-error.so"
    replay_digest_error_library "$library"
    if ! $replay_supported; then return; fi
    local -a args=(-fexec -vvv --max-cores-per-slice=1 --max-test-loop-count=1
                   --test-list-file "$(replay_fixture lcg1-output)")
    replay_run "${args[@]}"
    [[ "$status" -eq 0 ]]
    (( yamldump[/test-plans/heuristic@len] > 1 )) || skip "Requires two slices"

    local bad_seed_slice format
    local wrapper='if [ "$2" -eq "$REPLAY_BAD_SEED_SLICE" ]; then
                       child=$1 slice=$2 range=$3 test=$4
                       shift 5
                       set -- "$child" "$slice" "$range" "$test" "LCG:0" "$@"
                   elif [ "$2" -eq "$((1 - REPLAY_BAD_SEED_SLICE))" ]; then
                       export LD_PRELOAD="$REPLAY_DIGEST_LIBRARY" REPLAY_DIGEST_OUTPUT=1
                   fi
                   exec "$0" "$@"'
    for bad_seed_slice in 0 1; do
        for format in yaml tap; do
            run env REPLAY_BAD_SEED_SLICE="$bad_seed_slice" REPLAY_DIGEST_LIBRARY="$library" $SANDSTONE \
                --selftests --disable @postexec -n"$MAX_PROC" --output-format="$format" -o - \
                "${args[@]}" --max-messages=100 --timeout=20s --retest-on-failure=2 \
                --ignore-os-errors --ud-on-failure --wrapper-script "$wrapper"
            replay_assert_output_digest_error
            [[ "$output" = *"Replay child seed/reference activation error"* ]]
            if [[ "$format" = yaml ]]; then
                replay_assert_output_digest_yaml
            else
                local tap_status='^(\[[[:space:]0-9.]+\] )?'
                [[ $(grep -cE "${tap_status}not ok +[0-9]+ selftest_replay +# Replay output SHA-256 digest error[[:space:]]*$" <<< "$output") -eq 1 ]]
                [[ $(grep -cE "${tap_status}(not )?ok +[0-9]+ selftest_replay([[:space:]]|$)" <<< "$output") -eq 1 ]]
            fi
        done
    done
}

@test "replay input mismatch reporting survives the message quota" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX)
    sed 's/in=9/in=0/' "$(replay_fixture lcg1-input)" > "$file"
    replay_run -fexec -vvv --test-list-file "$file" --max-test-loop-count=1 --max-messages=1
    [[ "$status" -eq 1 ]]
    [[ "$output" = *"Replay input mismatch: expected 0f8b"*"actual 9f8b"* ]]
}

@test "replay oversized exec transport errors safely without truncating the seed" {
    if $is_windows; then skip "Requires Linux exec argument size limits"; fi
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local file=$(mktempfile replay.XXXXXX)
    local seed_width=$((32 * $(getconf PAGESIZE) + 1))
    printf 'selftest_replay:10 seed=LCG:%0*d in=9f8bd51fb5bc85cd8a57866dc8007edda713677efed64759a6ce0f8116c5edb9\n' "$seed_width" 1 > "$file"
    replay_run -fno -vvv --test-list-file "$file" --max-test-loop-count=1
    [[ "$status" -eq 0 ]]
    test_yaml_regexp /tests/0/result pass
    run $SANDSTONE --selftests --disable @postexec -Y -o - -fexec --test-list-file "$file" \
        --max-test-loop-count=1 --retest-on-failure=2
    [[ "$status" -eq 2 ]]
    [[ "$output" = *"Argument list too long"* ]]
    [[ "$output" != *"Replay fixture init"* && "$output" != *"Replay fixture worker started"* ]]
}

@test "replay callback and wrapper exits 65 and 69 retain OS error handling" {
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local mode code ignore file=$(mktempfile replay.XXXXXX)
    local -a modes=(-fexec) args
    if ! $is_windows; then modes+=(-fyes); fi
    cat "$(replay_fixture lcg1-input)" > "$file"
    printf 'selftest_pass\n' >> "$file"
    for mode in "${modes[@]}"; do
        for code in 65 69; do
            for ignore in no yes; do
                args=()
                if [[ "$ignore" = yes ]]; then args+=(--ignore-os-errors); fi
                replay_run "$mode" -vvv --test-list-file "$file" --max-test-loop-count=1 \
                    --retest-on-failure=2 -O "selftest_replay.worker=exit$code" "${args[@]}"
                test_yaml_regexp /tests/0/result 'operating system error'
                test_yaml_numeric /tests/0/result-details/code "value == $code"
                [[ "$output" = *"Replay fixture worker started"* ]]
                [[ "$output" != *"Replay child seed/reference activation error"* &&
                   "$output" != *"Replay child hashing error"* ]]
                if [[ "$ignore" = yes ]]; then
                    [[ "$status" -eq 0 ]]
                    test_yaml_numeric /tests@len 'value == 2'
                    test_yaml_regexp /tests/1/test selftest_pass
                    test_yaml_regexp /tests/1/result pass
                else
                    [[ "$status" -eq 2 ]]
                    test_yaml_numeric /tests@len 'value == 1'
                fi
            done
        done
    done
    if $is_windows; then return; fi
    for code in 65 69; do
        for ignore in no yes; do
            args=()
            if [[ "$ignore" = yes ]]; then args+=(--ignore-os-errors); fi
            replay_run -fexec -vvv --test-list-file "$(replay_fixture lcg1-input)" \
                --wrapper-script "exit $code" --retest-on-failure=2 "${args[@]}"
            test_yaml_regexp /tests/0/result 'operating system error'
            test_yaml_numeric /tests/0/result-details/code "value == $code"
            [[ "$output" != *"Replay fixture worker started"* &&
               "$output" != *"Replay child seed/reference activation error"* &&
               "$output" != *"Replay child hashing error"* ]]
            if [[ "$ignore" = yes ]]; then [[ "$status" -eq 0 ]]; else [[ "$status" -eq 2 ]]; fi
        done
    done
}

@test "replay genuine exec seed rejection overrides ignore-os-errors" {
    if $is_windows; then skip "Requires a POSIX exec wrapper"; fi
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local replace_seed='child=$1 slice=$2 range=$3 test=$4
                        shift 5
                        set -- "$child" "$slice" "$range" "$test" "LCG:0" "$@"'
    run $SANDSTONE --selftests --disable @postexec -Y -o - -fexec \
        --test-list-file "$(replay_fixture lcg1-input)" --ignore-os-errors --retest-on-failure=2 \
        --wrapper-script "$replace_seed; exec \"\$0\" \"\$@\""
    [[ "$status" -eq 65 ]]
    [[ "$output" = *"Replay child seed/reference activation error"* ]]
    [[ "$output" != *"Replay fixture init"* && "$output" != *"Replay fixture worker started"* ]]
    replay_run -fexec -vvv --test-list-file "$(replay_fixture lcg1-input)" --max-cores-per-slice=1 --max-test-loop-count=1
    [[ "$status" -eq 0 ]]
    if (( yamldump[/test-plans/heuristic@len] > 1 )); then
        run $SANDSTONE --selftests --disable @postexec -n"$MAX_PROC" -Y -o - -fexec \
            --test-list-file "$(replay_fixture lcg1-input)" --max-cores-per-slice=1 \
            --ignore-os-errors --retest-on-failure=2 --max-test-loop-count=1 \
            --wrapper-script "if [ \"\$2\" -eq 1 ]; then $replace_seed; fi; exec \"\$0\" \"\$@\""
        [[ "$status" -eq 65 ]]
        [[ "$output" = *"Replay child seed/reference activation error"* ]]
    fi
}

@test "replay output mismatch survives an ignored OS error in another exec slice" {
    replay_require_direct_exec_slices
    declare -A yamldump
    replay_available -fexec
    if ! $replay_supported; then return; fi
    local -a args=(-fexec -vvv --max-cores-per-slice=1 --max-test-loop-count=1)
    replay_run "${args[@]}" --test-list-file "$(replay_fixture lcg1-output)"
    [[ "$status" -eq 0 ]]
    (( yamldump[/test-plans/heuristic@len] > 1 )) || skip "Requires two slices"

    local file=$(mktempfile replay.XXXXXX)
    sed 's/out=9/out=0/' "$(replay_fixture lcg1-output)" > "$file"
    args+=(--test-list-file "$file" --wrapper-script \
        'if [ "$4" = selftest_replay ] && [ "$2" -eq 1 ]; then exit 69; fi; exec "$0" "$@"')

    replay_run "${args[@]}" --ignore-os-errors
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /exit fail
    test_yaml_regexp /tests/0/result fail
    test_yaml_absent /tests/0/result-details
    test_yaml_regexp /tests/0/fail/cpu-mask None
    [[ "$output" = *"Replay output mismatch"* ]]

    replay_run "${args[@]}"
    [[ "$status" -eq 2 ]]
    test_yaml_regexp /tests/0/result 'operating system error'
    test_yaml_numeric /tests/0/result-details/code 'value == 69'
    [[ "$output" = *"Replay output mismatch"* ]]

    # The slice that exits before initialization must not inherit failures from the previous row.
    printf 'selftest_fail\n' > "$file"
    sed 's/out=9/out=0/' "$(replay_fixture lcg1-output)" >> "$file"
    replay_run "${args[@]}" --ignore-os-errors
    [[ "$status" -eq 1 ]]
    test_yaml_regexp /tests/0/result fail
    test_yaml_expr /tests/0/fail/cpu-mask != None
    test_yaml_regexp /tests/1/result fail
    test_yaml_regexp /tests/1/fail/cpu-mask None

    replay_run "${args[@]}"
    [[ "$status" -eq 2 ]]
    test_yaml_regexp /tests/0/result fail
    test_yaml_expr /tests/0/fail/cpu-mask != None
    test_yaml_regexp /tests/1/result 'operating system error'
    test_yaml_numeric /tests/1/result-details/code 'value == 69'
    test_yaml_regexp /tests/1/fail/cpu-mask None
}

@test "replay no-fork entries isolate state after rejected skipped and errored initialization" {
    declare -A yamldump
    replay_available -fno
    if ! $replay_supported; then return; fi
    local first expected file=$(mktempfile replay.XXXXXX)
    local -a args
    sed 's/in=9/in=0/' "$(replay_fixture lcg1-input)" > "$file"
    printf 'selftest_replay:10\n' >> "$file"
    sed -n '/^selftest_replay:10 seed=LCG:2 /p' "$(replay_fixture mixed-input)" >> "$file"
    for first in input skip error; do
        args=()
        if [[ "$first" != input ]]; then args+=(-O "selftest_replay.init_first=$first"); fi
        replay_run -fno -vvv --test-list-file "$file" --max-test-loop-count=1 "${args[@]}"
        test_yaml_numeric /tests@len 'value == 3'
        if [[ "$first" = skip ]]; then
            [[ "$status" -eq 0 ]]
            test_yaml_regexp /tests/0/result skip
        else
            [[ "$status" -eq 1 ]]
            test_yaml_regexp /tests/0/result fail
        fi
        test_yaml_regexp /tests/1/result pass
        test_yaml_regexp /tests/2/result pass
        test_yaml_regexp /tests/2/state/seed 'LCG:2'
        [[ $(grep -c 'Replay fixture worker started' "$outputfile") -eq $((2 * yamldump[/cpu-info@len])) ]]
        [[ $(grep -c 'output callback cleanup released captures' "$outputfile") -eq 3 ]]
        expected=2
        if [[ "$first" = input ]]; then
            expected=3
            [[ "$output" = *"Replay input mismatch"* ]]
        else
            [[ "$output" != *"Replay input mismatch"* ]]
        fi
        [[ $(grep -c 'Replay fixture cleanup retained storage' "$outputfile") -eq $expected ]]
    done
}

@test "--test-list-file with wildcard --disable" {
    local testlist=$($SANDSTONE --selftests --list-group-members @positive |
                         grep '/selftest_logs/ { printf "%s\\n", $1 }')

    test_list_file_common "selftest_pass\\n$testlist" -- selftest_pass
}

@test "--test-list-file with unknown test name" {
    # This doesn't produce valid YAML output, so run directly
    local name=`mktemp -u selftest_XXXXXX`
    local testlistfile=`mktempfile list.XXXXXX`

    echo "$name" > $testlistfile
    run $SANDSTONE -Y -o - --selftests --test-list-file "$testlistfile"
    rm -f -- "$testlistfile"

    echo "$output"
    [[ $status -eq 64 ]]        # exit(EX_USAGE)
    grep -qwF "$name" <<<"$output"
}

@test "--test-list-file --ignore-unknown-test with unknown test name" {
    local name=`mktemp -u selftest_XXXXXX`
    test_list_file_common "selftest_pass\\n$name\\nselftest_logs" --ignore-unknown-tests -- \
                          selftest_pass selftest_logs
}

test_list_randomize() {
    declare -A yamldump
    local -a list=(
        # These tests should run instantly
        selftest_pass
        selftest_logs
        selftest_logdata
        selftest_log_platform
        selftest_log_raw_yaml
        selftest_logs_options
        selftest_skip
    )
    list+=(${list[@]})          # 2x
    list+=(${list[@]})          # 4x

    local testmode=$1
    shift
    if [[ "$testmode" = "--test-list-file" ]]; then
        local testlistfile=`mktempfile list.XXXXXX`
        echo "=== test list ==="
        printf '%s\n' ${list[@]} | tee "$testlistfile"
        echo "=== ==="

        sandstone_selftest --test-list-file "$testlistfile" "$@"
        rm -f -- "$testlistfile"
    elif [[ "$testmode" = "-e" ]]; then
        local cmdline=`printf -- '-e %s ' ${list[@]}`
        sandstone_selftest $cmdline "$@"
    else
        echo >&2 "Don't know what to do with argument: $testmode"
        false
    fi

    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # confirm all tests ran
    test_yaml_numeric "/tests@len" ${#list[@]}

    # collect test names that ran
    local -a executedlist=()
    for ((i = 0; i < yamldump[/tests@len]; ++i)); do
        executedlist+=${yamldump[/tests/$i/test]}
    done

    # confirm we didn't run in the original order
    # (in theory, randomness could produce that, but it's unlikely)
    echo "Executed list: ${executedlist[*]}"
    [[ "${list[*]}" != "${executedlist[*]}" ]]
}

@test "--test-list-file --test-list-randomize" {
    test_list_randomize --test-list-file
}

test_list_file_ignores_beta() {
    declare -A yamldump
    local -a list=(selftest_pass selftest_pass_low_quality
                   selftest_pass_beta selftest_skip
                   selftest_pass selftest_logs)
    local -a not_to_run=(selftest_pass_low_quality selftest_pass_beta)

    local testlistfile=`mktempfile list.XXXXXX`
    echo "=== test list ==="
    printf '%s\n' ${list[@]} | tee "$testlistfile"
    echo "=== ==="

    sandstone_selftest --test-list-file "$testlistfile" "$@"
    rm -f -- "$testlistfile"
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # confirm all but two of these tests ran
    test_yaml_numeric "/tests@len" "${#list[@]} - ${#not_to_run[@]}"

    # and that none of the ones we didn't want to run ran
    for ((i = 0; i < yamldump[/tests@len]; ++i)); do
        local norun
        for norun in "${not_to_run[@]}"; do
            [[ ${yamldump[/tests/test]} != "$norun" ]]
        done
    done
}

@test "--test-list-file ignores beta test" {
    test_list_file_ignores_beta
}

@test "--test-list-file --test-list-randomize ignores beta test" {
    test_list_file_ignores_beta --test-list-randomize
}

@test "--test-list-randomize" {
    test_list_randomize -e
}

@test "--1sec randomizes test order" {
    declare -A yamldump
    local -a runs=()
    local minlines=-1

    for run in 1 2 3; do
        sandstone_selftest --1sec -e @positive
        local executed=`for ((i = 0; i < yamldump[/tests@len]; ++i)); do
            echo "${yamldump[/tests/$i/test]}"
        done | uniq`
        printf '=== Executed list %d ===\n%s\n' $run "$executed"
        runs+=("$executed")

        local lines=`wc -l <<<"$executed"`
        if ((minlines < 0 || lines < minlines)); then
            minlines=$lines
        fi
    done

    local first=`head -n $minlines <<<"${runs[0]}"`
    local second=`head -n $minlines <<<"${runs[1]}"`
    local third=`head -n $minlines <<<"${runs[2]}"`
    [[ "$first" != "$second" || "$first" != "$third" ]]
}

@test "selftest_test_mainproc" {
    declare -A yamldump
    sandstone_selftest -e selftest_test_mainproc
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
}

# -- negative tests --

FAILMASK_SIGNATURE=dev-mask
[[ "$SANDSTONE_DEVICE_TYPE" != CPU ]] || FAILMASK_SIGNATURE=cpu-mask

function selftest_failinit_common() {
    local testname=$1
    declare -A yamldump
    sandstone_selftest -e $testname
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/test" "$testname"
    test_yaml_regexp "/tests/0/result" fail
    test_yaml_regexp "/tests/0/fail/$FAILMASK_SIGNATURE" None
    test_yaml_regexp "/tests/0/fail/time-to-fail" None
    test_yaml_regexp "/tests/0/fail/seed" '\w+:\w+'
    i=$((-1 + yamldump[/tests/0/threads/0/messages@len]))
    test_yaml_regexp "/tests/0/threads/0/messages/$i/level" error
    test_yaml_regexp "/tests/0/threads/0/messages/$i/text" 'E> Init function failed.*'
}

@test "selftest_failinit" {
    selftest_failinit_common selftest_failinit
}

@test "selftest_failinit_and_logskip" {
    declare -A yamldump
    selftest_failinit_common selftest_failinit_and_logskip
    test_yaml_absent "/tests/0/skip-category"
    test_yaml_absent "/tests/0/skip-reason"
}

function selftest_logerror_init_common() {
    local testname=$1
    declare -A yamldump
    sandstone_selftest -e $testname
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    i=$((0 + yamldump[/tests/0/threads@len]))
    [[ "$i" -eq 1 ]]
    test_yaml_regexp "/tests/0/test" "$testname"
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" error
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" 'E> Error logged in init.*'
}

@test "selftest_logerror_init" {
    selftest_logerror_init_common selftest_logerror_init
}

@test "selftest_logerror_init_mainproc" {
    selftest_logerror_init_common selftest_logerror_init_mainproc
}

@test "selftest_fail_run_mainproc" {
    declare -A yamldump
    sandstone_selftest -e selftest_fail_run_mainproc
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/test" selftest_fail_run_mainproc
    for ((i = 0; i < MAX_PROC; ++i)); do
        test_yaml_regexp "/tests/0/threads/$i/state" failed
        test_yaml_regexp "/tests/0/threads/$i/messages/0/level" info
        test_yaml_regexp "/tests/0/threads/$i/messages/0/text" 'I> run returns FAIL'
    done
}

@test "selftest_fail_cleanup_mainproc" {
    declare -A yamldump
    sandstone_selftest -e selftest_fail_cleanup_mainproc
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    i=$((0 + yamldump[/tests/0/threads@len]))
    [[ "$i" -eq 1 ]]
    test_yaml_regexp "/tests/0/test" selftest_fail_cleanup_mainproc
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" info
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" 'I> cleanup returns FAIL'
}

@test "selftest_logerror_logskip_init" {
    declare -A yamldump
    sandstone_selftest -e selftest_logskip_and_logerror -e selftest_logerror_and_logskip \
            -e selftest_logerror_and_logskip_exitskip
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    for ((i = 0; i < yamldump[/tests@len]; ++i)); do
        test_yaml_numeric "/tests/$i/threads@len" 'value == 1'
        test_yaml_regexp "/tests/$i/threads/0/thread" 'main'
        test_yaml_absent "/tests/$i/skip-category"
        test_yaml_absent "/tests/$i/skip-reason"

        # Let the message order be arbitrary
        local has_error=0
        for ((j = 0; !has_error && j < yamldump[/tests/$i/threads/0/messages@len]; ++j)); do
            if [[ ${yamldump[/tests/$i/threads/0/messages/0/level]} = "error" ]]; then
                test_yaml_regexp "/tests/$i/threads/0/messages/$j/text" 'E> This is an error message from init'
                has_error=1
            fi
        done
    done
}

@test "selftest_errormsg_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_errormsg_cleanup
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    i=$((0 + yamldump[/tests/0/threads@len]))
    [[ "$i" -eq 1 ]]
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/1/level" error
    test_yaml_regexp "/tests/0/threads/0/messages/1/text" 'E> Error logged in cleanup'
}

@test "selftest_fail_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_fail_cleanup
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    i=$((0 + yamldump[/tests/0/threads@len]))
    [[ "$i" -eq 1 ]]
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" info
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" 'I> cleanup returns FAIL'
}

@test "selftest_fail_run_and_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_fail_run_and_cleanup
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" info
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" 'I> cleanup returns FAIL'

    # check every thread also failed
    for ((i = 1; i < MAX_PROC + 1; ++i)); do
        test_yaml_regexp "/tests/0/threads/$i/state" failed
        test_yaml_regexp "/tests/0/threads/$i/messages/0/text" 'I> run returns FAIL'
    done
}

@test "selftest_logerror_cleanup" {
    declare -A yamldump
    sandstone_selftest -e selftest_logerror_cleanup
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" error
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" 'E> cleanup failure'
}

@test "selftest_fail_cleanup_after_skip" {
    declare -A yamldump
    sandstone_selftest -e selftest_fail_cleanup_after_skip
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" info
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" 'I> cleanup returns FAIL'
}

@test "selftest_logerror_cleanup_after_skip" {
    declare -A yamldump
    sandstone_selftest -e selftest_logerror_cleanup_after_skip
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" error
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" 'E> cleanup failure'
}

fail_common() {
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/result" fail
    test_yaml_regexp "/tests/0/fail/$FAILMASK_SIGNATURE" '[X_.:]+'
    test_yaml_regexp "/tests/0/state/seed" '\w+:\w+'
    [[ "${yamldump[/tests/0/fail/seed]}" = "${yamldump[/tests/0/state/seed]}" ]]
    test_yaml_numeric "/tests/0/fail/time-to-fail" 'value > 0'

    ttf=${yamldump[/tests/0/fail/time-to-fail]}
    for ((i = 0; i < ${yamldump[/tests/0/threads@len]}; ++i)); do
        [[ "${yamldump[/tests/0/threads/$i/thread]}" = [0-9]* ]] || continue
        test_yaml_regexp "/tests/0/threads/$i/state" failed
        test_yaml_numeric "/tests/0/threads/$i/time-to-fail" "value >= $ttf"
    done
}

fail_callback_common() {
    local testnr=0
    local i
    local trigger=${1-trigger}
    for ((i = 0; i < ${yamldump[/tests/$testnr/threads@len]}; ++i)); do
        # Callbacks are only used for test threads, not the main thread
        [[ "${yamldump[/tests/$testnr/threads/$i/thread]}" = [0-9]* ]] || continue

        local n=
        if [[ "$trigger" = "notrigger" ]]; then
            # Without a trigger (i.e., when the test's run() function simply
            # returns EXIT_FAILURE), our message should simply be the last one.
            n=$((${yamldump[/tests/$testnr/threads/$i/messages@len]} - 1))
        else
            # With a trigger (i.e., another error), our message is the message
            # after the first level=error message. Find it.
            local j
            for ((j = 0; j < ${yamldump[/tests/$testnr/threads/$i/messages@len]}; ++j)); do
                [[ "${yamldump[/tests/$testnr/threads/$i/messages/$j/level]}" = error ]] || continue
                printf >&2 'Error message triggering the callback was #%d: %s\n' \
                    $j "${yamldump[/tests/$testnr/threads/$i/messages/$j]}"

                n=$((j + 1))
                break
            done
        fi
        test_yaml_expr "/tests/$testnr/threads/$i/messages/$n/level" = warning
        test_yaml_regexp "/tests/$testnr/threads/$i/messages/$n/text" \
            "W> Callback in thread ${yamldump[/tests/$testnr/threads/$i/thread]}.*"
    done
}

@test "selftest_fail" {
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_fail
    fail_common
}

@test "selftest_fail_with_cb" {
    declare -A yamldump
    sandstone_selftest -e selftest_fail_with_cb
    fail_common
    fail_callback_common notrigger
}

@test "selftest_fail --retest-on-failure=3" {
    # with --total-retest-on-failure=5, we should see:
    # 1x selftest_fail, retry = false
    # 3x selftest_fail, retry = true
    # 1x selftest_fail, retry = false
    # 2x selftest_fail, retry = true
    # for a total of 7 runs

    declare -A yamldump
    sandstone_selftest -vvv -e selftest_fail -e selftest_fail --retest-on-failure=3 --total-retest-on-failure=5
    fail_common

    # confirm it retested - first selftest_fail
    for ((i = 1; i <= 3; ++i)); do
        # same test
        test_yaml_regexp "/tests/$i/test" selftest_fail
        # with the same RNG seed
        extract_from_yaml "/tests/$i/state/seed"
        [[ "$value" = "${yamldump[/tests/0/fail/seed]}" ]]
        # reporting correctly
        test_yaml_regexp "/tests/$i/state/retry" True
        test_yaml_numeric "/tests/$i/state/iteration" "value == $i"
    done
    grep -e '# Test failed 4 out of 4' $outputfile

    # confirm it retested - second selftest_fail
    for ((i = 5; i <= 6; ++i)); do
        # same test
        test_yaml_regexp "/tests/$i/test" selftest_fail
        # with the same RNG seed
        extract_from_yaml "/tests/$i/state/seed"
        [[ "$value" = "${yamldump[/tests/4/fail/seed]}" ]]
        # reporting correctly
        test_yaml_regexp "/tests/$i/state/retry" True
        test_yaml_numeric "/tests/$i/state/iteration" "value == $i - 4"
    done
    grep -e '# Test failed 3 out of 3' $outputfile
}

function selftest_logerror_common() {
    sandstone_selftest -e $1
    pattern=$2
    set -e
    fail_common
    test_yaml_numeric "/tests/0/threads@len" "value >= $MAX_PROC"
    for ((i = 0; i < ${yamldump[/tests/0/threads@len]}; ++i)); do
        local cpu=${yamldump[/tests/0/threads/$i/thread]}
        [[ "$cpu" = [0-9]* ]] || continue   # skip main thread
        test_yaml_regexp "/tests/0/threads/$i/messages/0/level" error
        test_yaml_regexp "/tests/0/threads/$i/messages/0/text" 'E> '"${pattern/@CPU@/$cpu}"
        if [[ "$1" = "selftest_logerror"* ]]; then
            # Check that the second log_error() was printed and was the last thing
            local msgcount=${yamldump[/tests/0/threads/$i/messages@len]}
            test_yaml_expr "/tests/0/threads/$i/messages/$((msgcount - 1))/text" = "E> This is an another error message"
        fi
    done
}

@test "selftest_logerror" {
    declare -A yamldump
    selftest_logerror_common selftest_logerror "This is an error.*CPU @CPU@"
}

@test "selftest_logerror_with_cb" {
    declare -A yamldump
    selftest_logerror_common selftest_logerror_with_cb "This is an error.*CPU @CPU@"
    fail_callback_common
}

@test "selftest_logerror_lots" {
    declare -A yamldump
    export SELFTEST_LOGERROR_LOTS_COUNT=4
    sandstone_selftest --max-messages=4 -e selftest_logerror_lots
    fail_common

    # ensure that we see 4 error messages in each thread, in spite of --max-messages
    for ((i = 0; i < MAX_PROC; ++i)); do
        local cpu=${yamldump[/tests/0/threads/$i/thread]}
        [[ "$cpu" = [0-9]* ]] || continue   # skip main thread

        # below the limit: both info and error
        test_yaml_regexp "/tests/0/threads/$i/messages/0/level" info
        test_yaml_regexp "/tests/0/threads/$i/messages/0/text" ".*info message #0"
        test_yaml_regexp "/tests/0/threads/$i/messages/1/level" error
        test_yaml_regexp "/tests/0/threads/$i/messages/1/text" ".*error message #0"
        test_yaml_regexp "/tests/0/threads/$i/messages/2/level" info
        test_yaml_regexp "/tests/0/threads/$i/messages/2/text" ".*info message #1"
        test_yaml_regexp "/tests/0/threads/$i/messages/3/level" error
        test_yaml_regexp "/tests/0/threads/$i/messages/3/text" ".*error message #1"

        # above the limit: only errors
        test_yaml_regexp "/tests/0/threads/$i/messages/4/level" error
        test_yaml_regexp "/tests/0/threads/$i/messages/4/text" ".*error message #2"
        test_yaml_regexp "/tests/0/threads/$i/messages/5/level" error
        test_yaml_regexp "/tests/0/threads/$i/messages/5/text" ".*error message #3"
    done
}

@test "selftest_reportfail" {
    declare -A yamldump
    selftest_logerror_common selftest_reportfail 'Failed at .*selftest\.cpp:[0-9]+'
}
@test "selftest_reportfailmsg" {
    declare -A yamldump
    selftest_logerror_common selftest_reportfailmsg 'Failed at .*selftest\.cpp:[0-9]+: Failure message from thread @CPU@'
}

@test "selftest_reportfail_with_cb" {
    declare -A yamldump
    selftest_logerror_common selftest_reportfail_with_cb 'Failed at .*selftest\.cpp:[0-9]+'
    fail_callback_common
}
@test "selftest_reportfailmsg_with_cb" {
    declare -A yamldump
    selftest_logerror_common selftest_reportfailmsg_with_cb 'Failed at .*selftest\.cpp:[0-9]+: Failure message from thread @CPU@'
    fail_callback_common
}

function selftest_cxxthrow_common() {
    if $is_asan; then
        skip "Crashing tests skipped with ASAN"
    fi
    sandstone_selftest --on-crash=kill -e "$BATS_TEST_DESCRIPTION"
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/result" "crash"
    local seenmessage=false
    for ((i = 0; i < ${yamldump[/tests/0/threads@len]}; ++i)); do
        local cpu=${yamldump[/tests/0/threads/$i/thread]}
        [[ "$cpu" = [0-9]* ]] || continue   # skip main thread
        # All threads attempt to throw, but not all of them may have done so
        if [[ -n "${yamldump[/tests/0/threads/$i/messages@len]}" ]]; then
            test_yaml_regexp "/tests/0/threads/$i/messages/0/level" error
            test_yaml_regexp "/tests/0/threads/$i/messages/0/text" 'E> Caught C\+\+ exception of type.*'
            seenmessage=true
        fi
    done
    $seenmessage
}
@test "selftest_cxxthrow" {
    declare -A yamldump
    selftest_cxxthrow_common
}
@test "selftest_cxxthrow_with_cb" {
    declare -A yamldump
    # Because this is a crash, we could race between one thread doing abort() and
    # another running the callbacks. Therefore, we run just one.
    MAX_PROC=1
    selftest_cxxthrow_common
    fail_callback_common
}

@test "selftest_memcmp_c" {
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_memcmp_c
    set -e
    fail_common
    test_yaml_regexp "/tests/0/threads/0/thread" '^main$'
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" '^I> C worker memcmp cleanup after join$'
    [[ "$output" != *"C worker unexpectedly continued after memcmp_or_fail"* ]]
    for ((i = 1; i <= MAX_PROC; ++i)); do
        local found=0
        for ((j = 0; !found && j < ${yamldump[/tests/0/threads/$i/messages@len]}; ++j)); do
            [[ "${yamldump[/tests/0/threads/$i/messages/$j/level]}" = error ]] || continue
            found=1
            local path="/tests/0/threads/$i/messages/$j/data-miscompare"
            test_yaml_regexp "$path/type" '^uint32_t$'
            test_yaml_regexp "$path/description" '^C worker stack-local mismatch$'
            test_yaml_regexp "$path/actual" '^0x11111111( \(286331153\))?$'
            test_yaml_regexp "$path/expected" '^0x22222222( \(572662306\))?$'
        done
        ((found))
    done
}

@test "selftest_datacompare" {  # also "_with_cb" version
    declare -A yamldump
    local dataregexp='0x[0-9a-f]+( \(([-0-9]+|[-+0-9a-fpx.]+)\))?'
    local testlist=($($SANDSTONE --selftests --list-tests | sed -n '/^selftest_datacomparefail_/{s/\r$//;p;}'))
    ((${#testlist[@]} > 0))      # ensure we've found at least one
    for test in ${testlist[@]}; do
        printf '# %s\n' "$test" >&3     # print as progress report

        type=${test#selftest_datacomparefail_}
        type=${type%_with_cb}   # if any
        case "$type" in
            Float16)            type=_Float16;;
            BFloat16)           type=_BFloat16;;
            long_double)        type='(_Float64x|_Float128|double)';;
        esac
        local description="data of type '$type'.*"
        case "$type" in
            uint8_t)            description='';;
        esac

        sandstone_selftest -vvv -e $test
        set -e
        fail_common
        [[ "$test" != *_with_cb ]] || fail_callback_common
        for ((i = 1; i <= MAX_PROC; ++i)); do
            # there may be debug messages ahead of our error
            local found=0
            for ((j = 0; !found && j < ${yamldump[/tests/0/threads/$i/messages@len]}; ++j)); do
                [[ "${yamldump[/tests/0/threads/$i/messages/$j/level]}" = error ]] || continue
                found=1
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/level" error
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/type" $type
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/offset" '\[.*\]'
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/address" '(0x)?[0-9a-f]+'
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/description" "$description"
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/expected" "$dataregexp"
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/mask" '0x[0-9a-f]+'
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/actual data" '[0-9a-f ]+'
                test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/expected data" '[0-9a-f ]+'
                test_yaml_regexp "/tests/0/threads/$i/messages/0/data-miscompare/description" "$description"
                if [[ -n "$description" ]]; then
                    test_yaml_expr "/tests/0/threads/$i/messages/0/data-miscompare/details/rare" = False
                    test_yaml_numeric "/tests/0/threads/$i/messages/0/data-miscompare/details/count" 'value == 16'
                fi
            done
            ((found))
        done
    done
}

@test "selftest_long_double_mismatch" {
    declare -A yamldump
    local test
    for test in selftest_long_double_mismatch selftest_long_double_pattern_mismatch; do
        sandstone_selftest -vvv -e "$test"
        set -e
        fail_common
        for ((i = 1; i <= MAX_PROC; ++i)); do
            local found=0
            for ((j = 0; !found && j < ${yamldump[/tests/0/threads/$i/messages@len]}; ++j)); do
                [[ "${yamldump[/tests/0/threads/$i/messages/$j/level]}" = error ]] || continue
                found=1
                local path="/tests/0/threads/$i/messages/$j/data-miscompare"
                test_yaml_regexp "$path/description" '^element 2$'
                test_yaml_regexp "$path/offset" '\[.*\]'
                [[ "${yamldump[$path/actual]}" != "${yamldump[$path/expected]}" ]]
                test_yaml_regexp "$path/mask" '0x[0-9a-f]*[1-9a-f][0-9a-f]*'
            done
            ((found))
        done
    done
}

function selftest_datacompare_nodifference_common() {
    sandstone_selftest "$@"
    fail_common
    for ((i = 1; i <= MAX_PROC; ++i)); do
        # there may be debug messages ahead of our error
        local found=0
        for ((j = 0; !found && j < ${yamldump[/tests/0/threads/$i/messages@len]}; ++j)); do
            [[ "${yamldump[/tests/0/threads/$i/messages/$j/level]}" = error ]] || continue
            found=1
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/level" error
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/type" 'uint8_t'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/offset" None
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/address" '(0x)?[0-9a-f]+'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/actual" None
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/expected" None
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/mask" None
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/remark" '.+'
        done
        ((found))
    done
}

@test "selftest_datacompare_nodifference" {
    declare -A yamldump
    selftest_datacompare_nodifference_common -vvv -e selftest_datacompare_nodifference
}
@test "selftest_datacompare_nodifference_with_cb" {
    declare -A yamldump
    selftest_datacompare_nodifference_common -vvv -e selftest_datacompare_nodifference_with_cb
    fail_callback_common
}

@test "selftest_datacompare_pattern_nodifference" {
    declare -A yamldump
    # Should pass unless the implementation of memcmp_pattern_or_fail gets broken
    sandstone_selftest -vvv -e selftest_datacompare_pattern_nodifference
}
@test "selftest_datacompare_pattern_fail" {
    declare -A yamldump
    local dataregexp='0x[0-9a-f]+( \(([-0-9]+|[-+0-9a-fpx.]+)\))?'

    sandstone_selftest -vvv -e "selftest_datacompare_pattern_fail"
    set -e
    fail_common
    [[ "$test" != *_with_cb ]] || fail_callback_common
    for ((i = 1; i <= MAX_PROC; ++i)); do
        # there may be debug messages ahead of our error
        local found=0
        for ((j = 0; !found && j < ${yamldump[/tests/0/threads/$i/messages@len]}; ++j)); do
            [[ "${yamldump[/tests/0/threads/$i/messages/$j/level]}" = error ]] || continue
            found=1
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/level" error
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/offset" '\[.*\]'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/address" '(0x)?[0-9a-f]+'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/description" "$description"
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/expected" "$dataregexp"
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/mask" '0x[0-9a-f]+'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/actual data" '[0-9a-f ]+'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/expected data" '[0-9a-f ]+'
            test_yaml_regexp "/tests/0/threads/$i/messages/0/data-miscompare/description" "$description"
            if [[ -n "$description" ]]; then
                test_yaml_expr "/tests/0/threads/$i/messages/0/data-miscompare/details/rare" = False
                test_yaml_numeric "/tests/0/threads/$i/messages/0/data-miscompare/details/count" 'value == 16'
            fi
        done
        ((found))
    done
}

# Container memcmp_or_fail overload. Size mismatch goes through report_fail_msg
# (generic failure message, emitted from sandstone.h where the container overload
# lives); content mismatch goes through SandstoneMemcmpOrFail::report() tagged
# with the element's own DataType (uint32_t here, ContiguousComparable requires
# a ValidDataType element so this tag always exists -- no byte-reinterpretation
# fallback); the nodifference case must pass.

@test "selftest_container_comparefail_size_mismatch" {
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_container_comparefail_size_mismatch
    set -e
    fail_common
    for ((i = 1; i <= MAX_PROC; ++i)); do
        [[ "${yamldump[/tests/0/threads/$i/thread]}" = [0-9]* ]] || continue
        local found=0
        for ((j = 0; !found && j < ${yamldump[/tests/0/threads/$i/messages@len]}; ++j)); do
            [[ "${yamldump[/tests/0/threads/$i/messages/$j/level]}" = error ]] || continue
            found=1
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/level" error
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/text" 'E> Failed at .*:[0-9]+: container size mismatch: [0-9]+ vs [0-9]+'
        done
        ((found))
    done
}

@test "selftest_container_comparefail_content_mismatch" {
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_container_comparefail_content_mismatch
    set -e
    fail_common
    for ((i = 1; i <= MAX_PROC; ++i)); do
        [[ "${yamldump[/tests/0/threads/$i/thread]}" = [0-9]* ]] || continue
        local found=0
        for ((j = 0; !found && j < ${yamldump[/tests/0/threads/$i/messages@len]}; ++j)); do
            [[ "${yamldump[/tests/0/threads/$i/messages/$j/level]}" = error ]] || continue
            found=1
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/level" error
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/type" 'uint32_t'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/offset" '\[.*\]'
            test_yaml_regexp "/tests/0/threads/$i/messages/$j/data-miscompare/address" '(0x)?[0-9a-f]+'
        done
        ((found))
    done
}

@test "selftest_container_compare_nodifference" {
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_container_compare_nodifference
}

selftest_freeze_msgs_common() {
    for ((i = 1; i <= MAX_PROC; ++i)); do
        test_yaml_regexp "/tests/0/threads/$i/state" failed
        test_yaml_numeric "/tests/0/threads/$i/context/device" "value == $i - 1"
        test_yaml_numeric "/tests/0/threads/$i/context/timeout" 'value != 0'
        n=$((-1 + yamldump[/tests/0/threads/$i/messages@len]))
        test_yaml_regexp "/tests/0/threads/$i/messages/$n/text" '.*Thread is stuck'
    done
}

selftest_freeze_common() {
    [[ "$status" -eq 2 ]]
    test_yaml_regexp "/exit" invalid
    test_yaml_regexp "/tests/0/result" 'timed out'
    test_yaml_numeric "/tests/0/test-runtime" 'value >= 500'
    test_yaml_numeric "/tests/0/threads/0/runtime" 'value >= 500'
    if ! $is_windows; then
        test_yaml_regexp "/tests/0/threads/0/resource-usage" '\{.*\}'
    fi
    selftest_freeze_msgs_common
}

@test "selftest_freeze" {
    declare -A yamldump
    sandstone_selftest -vvv --on-crash=kill --on-hang=kill -e selftest_freeze --timeout=1s
    selftest_freeze_common
}

@test "ps on selftest_freeze" {
    local psver=`LC_ALL=C.UTF-8 ps --version`
    if [[ "$psver" != *procps* ]]; then
        skip "Test requires procps (Linux)"
    fi

    local newline=$'\n'
    declare -A yamldump
    sandstone_selftest -vvv --on-crash=kill --on-hang=ps -e selftest_freeze --timeout=500
    selftest_freeze_common
    test_yaml_regexp "/tests/0/threads/0/messages/0/level" 'info'
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" ".*\bPID\b.*\bCOMMAND\b.*${newline}.*\bcontrol\b.*"
}

@test "selftest_freeze_exit_on_termination" {
    if $is_windows; then
        skip "Unix-only test"
    fi
    declare -A yamldump
    sandstone_selftest -vvv --on-crash=kill --on-hang=kill -e selftest_freeze_exit_on_termination --timeout=500
    selftest_freeze_common
}

@test "selftest_freeze_ignore_termination" {
    if $is_windows; then
        skip "Unix-only test"
    fi
    declare -A yamldump
    sandstone_selftest -vvv --on-crash=kill --on-hang=kill -e selftest_freeze_ignore_termination --timeout=500
    selftest_freeze_common
}

@test "selftest_freeze_fork" {
    if $is_windows; then
        skip "Unix-only test"
    fi
    declare -A yamldump
    sandstone_selftest -vvv --on-crash=kill --on-hang=kill -e selftest_freeze_fork --timeout=1s
    [[ "$status" -eq 2 ]]
    test_yaml_regexp "/exit" invalid
    test_yaml_regexp "/tests/0/result" 'timed out'
    test_yaml_numeric "/tests/0/test-runtime" 'value >= 1000'
    test_yaml_numeric "/tests/0/threads/0/runtime" 'value >= 1000'
    if ! $is_windows; then
        test_yaml_regexp "/tests/0/threads/0/resource-usage" '\{.*\}'
    fi
    for ((i = 1; i <= MAX_PROC; ++i)); do
        test_yaml_regexp "/tests/0/threads/$i/state" failed
        n=$((-1 + yamldump[/tests/0/threads/$i/messages@len]))
        test_yaml_regexp "/tests/0/threads/$i/messages/$n/text" '.*Thread is stuck'

        # check that this child PID is *not* running
        local msg=/tests/0/threads/$i/messages/0/text
        test_yaml_regexp "$msg" '.*Child pid:.*'
        local pid=${yamldump[$msg]#I> Child pid: }
        if status=`ps ho s $pid`; then
            # PID still exists, but it might be a Zombie if we have no init at PID 1
            ps j "$pid"
            [[ $status = "Z" ]]
        fi
    done
}

@test "selftest_freeze --ignore-timeout" {
    declare -A yamldump
    sandstone_selftest -vvv --on-crash=kill --on-hang=kill -e selftest_freeze --timeout=500 --ignore-timeout
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" 'timed out'
    selftest_freeze_msgs_common
}

selftest_crash_common() {
    if $is_asan; then
        skip "Crashing tests skipped with ASAN"
    fi
    if ! declare -p yamldump >/dev/null 2>/dev/null; then
        declare -A yamldump
    fi

    local test=$1
    local code=$2
    if $is_windows; then
        code=$3
        reason=$4
    elif [[ "$code" != "" ]]; then
        # transform symbolic name to code
        reason=`python3 -c "from signal import *; print(strsignal($code)); exit($code)"` || code=$?
    fi
    if [[ "$code" == "" ]]; then
        skip "Test skipped on this platform"
    fi

    sandstone_selftest --on-crash=kill -vvv -e $test
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/result" "crash"
    test_yaml_regexp "/tests/0/result-details/crashed" True
    test_yaml_regexp "/tests/0/result-details/core-dump" '(True|False)'
    test_yaml_numeric "/tests/0/result-details/code" 'value > 0 && value == '$code
    test_yaml_regexp "/tests/0/result-details/reason" "$reason"
}

@test "selftest_abortinit" {
    # 0xC0000602 is STATUS_FAIL_FAST_EXCEPTION
    # 0xC0000409 is STATUS_STACK_BUFFER_OVERRUN, which is not a buffer overrun
    # - see https://devblogs.microsoft.com/oldnewthing/20190108-00/?p=100655
    #       https://devblogs.microsoft.com/oldnewthing/20080404-00/?p=22863
    selftest_crash_common selftest_abortinit SIGABRT '0xC0000602 || value == 0xC0000409' \
                          "Aborted|Program self-triggered abnormal termination"
}

@test "selftest_abort" {
    selftest_crash_common selftest_abort SIGABRT '0xC0000602 || value == 0xC0000409' \
                          "Aborted|Program self-triggered abnormal termination"
}

@test "selftest_sigill" {
    selftest_crash_common selftest_sigill SIGILL 0xC000001D "Illegal instruction"
}

@test "selftest_sigfpe" {
    if [[ "`uname -m`" != x86_64 ]]; then
        skip "Divisions by zero sometimes succeed outside of x86-64"
    fi
    selftest_crash_common selftest_sigfpe SIGFPE 0xC0000094 'Integer division by zero'
}

@test "selftest_sigbus" {
    selftest_crash_common selftest_sigbus SIGBUS
}

@test "selftest_sigsegv_init" {
    selftest_crash_common selftest_sigsegv SIGSEGV 0xC0000005 'Access violation'
}

@test "selftest_sigsegv" {
    selftest_crash_common selftest_sigsegv SIGSEGV 0xC0000005 'Access violation'
}

@test "selftest_sigsegv_cleanup" {
    selftest_crash_common selftest_sigsegv SIGSEGV 0xC0000005 'Access violation'
}

@test "selftest_sigsegv_instruction" {
    if [[ "`uname -m`" != x86_64 ]]; then
        skip "On some architectures, this causes signals other than SIGSEGV"
    fi
    selftest_crash_common selftest_sigsegv_instruction SIGSEGV 0xC0000005 'Access violation'
}

@test "selftest_sigtrap_int3" {
    selftest_crash_common selftest_sigtrap_int3 SIGTRAP 0x80000003 'Breakpoint'
}

@test "selftest_fastfail" {
    if ! $is_windows; then
        skip "Windows-only test"
    fi

    selftest_crash_common selftest_fastfail ''  0xC0000409 "Program self-triggered abnormal termination"
}

@test "selftest_sigkill" {
    if $is_windows; then
        skip "Unix-only test"
    fi
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_sigkill
    [[ "$status" -eq 2 ]]
    test_yaml_regexp "/exit" invalid    # interpreted as OOM killer
    test_yaml_regexp "/tests/0/result-details/crashed" True
    test_yaml_regexp "/tests/0/result-details/core-dump" '(True|False)'
    test_yaml_numeric "/tests/0/result-details/code" 'value > 0 && value == 9'
    test_yaml_regexp "/tests/0/result-details/reason" Killed
}

@test "selftest_sigkill --ignore-os-error" {
    if $is_windows; then
        skip "Unix-only test"
    fi
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_sigkill --ignore-os-error
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result-details/crashed" True
    test_yaml_regexp "/tests/0/result-details/reason" Killed
}

@test "selftest_sigtrap_int3 --ignore-mce-error" {
    if ! $is_debug; then
        skip "Debug-only test"
    fi
    if $is_windows; then
        skip "Unix-only test"
    fi
    declare -A yamldump
    sandstone_selftest -vvv -e selftest_sigtrap_int3 --on-crash=context --ignore-mce-error
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" skip
    test_yaml_regexp "/tests/0/skip-category" IgnoredMceCategory
    test_yaml_regexp "/tests/0/skip-reason" "Debugging SIGTRAP"
    if [[ "$MAX_PROC" -gt 1 ]]; then
        local thread_num=2
    else
        local thread_num=1
    fi
    test_yaml_regexp "/tests/0/threads/$thread_num/messages/0/text" "W> MCE was delivered to or is related to this thread"
}

@test "selftest_malloc_fail" {
    declare -A yamldump
    selftest_crash_common selftest_malloc_fail SIGABRT 0xC0000017 "Out of memory condition"
    test_yaml_regexp "/tests/0/stderr messages" 'Out of memory condition'
}

@test "crash context" {
    declare -A yamldump
    selftest_crash_context_common -n1 -e selftest_sigsegv --on-crash=context
    test_yaml_regexp "/tests/0/threads/0/thread" 'main'
    test_yaml_regexp "/tests/0/threads/1/thread" '[0-9]+'       # not 'main'

    # Ensure we can use this option even if gdb isn't found
    # (can't use run_sandstone_yaml here because we empty $PATH)
    if ! $is_windows; then
        local marker="Registers:"
        if [[ "$SANDSTONE_DEVICE_TYPE" = "GPU" ]]; then
            marker="gpu_runtime_state:"
        fi

        run env PATH=/ $SANDSTONE -Y --selftests -e selftest_sigsegv --retest-on-failure=0 --on-crash=context -o -
        [[ $status -eq 1 ]]     # instead of 64 (EX_USAGE)
        [[ "$output" = *"level: info"*"$marker"* ]]
        ! [[ "$output" = *Backtrace:* ]]

        # And that we get a context even without the option
        local opts=($SANDSTONE)         # split on space
        opts=(${opts/--on-crash=*})     # remove --on-crash
        SANDSTONE="${opts[@]}"          # rejoin with spaces
        run env PATH=/ $SANDSTONE -Y --selftests -e selftest_sigsegv --retest-on-failure=0 -o -
        [[ "$output" = *"level: info"*"$marker"* ]]
        ! [[ "$output" = *Backtrace:* ]]
    fi
}

crash_code_dump_common() {
    local testname=$1 signame=$2
    if ! $is_windows; then
        check_gdb_usable
    fi
    sandstone_selftest -n1 -e $testname --on-crash=context
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
    test_yaml_regexp "/tests/0/result" crash
    if $is_windows; then
        test_yaml_regexp "/tests/0/threads/1/messages/0/text" \
            ".*Received exception 0x[0-9a-f]+ \(.*\), RIP = 0x.*"
    else
        local signum=`kill -l $signame`
        test_yaml_regexp "/tests/0/threads/1/messages/0/text" \
            ".*Received signal $signum \(.*\) code=[0-9]+.* RIP = 0x.*"
    fi
    test_yaml_regexp "/tests/0/threads/1/messages/2/text" \
        "Code around RIP \(0x[0-9a-f]+\):"
}

@test "crash code dump (sigill near unreadable)" {
    declare -A yamldump
    crash_code_dump_common selftest_sigill_near_unreadable ILL
    # RIP row: some readable hex bytes followed by ??
    test_yaml_regexp "/tests/0/threads/1/messages/2/text" \
        " +0x[0-9a-f]+: ([0-9a-f]{2} )+(\?\? )+\?\?"
}

@test "crash code dump (sigsegv readable-unreadable)" {
    declare -A yamldump
    crash_code_dump_common selftest_sigsegv_readable_unreadable SEGV
    # First row: some readable bytes then ??
    test_yaml_regexp "/tests/0/threads/1/messages/2/text" \
        " +0x[0-9a-f]+: ([0-9a-f]{2} )+(\?\? )+\?\?"
    # RIP row: entirely ??
    test_yaml_regexp "/tests/0/threads/1/messages/2/text" \
        " +0x[0-9a-f]+: (\?\? )+\?\?"
}

@test "crash code dump (sigsegv unreadable-readable)" {
    declare -A yamldump
    crash_code_dump_common selftest_sigsegv_unreadable_readable SEGV
    # Row 0: entirely ?? (RIP page unmapped)
    test_yaml_regexp "/tests/0/threads/1/messages/2/text" \
        " +0x[0-9a-f]+: (\?\? )+\?\?"
    # Row 1: some ?? followed by readable bytes
    test_yaml_regexp "/tests/0/threads/1/messages/2/text" \
        " +0x[0-9a-f]+: (\?\? )+([0-9a-f]{2} )+[0-9a-f]{2}"
}

@test "crash backtrace" {
    check_gdb_usable
    declare -A yamldump
    selftest_crash_context_common -n1 --timeout=5m -e selftest_sigsegv --on-crash=backtrace

    test_yaml_regexp "/tests/0/threads/0/messages/0/level" "info"
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" "Backtrace:.*"
    test_yaml_regexp "/tests/0/threads/1/messages/1/level" "warning"

    # The crashing instruction varies with the target architecture
    case `uname -m` in
        x86_64)
            test_yaml_regexp "/tests/0/threads/1/messages/1/text" ".*\bmov\b.*"
            ;;
        aarch64)
            test_yaml_regexp "/tests/0/threads/1/messages/1/text" ".*\bldr\b.*"
            ;;
    esac
}

@test "selftest_oserror" {
    declare -A yamldump
    sandstone_selftest --on-crash=kill -vvv -e selftest_oserror
    [[ "$status" -eq 2 ]]
    test_yaml_regexp "/exit" invalid
    test_yaml_regexp "/tests/0/result" "operating system error"
    test_yaml_regexp "/tests/0/result-details/crashed" False
    test_yaml_regexp "/tests/0/result-details/core-dump" False
    test_yaml_numeric "/tests/0/result-details/code" 'value == 78' # EX_CONFIG
    test_yaml_regexp "/tests/0/result-details/reason" "Operating system error: configuration error"
}

@test "num_cpus" {
    declare -A yamldump

    sandstone_selftest -e selftest_skip
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/tests/0/threads/0/messages/0/text" '.*"cpus":\s*'$MAX_PROC'\b.*'
}

selftest_interrupt_common() {
    local timeout=30000
    local signal=$1
    local -i signum=$(kill -l $signal)
    if $is_windows; then
        skip "Unix-only test"
    fi

    # We can't use sandstone_selftest or run_sandstone_yaml here - must run directly
    local yamlfile=`mktempfile output-XXXXXX.yaml`
    $SANDSTONE -Y -o - -n1 --max-test-loop-count=0 --selftests -e selftest_timedpass_fork -t $timeout > $yamlfile &
    local pid=$!

    # let's wait for the test to actually start
    sleep 1

    # now kill it, wait for it to finish, and capture the exit status
    kill -$signal $pid
    local -i exitcode=0
    wait $pid || exitcode=$?

    (echo ---; sed 's/\r$//' $yamlfile ) | \
        tee -a total_log_output.yaml # for bats' logger
    declare -A yamldump
    local structure=$(python3 $BATS_TEST_COMMONDIR/dumpyaml.py < $yamlfile)
    rm -f -- $yamlfile
    eval "yamldump=($structure)"

    # Confirm it was the correct signal
    if (( exitcode != (128 | signum) )); then
        echo >&2 'Incorrect exit code:' $exitcode
        false
    fi

    # Confirm the grandchild died too
    local msg=/tests/0/threads/1/messages/0/text
    test_yaml_regexp "$msg" '.*Child pid:.*'
    pid=${yamldump[$msg]#I> Child pid: }
    if status=`ps ho s $pid`; then
        # PID still exists, but it might be a Zombie if we have no init at PID 1
        ps j "$pid"
        [[ $status = "Z" ]]
    fi

    test_yaml_regexp "/exit" interrupted
    test_yaml_regexp "/tests/0/result" interrupted
    test_yaml_numeric "/tests/0/threads/0/runtime" "value >= 0 && value < $timeout"
    test_yaml_numeric "/tests/0/threads/0/resource-usage/cpuavg" 'value >= 0'
    test_yaml_numeric "/tests/0/test-runtime" "value < $timeout"
    test_yaml_numeric "/tests/0/time-at-end/elapsed" "value < $timeout"
}

@test "interrupt-SIGHUP" {
    selftest_interrupt_common HUP
}
@test "interrupt-SIGINT" {
    selftest_interrupt_common INT
}
@test "interrupt-SIGTERM" {
    selftest_interrupt_common TERM
}

@test "idle injection" {
    declare -A yamldump
    for inject_idle in 0 10 20 30 40 50; do
        sandstone_selftest -e selftest_inject_idle --inject-idle $inject_idle
        [[ "$status" -eq 0 ]]
        test_yaml_regexp "/exit" pass
    done
}

@test "selftest_test_optional" {
    # only selftest_test_optional runs, selftest_test_optional_beta skips
    # the other 2 tests are not selected to run
    declare -A yamldump
    sandstone_selftest -e @test_is_optional
    [[ "$status" -eq 0 ]]

    test_yaml_regexp "/tests/0/test" selftest_test_optional
    test_yaml_regexp "/tests/1/test" selftest_test_optional_beta
    test_yaml_regexp "/tests/1/result" "skip"
    test_yaml_absent "/tests/2/test"
    test_yaml_absent "/tests/3/test"
}

@test "selftest_test_optional_beta" {
    # Tests selftest_test_optional and selftest_test_optional_beta run
    # the other 2 tests are not selected to run
    declare -A yamldump
    sandstone_selftest --beta -e @test_is_optional
    [[ "$status" -eq 0 ]]

    test_yaml_regexp "/tests/0/test" selftest_test_optional
    test_yaml_regexp "/tests/1/test" selftest_test_optional_beta
    test_yaml_absent "/tests/2/test"
    test_yaml_absent "/tests/3/test"
}

@test "selftest_test_optional_include_optional" {
    # Tests selftest_test_optional, selftest_test_optional_include_optional run
    # selftest_test_optional_beta and selftest_test_optional_beta_include_optional skip
    declare -A yamldump
    sandstone_selftest --include-optional -e @test_is_optional
    [[ "$status" -eq 0 ]]

    test_yaml_regexp "/tests/0/test" selftest_test_optional
    test_yaml_regexp "/tests/1/test" selftest_test_optional_beta
    test_yaml_regexp "/tests/1/result" "skip"
    test_yaml_regexp "/tests/2/test" selftest_test_optional_include_optional
    test_yaml_regexp "/tests/3/test" selftest_test_optional_beta_include_optional
    test_yaml_regexp "/tests/3/result" "skip"
}

@test "selftest_test_optional_beta_include_optional" {
    # All tests in the group test_is_optional run
    declare -A yamldump
    sandstone_selftest --beta --include-optional -e @test_is_optional
    [[ "$status" -eq 0 ]]

    test_yaml_regexp "/tests/0/test" selftest_test_optional
    test_yaml_regexp "/tests/1/test" selftest_test_optional_beta
    test_yaml_regexp "/tests/2/test" selftest_test_optional_include_optional
    test_yaml_regexp "/tests/3/test" selftest_test_optional_beta_include_optional
}

thread_ratio_expected_threads() {
    local count=$1
    local ratio=$2
    local threads
    if [[ "$ratio" == -* ]]; then
        threads=$(( count + ratio ))
    else
        threads=$(awk "BEGIN { printf \"%d\", int($count * $ratio) }")
    fi
    (( threads = threads > 0 ? threads : 1 ))
    echo "$threads"
}

visible_device_count() {
    local count
    count=$($SANDSTONE --dump-device-info | grep -c '^[0-9]')
    echo "$count"
}

@test "full-system failure attribution ignores ranges from the preceding sliced test" {
    declare -A yamldump
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "CPU failure mask required"
    $is_debug || skip "Test only works with Debug builds to mock the topology"
    (( $(visible_device_count) >= 4 )) || skip "Need at least 4 logical processors"

    local testlist=$BATS_TEST_TMPDIR/test-list
    printf '%s\n' selftest_pass selftest_fail_run_mainproc > "$testlist"

    # One worker per socket in the sliced test, both on socket 0 in the full-system test.
    SANDSTONE_MOCK_TOPOLOGY='p0c0 p0c1 p1c0 p1c1' \
        sandstone_selftest -n4 -fexec --test-list-file "$testlist" --max-cores-per-slice=2 \
        --thread-ratio=50% --retest-on-failure=1 --total-retest-on-failure=1
    [[ $status -eq 1 ]]
    test_yaml_numeric /test-plans/heuristic@len 'value == 2'
    test_yaml_regexp /tests/0/test selftest_pass
    test_yaml_regexp /tests/0/result pass
    test_yaml_regexp /tests/1/test selftest_fail_run_mainproc
    test_yaml_regexp /tests/1/result fail
    test_yaml_expr /tests/1/fail/cpu-mask = XX:..
    test_yaml_regexp /tests/2/result fail
    test_yaml_expr /tests/2/state/retry = True
    test_yaml_expr /tests/2/fail/cpu-mask = XX:..
}

check_thread_ratio_plans() {
    local ratio=$1
    local logical_id_key=logical
    local start_id_key=starting_cpu
    local device_info_key=cpu-info
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        logical_id_key=logical_cpu
        start_id_key=starting_device
        device_info_key=device-info
    fi

    # fullsocket
    local fs_count=${yamldump[/test-plans/fullsocket/0/count]}
    local expected=$(thread_ratio_expected_threads "$fs_count" "$ratio")
    test_yaml_numeric "/test-plans/fullsocket/0/threads" "value == $expected"

    local next_plan=
    if [[ "$SANDSTONE_DEVICE_TYPE" == "CPU" ]]; then
        next_plan=core_groups
    elif [[ "$SANDSTONE_DEVICE_TYPE" == "GPU" ]]; then
        next_plan=isolate_numa
    fi
    if [[ -n "$next_plan" ]]; then
        local slice_count=${yamldump[/test-plans/$next_plan@len]}
        for ((i = 0; i < slice_count; i++)); do
            local count=${yamldump[/test-plans/$next_plan/$i/count]}
            expected=$(thread_ratio_expected_threads "$count" "$ratio")
            test_yaml_numeric "/test-plans/$next_plan/$i/threads" "value == $expected"
        done
    fi

    # heuristic slices
    slice_count=${yamldump[/test-plans/heuristic@len]}
    for ((i = 0; i < slice_count; i++)); do
        local count=${yamldump[/test-plans/heuristic/$i/count]}
        expected=$(thread_ratio_expected_threads "$count" "$ratio")
        test_yaml_numeric "/test-plans/heuristic/$i/threads" "value == $expected"
    done

    # Verify each test thread is pinned to the expected device's CPU.
    # Thread t within a slice must be on the t-th device's logical CPU.
    # We look up logical CPUs from device-info because they are not necessarily
    # contiguous (e.g. device 1 could be logical CPU 120).
    local thread_idx=$slice_count
    for ((i = 0; i < slice_count; i++)); do
        local start=${yamldump[/test-plans/heuristic/$i/$start_id_key]}
        local threads=${yamldump[/test-plans/heuristic/$i/threads]}

        # Build array of logical CPUs for this slice's devices
        local -a valid_cpus=()
        local count=${yamldump[/test-plans/heuristic/$i/count]}
        for ((d = start; d < start + count; d++)); do
            valid_cpus+=("${yamldump[/$device_info_key/$d/$logical_id_key]}")
        done

        for ((t = 0; t < threads; t++)); do
            local logical=${yamldump[/tests/0/threads/$thread_idx/id/$logical_id_key]}
            if (( logical != valid_cpus[t] )); then
                echo "Thread $thread_idx: expected logical CPU ${valid_cpus[$t]}, got $logical" >&2
                return 1
            fi
            thread_idx=$(( thread_idx + 1 ))
        done
    done
}

@test "thread_ratio delta YAML pass output" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "thread_ratio skipped for non CPU"
    fi
    if [[ $(visible_device_count) -le 1 ]]; then
        skip "thread_ratio delta skipped: requires at least 2 visible devices"
    fi
    declare -A yamldump
    sandstone_selftest -e selftest_pass -vvv --max-cores-per-slice=2 --thread-ratio=-1
    test_yaml_regexp "/exit" pass
    check_thread_ratio_plans -1
}

@test "thread_ratio 70% YAML pass output" {
    if [[ "$SANDSTONE_DEVICE_TYPE" != "CPU" ]]; then
        skip "thread_ratio skipped for non CPU"
    fi
    declare -A yamldump
    sandstone_selftest -e selftest_pass -vvv --max-cores-per-slice=2 --thread-ratio=70%
    test_yaml_regexp "/exit" pass
    check_thread_ratio_plans 0.70
}
