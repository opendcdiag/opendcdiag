#!/usr/bin/bats
# -*- mode: sh -*-
# Copyright 2026 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0
load ../testenv
load helpers

function setup_file() {
    setup_sandstone
}

# The wrapper mechanism re-execs the child as program_invocation_name, which
# does not include any qemu/wine launcher prefix. Only run wrappers that must
# actually launch the tool when we are executing the binary directly.
function wrapper_skip_unless_direct() {
    if [[ "$SANDSTONE" != "$SANDSTONE_BIN" ]] &&
       [[ "$SANDSTONE" != "$SANDSTONE_BIN "* ]]; then
        skip "Not executing directly (executing '$SANDSTONE')"
    fi
}

@test "--wrapper-executable requires an argument" {
    run $SANDSTONE --wrapper-executable
    [[ $status -eq 64 ]]
    [[ "$output" == *"requires an argument"* ]]
}

@test "--wrapper-script requires an argument" {
    run $SANDSTONE --wrapper-script
    [[ $status -eq 64 ]]
    [[ "$output" == *"requires an argument"* ]]
}

@test "--wrapper-executable + --wrapper-script are incompatible" {
    run $SANDSTONE --selftests -e selftest_pass \
        --wrapper-executable env --wrapper-script 'exec "$0" "$@"'
    [[ $status -eq 64 ]]
    [[ "$output" == *"--wrapper-script is incompatible with other executable wrapper options"* ]]
}

@test "--wrapper-script + --wrapper-executable are incompatible" {
    run $SANDSTONE --selftests -e selftest_pass \
        --wrapper-script 'exec "$0" "$@"' --wrapper-executable env
    [[ $status -eq 64 ]]
    [[ "$output" == *"is incompatible with other executable wrapper options"* ]]
}

@test "--wrapper-script no-op wrapper runs the test" {
    declare -A yamldump
    wrapper_skip_unless_direct

    # A wrapper that just re-execs the tool must not change the result.
    sandstone_selftest -e selftest_pass --wrapper-script 'exec "$0" "$@"'
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
}

@test "--wrapper-executable no-op wrapper runs the test" {
    declare -A yamldump
    wrapper_skip_unless_direct

    # env(1) execs its remaining arguments, i.e. the tool itself.
    sandstone_selftest -e selftest_pass --wrapper-executable env
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
}

@test "executable wrapper forces exec fork-mode" {
    wrapper_skip_unless_direct

    # A wrapper is incompatible with any non-exec fork mode; the tool warns and
    # switches to -fexec instead of failing.
    run $SANDSTONE --selftests -e selftest_pass --quick -f no --wrapper-executable env
    [[ $status -eq 0 ]]
    [[ "$output" == *"--fork-mode=no is incompatible with executable wrappers; using -fexec"* ]]
}

@test "--wrapper-executable accumulates multiple arguments" {
    declare -A yamldump
    wrapper_skip_unless_direct

    # Each --wrapper-executable appends one argument to the wrapper command
    # line: `env FOO=bar <tool> ...`.
    sandstone_selftest -e selftest_pass \
        --wrapper-executable env --wrapper-executable FOO=bar
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/result" pass
}

@test "--wrapper-script is actually invoked" {
    declare -A yamldump
    wrapper_skip_unless_direct

    local marker=$BATS_TEST_TMPDIR/wrapper-script-marker
    rm -f "$marker"

    # Use the --opt=value form with single quotes and spaces in the script: the
    # whole argument must survive as one shell-recoverable token in the header.
    sandstone_selftest -e selftest_pass \
        "--wrapper-script=echo invoked > '$marker'; exec \"\$0\" \"\$@\""
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    # The command-line header must quote the whole --wrapper-script argument
    # (note the opening quote before "--wrapper-script") and escape the embedded
    # single quotes around the marker path as '\'' so the line is recoverable.
    test_yaml_regexp "/command-line" ".*'--wrapper-script=echo invoked > '\\\\''.*'\\\\''; exec.*"

    # The wrapper must have run before exec'ing the tool.
    [[ -f "$marker" ]]
    [[ "$(cat "$marker")" == invoked ]]
    rm -f "$marker"
}

@test "--wrapper-executable is actually invoked" {
    declare -A yamldump
    wrapper_skip_unless_direct
    if $is_windows; then
        skip "Shell scripts are not directly executable on Windows"
    fi

    local marker=$BATS_TEST_TMPDIR/wrapper-exec-marker
    local wrapper=$BATS_TEST_TMPDIR/wrapper-exec.sh
    rm -f "$marker"
    cat > "$wrapper" <<EOF
#!/bin/sh
echo invoked > "$marker"
exec "\$@"
EOF
    chmod +x "$wrapper"

    sandstone_selftest -e selftest_pass --wrapper-executable "$wrapper"
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass

    [[ -f "$marker" ]]
    [[ "$(cat "$marker")" == invoked ]]
    rm -f "$marker" "$wrapper"
}

@test "wrapper stderr is captured in stderr messages" {
    declare -A yamldump
    wrapper_skip_unless_direct
    if $is_asan; then
        skip "stderr not captured when compiled with ASan"
    fi

    # Anything the wrapper writes to stderr before exec'ing the tool must be
    # collected into the test's "stderr messages" field.
    sandstone_selftest -e selftest_pass \
        --wrapper-script 'echo WRAP_STDERR_MARKER >&2; exec "$0" "$@"'
    [[ "$status" -eq 0 ]]
    test_yaml_regexp "/exit" pass
    test_yaml_regexp "/tests/0/stderr messages" ".*WRAP_STDERR_MARKER.*"
}

@test "failing executable wrapper is reported" {
    declare -A yamldump
    wrapper_skip_unless_direct
    local false_path=`type -P false`
    if $is_windows && type -p cygpath > /dev/null; then
        # get actual Windows file path
        false_path=`cygpath -a -m "$false_path"`
    fi

    sandstone_selftest -e selftest_pass --wrapper-executable "$false_path" || :
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
}

@test "failing script wrapper is reported" {
    declare -A yamldump
    wrapper_skip_unless_direct

    # A wrapper that cannot be exec'd must make the run invalid, not pass.
    sandstone_selftest -e selftest_pass --wrapper-script "false" || :
    [[ "$status" -eq 1 ]]
    test_yaml_regexp "/exit" fail
}

@test "early wrapper exit does not reuse worker failures from the previous test" {
    declare -A yamldump
    wrapper_skip_unless_direct
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "CPU failure mask required"

    local testlist=$BATS_TEST_TMPDIR/test-list
    printf '%s\n' selftest_fail selftest_pass > "$testlist"

    # The test ID follows -x, the slice number, and the shared memory fd.
    sandstone_selftest -n1 --test-list-file "$testlist" \
        --wrapper-script 'if [ "$4" = selftest_pass ]; then exit 69; fi; exec "$0" "$@"'
    [[ $status -eq 2 ]]
    test_yaml_regexp /tests/0/test selftest_fail
    test_yaml_regexp /tests/0/result fail
    test_yaml_regexp /tests/0/fail/cpu-mask '[._:X1-9a-f]*[X1-9a-f][._:X1-9a-f]*'
    test_yaml_regexp /tests/1/test selftest_pass
    test_yaml_regexp /tests/1/result 'operating system error'
    test_yaml_numeric /tests/1/result-details/code 'value == 69'
    test_yaml_expr /tests/1/fail/cpu-mask = None
    test_yaml_expr /tests/1/fail/time-to-fail = None
}

@test "completed slice failure survives an ignored wrapper OS error" {
    declare -A yamldump
    wrapper_skip_unless_direct
    if $is_windows; then skip "Requires a POSIX exec wrapper"; fi
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "CPU failure mask required"
    $is_debug || skip "Test only works with Debug builds to mock the topology"
    (( $($SANDSTONE --dump-device-info | grep -c '^[0-9]') >= 4 )) || skip "Need at least 4 logical processors"

    export SANDSTONE_MOCK_TOPOLOGY='p0c0 p0c1 p1c0 p1c1'
    local wrapper='if [ "$2" -eq 1 ]; then exit 69; fi; exec "$0" "$@"'
    local -a args=(-n4 -fexec -vvv -e selftest_fail --max-cores-per-slice=2 --max-test-loop-count=1
                   --retest-on-failure=1 --total-retest-on-failure=1)

    sandstone_selftest "${args[@]}" --wrapper-script "$wrapper"
    [[ $status -eq 2 ]]
    test_yaml_regexp /exit invalid
    test_yaml_numeric /test-plans/heuristic@len 'value == 2'
    test_yaml_numeric /tests@len 'value == 1'
    test_yaml_regexp /tests/0/result 'operating system error'
    test_yaml_numeric /tests/0/result-details/code 'value == 69'

    sandstone_selftest "${args[@]}" --wrapper-script "$wrapper" --ignore-os-errors
    [[ $status -eq 1 ]]
    test_yaml_regexp /exit fail
    test_yaml_numeric /tests@len 'value == 2'
    test_yaml_regexp /tests/0/result fail
    test_yaml_regexp /tests/1/result fail
    test_yaml_expr /tests/1/state/retry = True
    test_yaml_expr /tests/0/fail/cpu-mask = XX:..
    test_yaml_expr /tests/1/fail/cpu-mask = XX:..
    [[ $(grep -c 'slice 1 ignored operating system error 69 (service unavailable)' "$outputfile") -eq 2 ]]
    grep -F '# Test failed 2 out of 2 times' "$outputfile"

    run $SANDSTONE --selftests --ignore-mce-errors --disable @postexec -o - --output-format=key-value \
        "${args[@]}" --wrapper-script "$wrapper" --ignore-os-errors
    [[ $status -eq 1 ]]
    [[ $(grep -c 'selftest_fail_pass_count = 0$' <<< "$output") -eq 2 ]]
    [[ $(grep -c 'selftest_fail_fail_percent = 100\.0$' <<< "$output") -eq 2 ]]

    # The sibling slice's test threads pass before its wrapper returns an OS error.
    wrapper='if [ "$2" -eq 1 ]; then "$0" "$1" "$2" "$3" selftest_pass "$5" && exit 69; exit $?; fi; exec "$0" "$@"'
    run $SANDSTONE --selftests --ignore-mce-errors --disable @postexec -o - --output-format=key-value \
        "${args[@]}" --wrapper-script "$wrapper" --ignore-os-errors
    [[ $status -eq 1 ]]
    [[ $(grep -c 'selftest_fail_pass_count = 2$' <<< "$output") -eq 2 ]]
    [[ $(grep -c 'selftest_fail_fail_percent = 50\.0$' <<< "$output") -eq 2 ]]

    # Two passes, one failure, and one test thread that never starts.
    wrapper='if [ "$2" -eq 3 ]; then exit 69; fi; exec "$0" "$@"'
    run $SANDSTONE --selftests --disable @postexec -o - --output-format=key-value \
        -n4 -fexec -vvv -e selftest_fail_socket1 --max-cores-per-slice=1 --retest-on-failure=0 \
        --wrapper-script "$wrapper" --ignore-os-errors
    [[ $status -eq 1 ]]
    [[ "$output" = *'selftest_fail_socket1_pass_count = 2'* ]]
    [[ "$output" = *'selftest_fail_socket1_fail_percent = 33.3'* ]]
    [[ "$output" = *'slice 3 ignored operating system error 69'* ]]

    # A timed-out sibling slice must not implicate the CPUs of unfinished test threads.
    wrapper='if [ "$2" -eq 1 ]; then exec "$0" "$1" "$2" "$3" selftest_logerror_then_freeze "$5"; fi; exec "$0" "$@"'
    sandstone_selftest "${args[@]}" --wrapper-script "$wrapper" --ignore-os-errors --timeout=1000
    [[ $status -eq 1 ]]
    test_yaml_numeric /tests@len 'value == 2'
    local attempt thread path
    for attempt in 0 1; do
        test_yaml_regexp "/tests/$attempt/result" fail
        test_yaml_expr "/tests/$attempt/fail/cpu-mask" = XX:..
        for ((thread = 0; thread < yamldump[/tests/$attempt/threads@len]; ++thread)); do
            path="/tests/$attempt/threads/$thread"
            if [[ "${yamldump[$path/thread]}" = 2 || "${yamldump[$path/thread]}" = 3 ]]; then
                test_yaml_absent "$path/state"
                test_yaml_absent "$path/time-to-fail"
            fi
        done
    done
    [[ $(grep -c 'slice 1 ignored timeout' "$outputfile") -eq 2 ]]
    grep -F 'did not exit, sending signal SIGQUIT' "$outputfile"
    [[ $(grep -c 'E> Error before freezing' "$outputfile") -eq 4 ]]
    grep -F '# Test failed 2 out of 2 times' "$outputfile"
    grep -F '# - Only thread of package 0' "$outputfile"
    ! grep -F '# - Only thread of package 1' "$outputfile"
}
