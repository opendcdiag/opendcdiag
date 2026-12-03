#!/usr/bin/bats
# -*- mode: sh -*-
# Copyright 2026 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0
load ../testenv
load helpers

setup_file() {
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "Tests specific to CPU"
    [[ $(uname -sm) = 'Linux x86_64' ]] && ! $is_windows || skip "SMI counting requires Linux x86-64"
    $is_debug || skip "Test only works with Debug builds to mock the topology"
    ! $is_asan || skip "The MSR preload fixture is not supported with ASan"
    [[ "$SANDSTONE" = "$SANDSTONE_BIN "* ]] || skip "The MSR fixture requires native execution"
    (( MAX_PROC >= 4 )) || skip "Need at least 4 logical processors to run this test"
    command -v cc >/dev/null || skip "Need a C compiler for the MSR fixture"
    cc -Wall -Wextra -Werror -fPIC -shared "$BATS_TEST_DIRNAME/smi-msr-fixture.c" \
        -o "$BATS_FILE_TMPDIR/smi-msr-fixture.so" -ldl
}

run_smi_count() {
    local fork_mode=$1 dispatches=$2 scenario=${3:-default} cpu_count=4
    local -a selection=(--disable='*')
    if (( dispatches == 2 )); then
        # An explicit entry and the automatic postexec entry run the same test twice.
        selection=(-e smi_count)
    fi

    local -x SANDSTONE_MOCK_TOPOLOGY='p0c0 p0c1 p1c0 p1c1'
    if [[ $scenario == message-cap ]]; then
        (( $(nproc) >= 8 )) || skip "Need at least 8 logical processors to run this test"
        SANDSTONE_MOCK_TOPOLOGY+=' p2c0 p2c1 p3c0 p3c1'
        cpu_count=8
        selection=(--selftests -e selftest_pass --thread-ratio=50%)
    fi
    run_sandstone_yaml -n"$cpu_count" --disable='*' --disable=@postexec >/dev/null
    test_yaml_expr /cpu-info@len -eq "$cpu_count"
    local unchanged_cpu=${yamldump[/cpu-info/$((cpu_count - 1))/logical]}
    local -x SMI_TEST_BASELINE_UNAVAILABLE_CPU SMI_TEST_COMPARISON_UNAVAILABLE_CPU
    case $scenario in
        unavailable) SMI_TEST_BASELINE_UNAVAILABLE_CPU=first ;;
        partial)
            SMI_TEST_BASELINE_UNAVAILABLE_CPU=${yamldump[/cpu-info/1/logical]}
            SMI_TEST_COMPARISON_UNAVAILABLE_CPU=${yamldump[/cpu-info/2/logical]}
            ;;
        unchanged) unchanged_cpu=all ;;
    esac

    LD_PRELOAD="$BATS_FILE_TMPDIR/smi-msr-fixture.so${LD_PRELOAD:+:$LD_PRELOAD}" \
        SMI_TEST_MSR_DIR="$BATS_TEST_TMPDIR" SMI_TEST_UNCHANGED_CPU="$unchanged_cpu" \
        run_sandstone_yaml -n"$cpu_count" -Y2 --timeout=20s --max-cores-per-slice=2 \
        --fork-mode="$fork_mode" "${selection[@]}"
    test_yaml_expr /tests@len -eq "$dispatches"
    if [[ $fork_mode == no ]]; then
        test_yaml_expr /test-plans/heuristic@len -eq 1
    else
        test_yaml_expr /test-plans/heuristic@len -eq "$((cpu_count / 2))"
        test_yaml_expr /test-plans/heuristic/1/starting_cpu -eq 2
    fi
}

check_smi_deltas() {
    local idx=$1 key line text
    shift
    local header='I> Platform issue: SMI count difference detected:'
    local row='^([0-9]+) new SMI detected( on thread [0-9]+)? cpu_number ([0-9]+)$'
    local -a actual=() expected=()
    for key in "${!yamldump[@]}"; do
        [[ $key = /tests/"$idx"/threads/*/messages/*/text ]] || continue
        [[ ${yamldump[$key]} = "$header"* ]] || continue
        # Accept the previous one-message-per-CPU format so the same checks
        # can reproduce the original delta errors against unmodified builds.
        text=${yamldump[$key]#"$header"}
        while IFS= read -r line; do
            [[ -n $line ]] || continue
            if [[ ! $line =~ $row ]]; then
                printf 'Unexpected SMI row: %s\n' "$line"
                return 1
            fi
            actual+=("${BASH_REMATCH[3]}:${BASH_REMATCH[1]}")
        done <<< "${text# }"
    done
    local i cpu
    for i in "$@"; do
        cpu=${yamldump[/cpu-info/$i/logical]}
        expected+=("$cpu:$((cpu + 1))")
    done
    local actual_sorted expected_sorted
    actual_sorted=$(printf '%s\n' "${actual[@]}" | sort)
    expected_sorted=$(printf '%s\n' "${expected[@]}" | sort)
    if [[ $actual_sorted != "$expected_sorted" ]]; then
        printf 'smi_count dispatch %d: expected CPU:delta [%s], got [%s]\n' \
            "$idx" "${expected[*]}" "${actual[*]}"
        return 1
    fi
}

check_smi_dispatches() {
    local fork_mode=$1 dispatches=$2
    declare -A yamldump
    run_smi_count "$fork_mode" "$dispatches"

    local i result=0
    for ((i = 0; i < dispatches; ++i)); do
        test_yaml_expr "/tests/$i/test" = smi_count
        test_yaml_expr "/tests/$i/result" = pass
        check_smi_deltas "$i" 0 1 2 || result=1
    done
    return "$result"
}

@test "smi_count reports run-start CPU deltas across slices and dispatches (fork)" {
    check_smi_dispatches yes 2
}

@test "smi_count reports run-start CPU deltas across slices and dispatches (exec)" {
    check_smi_dispatches exec 2
}

@test "smi_count reports run-start CPU deltas on the first no-fork dispatch" {
    check_smi_dispatches no 1
}

@test "smi_count keeps the run-start baseline across no-fork dispatches" {
    check_smi_dispatches no 2
}

@test "smi_count skips if the first baseline read is unavailable" {
    declare -A yamldump
    run_smi_count exec 1 unavailable

    test_yaml_expr /tests/0/test = smi_count
    test_yaml_expr /tests/0/result = skip
    test_yaml_expr /tests/0/skip-category = Runtime
    test_yaml_expr /tests/0/skip-reason = 'Could not read msr'
    local markers=("$BATS_TEST_TMPDIR"/*.seen)
    [[ ${#markers[@]} -eq 1 ]]
    [[ -f "$BATS_TEST_TMPDIR/msr.${yamldump[/cpu-info/0/logical]}.seen" ]]
}

@test "smi_count omits CPUs without a baseline or comparison sample" {
    declare -A yamldump
    run_smi_count no 1 partial
    test_yaml_expr /tests/0/result = pass
    check_smi_deltas 0 0
}

@test "smi_count passes without reporting when all counts are unchanged" {
    declare -A yamldump
    run_smi_count exec 1 unchanged
    test_yaml_expr /tests/0/result = pass
    test_yaml_absent /tests/0/threads
    test_yaml_absent /tests/0/avg-freq-mhz
}

@test "smi_count reports more than five CPUs with the default message cap and fewer workers" {
    declare -A yamldump
    run_smi_count exec 2 message-cap
    test_yaml_expr /test-plans/heuristic/0/threads -eq 1
    test_yaml_expr /tests/0/test = selftest_pass
    test_yaml_expr /tests/1/test = smi_count
    test_yaml_expr /tests/1/result = pass
    check_smi_deltas 1 0 1 2 3 4 5 6
    test_yaml_expr /tests/1/threads@len -eq 1
    test_yaml_expr /tests/1/threads/0/thread = main
    test_yaml_expr /tests/1/threads/0/messages@len -eq 1
    test_yaml_absent /tests/1/avg-freq-mhz
}
