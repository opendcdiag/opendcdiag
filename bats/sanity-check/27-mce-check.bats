#!/usr/bin/bats
# -*- mode: sh -*-
# Copyright 2026 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0
load ../testenv
load helpers

setup_file() {
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "Tests specific to CPU"
    [[ $(uname -sm) = 'Linux x86_64' ]] || skip "MCE checking requires Linux x86-64"
    $is_debug || skip "Test only works with Debug builds to mock the topology"
    ! $is_asan || skip "The interrupts preload fixture is not supported with ASan"
    [[ "$SANDSTONE" = "$SANDSTONE_BIN "* ]] || skip "The interrupts fixture requires native execution"
    (( MAX_PROC >= 3 )) || skip "Need at least 3 logical processors to run this test"
    command -v cc >/dev/null || skip "Need a C compiler for the interrupts fixture"
    cc -Wall -Wextra -Werror -fPIC -shared "$BATS_TEST_DIRNAME/mce-interrupts-fixture.c" \
        -o "$BATS_FILE_TMPDIR/mce-interrupts-fixture.so" -ldl
}

interrupt_sample() {
    local changed_cpu=$1 cpu delta mce='MCE:' threshold='THR:' thermal='TRM:'
    shift
    for cpu in "$@"; do
        printf ' CPU%d' "$cpu"
        delta=0
        [[ $cpu != "$changed_cpu" ]] || delta=1
        mce+=" $((10 + 2 * delta))"
        threshold+=" $((20 + 5 * delta))"
        thermal+=' 0'
    done
    printf '\n%s Machine check exceptions\n%s Threshold interrupts\n%s Thermal event interrupts\n' \
        "$mce" "$threshold" "$thermal"
}

@test "mce_check reports an increase on the second selected CPU only once" {
    declare -A yamldump
    local VALIDATION=dump
    local -x SANDSTONE_MOCK_TOPOLOGY='p0c0 p0c1 p0c2'
    run_sandstone_yaml -n3 --disable='*' --disable=@postexec >/dev/null
    test_yaml_expr /cpu-info@len -eq 3
    local first_cpu=${yamldump[/cpu-info/0/logical]} changed_cpu=${yamldump[/cpu-info/1/logical]}
    local other_cpu=${yamldump[/cpu-info/2/logical]}
    local -a cpus
    mapfile -t cpus < <(printf '%s\n' "$first_cpu" "$changed_cpu" "$other_cpu" | sort -n)

    # Restore the automatic MCE check so it compares against the explicit check's sample.
    local SANDSTONE=${SANDSTONE// --ignore-mce-errors/}
    local -x MCE_TEST_BASELINE MCE_TEST_CHANGED
    MCE_TEST_BASELINE=$(interrupt_sample -1 "${cpus[@]}")$'\n'
    MCE_TEST_CHANGED=$(interrupt_sample "$changed_cpu" "${cpus[@]}")$'\n'
    LD_PRELOAD="$BATS_FILE_TMPDIR/mce-interrupts-fixture.so${LD_PRELOAD:+:$LD_PRELOAD}" \
        run_sandstone_yaml -Y2 --timeout=20s --retest-on-failure=0 \
        --cpuset="$first_cpu,$changed_cpu" --selftests -e selftest_pass -e mce_check --disable=smi_count

    [[ $status -eq 1 ]]
    test_yaml_expr /exit = fail
    test_yaml_expr /cpu-info@len -eq 2
    test_yaml_expr /cpu-info/1/logical -eq "$changed_cpu"
    test_yaml_expr /tests@len -eq 3
    test_yaml_expr /tests/0/test = selftest_pass
    test_yaml_expr /tests/0/result = pass
    test_yaml_expr /tests/1/test = mce_check
    test_yaml_expr /tests/1/result = fail
    test_yaml_expr /tests/2/test = mce_check
    test_yaml_expr /tests/2/result = pass

    local key thread details=0 summaries=0
    for key in "${!yamldump[@]}"; do
        [[ $key = /tests/*/threads/*/messages/*/text ]] || continue
        thread=${key%/messages/*}
        case ${yamldump[$key]} in
            'E> MCE detected (7 new interrupts)')
                [[ $thread = /tests/1/threads/* ]]
                test_yaml_expr "$thread/thread" -eq 1
                details=$((details + 1))
                ;;
            'E> Platform issue: MCE interrupts detected on 1 CPUs')
                [[ $thread = /tests/1/threads/* ]]
                test_yaml_expr "$thread/thread" = main
                summaries=$((summaries + 1))
                ;;
            *MCE*)
                printf 'Unexpected MCE message at %s: %s\n' "$key" "${yamldump[$key]}"
                return 1
                ;;
        esac
    done
    [[ $details -eq 1 && $summaries -eq 1 ]]
}
