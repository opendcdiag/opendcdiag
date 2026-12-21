#!/usr/bin/bats
# -*- mode: sh -*-
# Copyright 2026 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0
load ../testenv
load helpers

setup_file() {
    [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]] || skip "Tests specific to CPU"
    # is_windows describes the target; the interposer also needs a Linux x86-64 host.
    # shellcheck disable=SC2154
    if "$is_windows" || [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
        skip "Requires Linux x86-64"
    fi
    skip_unless_executing_directly
    [[ -x "$SANDSTONE_BIN" ]]
    type -p file > /dev/null || skip "file not installed"
    local binary_type
    binary_type=$(LC_ALL=C file -bL "$SANDSTONE_BIN")
    [[ $binary_type = *ELF*64-bit*x86-64*'dynamically linked'* ]] ||
        skip "Requires a dynamically linked Linux x86-64 binary"
    # is_asan is set by testenv.
    # shellcheck disable=SC2154
    ! "$is_asan" || skip "The topology probe interposer requires a non-ASan build"
    type -p python3 > /dev/null || skip "python3 not installed"
    type -p cc > /dev/null || skip "C compiler not installed"

    cc -std=c17 -Wall -Wextra -Werror -shared -fPIC -pthread \
        "$BATS_TEST_COMMONDIR/topology_probe_trace.c" -ldl -o "$BATS_FILE_TMPDIR/topology_probe_trace.so"
}

check_topology_probes() {
    # The harness supplies its own arguments and inherits the trace fd into the binary directly.
    run python3 -E "$BATS_TEST_COMMONDIR/check_topology_probes.py" "$SANDSTONE_BIN" \
        "$BATS_FILE_TMPDIR/topology_probe_trace.so" "$BATS_TEST_TMPDIR" "$1"
    if [[ $status = 77 ]]; then
        skip "$output"
    fi
    if [[ $status != 0 ]]; then
        printf '%s\n' "$output"
        return 1
    fi
}

@test "topology probes pin exactly once to one eligible CPU" {
    check_topology_probes single
}

@test "parallel topology probes pin exactly once per CPU in a sparse mask" {
    check_topology_probes multi
}

@test "parallel topology discovery caps the probe count at eight" {
    check_topology_probes capped
}

@test "topology probe creation error joins the probes already started" {
    check_topology_probes create
}

@test "topology probe pinning error joins every started probe" {
    check_topology_probes pin
}

@test "Debug OS-only topology discovery does not launch or pin probes" {
    # is_debug is set by testenv.
    # shellcheck disable=SC2154
    "$is_debug" || skip "Requires a Debug build to select OS-only topology discovery"
    check_topology_probes os-only
}
