#!/usr/bin/bats
# Copyright 2026 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0
load ../testenv

generation_run() {
    run $SANDSTONE --selftests --disable @postexec -n"$MAX_PROC" -Y -o - -vvv \
        --max-messages=100 --timeout=20s --retest-on-failure=0 "$@"
}

generation_destination() {
    destination=$(mktempfile generation.XXXXXX)
    rm "$destination"
}

generation_lcg1_reference() {
    # Independent Replay fixture constants, without the per-row duration.
    sed -n 's/^selftest_replay:10 /selftest_replay /p' "$BATS_TEST_DIRNAME/replay-fixtures/lcg1-output.list"
}

generation_available() {
    generation_destination
    generation_run -s LCG:1 -e selftest_replay --generate-test-list-file "$destination"
    generation_supported=true
    if [[ "$status" != 0 ]]; then
        [[ "$output" = *"Generation seed/hash activation error"* ]]
        [[ "$output" = *"SSL disabled at build time"* || "$output" = *"OpenSSL runtime"* ]]
        [[ ! -e "$destination" ]]
        generation_supported=false
    else
        [[ $(wc -l < "$destination") -eq 1 ]]
        rm "$destination"
    fi
}

@test "generation finite lifecycle five seeds rows and quick precedence in all process modes" {
    generation_available
    if ! $generation_supported; then return; fi
    local mode order reference= rows
    for mode in -fexec -fno -fyes; do
        if $is_windows && [[ "$mode" = -fyes ]]; then continue; fi
        for order in before after; do
            generation_destination
            local args=(--max-test-loop-count=5 --quick)
            if [[ "$order" = before ]]; then args=(--quick --max-test-loop-count=5); fi
            generation_run "$mode" -s LCG:1 -e selftest_replay --generate-test-list-file "$destination" "${args[@]}"
            [[ "$status" -eq 0 ]]
            [[ $(grep -c 'Replay fixture init seed' <<< "$output") -eq 5 ]]
            [[ $(grep -c 'Replay fixture cleanup retained storage' <<< "$output") -eq 5 ]]
            [[ $(wc -l < "$destination") -eq 5 ]]
            [[ $(cut -d' ' -f2 "$destination" | sort -u | wc -l) -eq 5 ]]
            ! grep -Ev '^selftest_replay seed=LCG:[0-9]+ in=[0-9a-f]{64} out=[0-9a-f]{64}$' "$destination"
            rows=$(<"$destination")
            if [[ -z "$reference" ]]; then reference=$rows; fi
            [[ "$rows" = "$reference" ]]
        done
    done
}

@test "generation default one case and callback-independent owned seed cursor" {
    generation_available
    if ! $generation_supported; then return; fi
    generation_destination
    generation_run -s LCG:1 -e selftest_replay --generate-test-list-file "$destination"
    [[ "$status" -eq 0 ]]
    [[ $(wc -l < "$destination") -eq 1 ]]
    cmp "$destination" <(generation_lcg1_reference)
    local reference
    generation_destination
    generation_run -s LCG:1 -e selftest_replay --max-test-loop-count=5 --generate-test-list-file "$destination"
    [[ "$status" -eq 0 ]]
    reference=$(<"$destination")
    generation_destination
    generation_run -s LCG:1 -e selftest_replay --max-test-loop-count=5 \
        -O selftest_replay.consume=100 --generate-test-list-file "$destination"
    [[ "$status" -eq 0 ]]
    [[ $(<"$destination") = "$reference" ]]
}

@test "generation generate load verify seed-derived computations and altered references" {
    generation_available
    if ! $generation_supported; then return; fi
    generation_destination
    generation_run -s LCG:1 -e selftest_replay --max-test-loop-count=5 --generate-test-list-file "$destination"
    [[ "$status" -eq 0 ]]
    local list=$destination altered=$(mktempfile altered.XXXXXX) field mode
    for mode in -fexec -fno -fyes; do
        if $is_windows && [[ "$mode" = -fyes ]]; then continue; fi
        generation_run "$mode" --test-list-file "$list" --quick
        [[ "$status" -eq 0 ]]
        [[ $(grep -c 'Replay fixture init seed' <<< "$output") -eq 5 ]]
    done
    for field in in out; do
        sed -E "s/$field=./$field=f/" "$list" > "$altered"
        generation_run --test-list-file "$altered" --quick
        [[ "$status" -ne 0 ]]
        if [[ "$field" = in ]]; then
            [[ "$output" = *"Replay input mismatch"* ]]
        else
            [[ "$output" = *"Replay output mismatch"* ]]
        fi
    done
}

@test "generation capture omissions zero-length registrations and mixed worker skip" {
    generation_available
    if ! $generation_supported; then return; fi
    local captures
    for captures in none input output empty; do
        generation_destination
        generation_run -s LCG:1 -e selftest_replay -O "selftest_replay.captures=$captures" \
            --generate-test-list-file "$destination"
        [[ "$status" -eq 0 ]] || { echo "$output"; return 1; }
        [[ "$output" = *"Replay fixture worker started"* ]]
        [[ "$output" = *"Replay fixture cleanup retained storage"* ]]
        if [[ "$captures" = empty ]]; then
            [[ $(wc -l < "$destination") -eq 1 ]]
        else
            [[ -f "$destination" && ! -s "$destination" ]]
            [[ "$output" = *"Generation omitted"* ]]
        fi
    done
    ((MAX_PROC >= 2)) || return 0
    generation_destination
    generation_run -n2 -s LCG:1 -e selftest_replay -O selftest_replay.worker=skip_one \
        --generate-test-list-file "$destination"
    [[ "$status" -eq 0 ]]
    [[ -f "$destination" && ! -s "$destination" ]]
}

@test "generation all workers verification missing maps and cleanup precedence veto artifact" {
    ((MAX_PROC >= 2)) || skip "Requires two workers"
    generation_available
    if ! $generation_supported; then return; fi
    local mode knob
    for mode in -fexec -fno; do
        for knob in bad=1 bad=2 bad=3 missing=1 worker=error worker=negative cleanup=error init=negative cleanup=negative; do
            generation_destination
            generation_run "$mode" -n2 -s LCG:1 -e selftest_replay -O "selftest_replay.$knob" \
                -O selftest_replay.batch=2 -O selftest_replay.bad_worker=1 --ignore-os-errors \
                --generate-test-list-file "$destination"
            [[ "$status" -ne 0 ]]
            [[ ! -e "$destination" ]]
        done
        generation_destination
        generation_run "$mode" -n2 -s LCG:1 -e selftest_replay -O selftest_replay.bad=1 \
            -O selftest_replay.cleanup=skip --generate-test-list-file "$destination"
        [[ "$status" -ne 0 ]]
        [[ ! -e "$destination" ]]
        generation_destination
        generation_run "$mode" -n2 -s LCG:1 -e selftest_replay -O selftest_replay.worker=skip_one \
            -O selftest_replay.cleanup=error --generate-test-list-file "$destination"
        [[ "$status" -ne 0 ]]
        [[ ! -e "$destination" ]]
    done
}

@test "generation later case failure vetoes earlier rows and fixed engines cannot repeat seeds" {
    generation_available
    if ! $generation_supported; then return; fi
    generation_destination
    generation_run -fno -s LCG:1 -e selftest_replay -O selftest_replay.init_first=pass \
        -O selftest_replay.init=error --max-test-loop-count=5 --generate-test-list-file "$destination"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
    local seed
    for seed in LCG:1 Constant:1; do
        generation_destination
        generation_run -s "$seed" -e selftest_replay --random-control=fixed-seed \
            --max-test-loop-count=5 --generate-test-list-file "$destination"
        [[ "$status" -ne 0 ]]
        [[ ! -e "$destination" ]]
        [[ "$output" = *"distinct valid starting seeds"* ]]
    done
}

@test "generation CLI rejects scheduling conflicts repeated destination and existing destinations" {
    generation_destination
    local conflict
    for conflict in '--max-test-loop-count=0' '--test-time=1' '--total-time=1' '--1sec' \
                    '--max-test-count=1' '--max-cores-per-slice=1' '--retest-on-failure=1' \
                    '--total-retest-on-failure=1' '--test-tests'; do
        generation_run -e selftest_replay --generate-test-list-file "$destination" "$conflict"
        [[ "$status" -eq 64 ]]
        [[ ! -e "$destination" ]]
    done
    generation_run -e selftest_replay --generate-test-list-file "$destination" --generate-test-list-file "$destination"
    [[ "$status" -eq 64 ]]
    generation_run -e selftest_replay --generate-test-list-file "$destination" --test-list-file "$destination"
    [[ "$status" -eq 64 ]]
    generation_run -e selftest_replay --generate-test-list-file -
    [[ "$status" -ne 0 ]]
    printf 'untouched\n' > "$destination"
    generation_run -e selftest_replay --generate-test-list-file "$destination"
    [[ "$status" -ne 0 ]]
    [[ $(<"$destination") = untouched ]]
}

@test "generation diagnostic path collision is rejected before truncation" {
    generation_destination
    generation_run -e selftest_replay --generate-test-list-file "$destination" -o "$destination"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
    [[ "$output" = *"diagnostic path collision"* ]]
}

@test "generation diagnostic directory aliases and symlinks cannot claim destination" {
    if $is_windows; then skip "Unix symlink aliases"; fi
    local dir=$(mktemp -d "$BATS_TEST_TMPDIR/generation-alias.XXXXXX")
    ln -s "$dir" "$dir-alias"
    local destination="$dir/reference.list"
    generation_run -e selftest_replay --generate-test-list-file "$destination" -o "$dir-alias/reference.list"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
    ln -s "$destination" "$dir/log-link"
    generation_run -e selftest_replay --generate-test-list-file "$destination" -o "$dir/log-link"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
    rm "$dir/log-link"
    ln -s "$dir/missing" "$destination"
    generation_run -e selftest_replay --generate-test-list-file "$destination"
    [[ "$status" -ne 0 ]]
    [[ -L "$destination" && ! -e "$dir/missing" ]]
}

@test "generation rejects Windows diagnostic and destination aliases" {
    $is_windows || skip "Requires Windows filenames"
    local base="$BATS_TEST_TMPDIR/reference.list" alias
    for alias in "$BATS_TEST_TMPDIR/REFERENCE.LIST" "$base." "$base " "$base:diag"; do
        generation_run -e selftest_replay --generate-test-list-file "$base" -o "$alias"
        [[ "$status" -ne 0 ]]
        [[ ! -e "$base" && ! -e "$alias" ]]
    done
    for alias in "$base." "$base " "$base:diag" "$BATS_TEST_TMPDIR/NUL.list"; do
        generation_run -e selftest_replay --generate-test-list-file "$alias"
        [[ "$status" -ne 0 ]]
        [[ ! -e "$base" ]]
    done
}

@test "generation concurrent destination creator is preserved by no-replace commit" {
    generation_available
    if ! $generation_supported; then return; fi
    local dir=$(mktemp -d "$BATS_TEST_TMPDIR/generation-race.XXXXXX")
    local destination="$dir/reference.list" log="$dir/diagnostics" pid i found=false result
    $SANDSTONE --selftests --disable @postexec -n1 -Y -o "$dir" -s LCG:1 \
        -e selftest_replay -O selftest_replay.init_pause_ms=1000 \
        --generate-test-list-file "$destination" > "$log" 2> "$dir/stderr" &
    pid=$!
    for ((i=0; i<200; ++i)); do
        if compgen -G "$dir/.opendcdiag-generation-*" >/dev/null; then found=true; break; fi
        sleep .01
    done
    printf 'concurrent owner\n' > "$destination"
    if wait "$pid"; then result=0; else result=$?; fi
    $found
    [[ "$result" -eq 74 ]]
    grep -q 'Generation no-replace commit error' "$dir/stderr"
    grep -q 'test: selftest_replay' "$dir/"*.yaml
    [[ $(<"$destination") = 'concurrent owner' ]]
    ! compgen -G "$dir/.opendcdiag-generation-*"
}

@test "generation handled cancellation removes staging and never publishes" {
    if $is_windows; then skip "Unix signal handling"; fi
    generation_available
    if ! $generation_supported; then return; fi
    local dir=$(mktemp -d "$BATS_TEST_TMPDIR/generation-cancel.XXXXXX")
    local destination="$dir/reference.list" pid i found=false result
    $SANDSTONE --selftests --disable @postexec -n1 -Y -o - -fexec -s LCG:1 \
        -e selftest_replay -O selftest_replay.init=freeze --on-hang=kill \
        --generate-test-list-file "$destination" > "$dir/diagnostics" 2>&1 &
    pid=$!
    for ((i=0; i<200; ++i)); do
        if compgen -G "$dir/.opendcdiag-generation-*" >/dev/null; then found=true; break; fi
        sleep .01
    done
    kill -TERM "$pid"
    if wait "$pid"; then result=0; else result=$?; fi
    $found
    [[ "$result" -ne 0 ]]
    [[ ! -e "$destination" ]]
    ! compgen -G "$dir/.opendcdiag-generation-*"
}

@test "generation crash hang and missing completion cannot publish hash-ready candidates" {
    generation_available
    if ! $generation_supported; then return; fi
    local outcome
    for outcome in exit0 exit_skip exit65 freeze; do
        generation_destination
        generation_run -fexec -s LCG:1 -e selftest_replay -O "selftest_replay.worker=$outcome" \
            --timeout=200ms --timeout-kill=200ms --on-hang=kill --generate-test-list-file "$destination"
        [[ "$status" -ne 0 ]]
        [[ ! -e "$destination" ]]
        if [[ "$outcome" = exit0 || "$outcome" = exit_skip ]]; then
            [[ "$output" = *"Generation result transport error"* ]]
        fi
    done
}

@test "generation exec rejects a different valid seed from the wrapper" {
    if $is_windows; then skip "Requires a POSIX exec wrapper"; fi
    generation_available
    if ! $generation_supported; then return; fi
    local dir=$(mktemp -d "$BATS_TEST_TMPDIR/generation-seed.XXXXXX")
    local wrapper='child=$1 slice=$2 range=$3 test=$4
                   shift 5
                   exec "$0" "$child" "$slice" "$range" "$test" LCG:2 "$@"'
    generation_run -fexec -s LCG:1 -e selftest_replay --ignore-os-errors --wrapper-script "$wrapper" \
        --generate-test-list-file "$dir/reference.list"
    [[ "$status" -ne 0 ]]
    [[ "$output" = *"Generation child seed"* && "$output" != *"Replay fixture init seed"* ]]
    [[ ! -e "$dir/reference.list" ]]
    ! compgen -G "$dir/.opendcdiag-generation-*"
}

@test "generation diagnostic write errors veto artifact and staging-open errors are controlled" {
    generation_destination
    generation_run -e selftest_replay --generate-test-list-file "$destination/missing/reference.list"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
    if $is_windows; then return; fi
    generation_available
    if ! $generation_supported; then return; fi
    generation_destination
    generation_run -s LCG:1 -e selftest_replay -o /dev/full --generate-test-list-file "$destination"
    [[ "$status" -eq 74 ]]
    [[ "$output" = *"Generation diagnostic I/O error"* ]]
    [[ ! -e "$destination" ]]
}

@test "generation broken diagnostic pipe removes staging" {
    if $is_windows; then skip "Requires Unix SIGPIPE"; fi
    generation_available
    if ! $generation_supported; then return; fi
    local dir=$(mktemp -d "$BATS_TEST_TMPDIR/generation-pipe.XXXXXX")
    run python3 - "$dir/reference.list" $SANDSTONE <<'PY'
import os
import subprocess
import sys

read_end, write_end = os.pipe()
os.close(read_end)
try:
    result = subprocess.run(sys.argv[2:] + [
        "--selftests", "--disable", "@postexec", "-n1", "-Y", "-o", "-",
        "-s", "LCG:1", "-e", "selftest_replay", "--generate-test-list-file", sys.argv[1],
    ], stdout=write_end, check=False)
finally:
    os.close(write_end)
sys.exit(result.returncode)
PY
    [[ "$status" -eq 74 ]]
    [[ "$output" = *"Generation diagnostic I/O error"* ]]
    [[ ! -e "$dir/reference.list" ]]
    ! compgen -G "$dir/.opendcdiag-generation-*"
}

@test "generation staging and diagnostic I/O fault injection" {
    if $is_windows; then skip "Requires Linux LD_PRELOAD"; fi
    generation_available
    if ! $generation_supported; then return; fi
    command -v cc >/dev/null || skip "Requires a C compiler for I/O fault injection"
    local library="$BATS_TEST_TMPDIR/generation-io.so" fault
    cc -shared -fPIC -x c -o "$library" - -ldl <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>
static int staging = -1;
static int fault(const char *name)
{
    const char *value = getenv("GENERATION_IO_FAULT");
    return value && strcmp(value, name) == 0;
}
int mkostemp(char *name, int flags)
{
    int (*real_open)(char *, int) = dlsym(RTLD_NEXT, "mkostemp");
    if (fault("open")) { errno = EACCES; return -1; }
    return staging = real_open(name, flags);
}
int mkostemp64(char *name, int flags)
{
    int (*real_open)(char *, int) = dlsym(RTLD_NEXT, "mkostemp64");
    if (fault("open")) { errno = EACCES; return -1; }
    return staging = real_open(name, flags);
}
ssize_t write(int fd, const void *data, size_t count)
{
    ssize_t (*real_write)(int, const void *, size_t) = dlsym(RTLD_NEXT, "write");
    if (fd == staging) {
        if (fault("write")) { errno = ENOSPC; return -1; }
        if (fault("short") && count > 1) count = 1;
    }
    const char *message = fault("formatted") ? "resource-usage:" :
                          fault("key-value") ? "_messages_thread_0_cpu = " : NULL;
    if (message && memmem(data, count, message, strlen(message))) {
        errno = ENOSPC;
        return -1;
    }
    return real_write(fd, data, count);
}
ssize_t writev(int fd, const struct iovec *vec, int count)
{
    ssize_t (*real_writev)(int, const struct iovec *, int) = dlsym(RTLD_NEXT, "writev");
    static const char tap_header[] = "  Main thread:";
    if (fault("tap") && count >= 1 && vec[0].iov_len == sizeof(tap_header) - 1 &&
            memcmp(vec[0].iov_base, tap_header, sizeof(tap_header) - 1) == 0) {
        errno = ENOSPC;
        return -1;
    }
    static const char message[] = "Replay fixture worker started";
    if (fault("record") && count >= 2 &&
            memmem(vec[1].iov_base, vec[1].iov_len, message, sizeof(message) - 1)) {
        struct iovec prefix = { vec[0].iov_base, 1 };
        return real_writev(fd, &prefix, 1);
    }
    return real_writev(fd, vec, count);
}
int close(int fd)
{
    int (*real_close)(int) = dlsym(RTLD_NEXT, "close");
    int ours = fd == staging;
    if (ours) staging = -1;
    int log = 0;
    if (fault("log-close") || fault("cancel-log-close")) {
        char path[64], target[4096];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
        ssize_t size = readlink(path, target, sizeof(target) - 1);
        if (size >= 0) {
            target[size] = '\0';
            log = strcmp(target, getenv("GENERATION_LOG_PATH")) == 0;
        }
    }
    int result = real_close(fd);
    if ((ours && fault("cancel-staging-close")) || (log && fault("cancel-log-close")))
        kill(getpid(), SIGTERM);
    if ((ours && fault("close")) || (log && fault("log-close"))) { errno = EIO; return -1; }
    return result;
}
EOF
    local log="$BATS_TEST_TMPDIR/diagnostics.log" format
    for fault in open short write close record formatted log-close key-value tap cancel-log-close cancel-staging-close; do
        generation_destination
        format=yaml
        if [[ "$fault" = key-value || "$fault" = tap ]]; then format=$fault; fi
        LD_PRELOAD="$library" GENERATION_IO_FAULT="$fault" GENERATION_LOG_PATH="$log" \
            generation_run -s LCG:1 -n1 -o "$log" --output-format="$format" \
                -e selftest_replay --generate-test-list-file "$destination"
        if [[ "$fault" = short ]]; then
            [[ "$status" -eq 0 ]]
            cmp "$destination" <(generation_lcg1_reference)
        else
            [[ "$status" -ne 0 ]] || { echo "Fault $fault was not detected: $output"; return 1; }
            [[ ! -e "$destination" ]]
            [[ -z $(compgen -G "${destination%/*}/.opendcdiag-generation-*") ]]
            case "$fault" in
                close)
                    [[ "$status" -eq 74 && "$output" = *"Generation close error"* ]]
                    ;;
                record|formatted|log-close|key-value|tap)
                    [[ "$status" -eq 74 && "$output" = *"Generation diagnostic I/O error"* ]] || {
                        echo "Fault $fault returned $status: $output"
                        return 1
                    }
                    ;;
            esac
        fi
    done
}

@test "generation linked SSL init and partial digest errors veto all rows" {
    if $is_windows; then skip "Requires Linux LD_PRELOAD"; fi
    generation_available
    if ! $generation_supported; then return; fi
    if ! ldd "$SANDSTONE_BIN" | grep -q libcrypto; then skip "Requires linked SSL mode"; fi
    command -v cc >/dev/null || skip "Requires a C compiler for SSL fault injection"
    local library="$BATS_TEST_TMPDIR/generation-digest.so" fault
    cc -shared -fPIC -x c -o "$library" - -ldl <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int OPENSSL_init_crypto(uint64_t flags, const void *settings)
{
    const char *fault = getenv("GENERATION_SSL_FAULT");
    if (fault && strcmp(fault, "init") == 0) return 0;
    int (*real_init)(uint64_t, const void *) = dlsym(RTLD_NEXT, "OPENSSL_init_crypto");
    return real_init(flags, settings);
}

int EVP_Digest(const void *data, size_t count, unsigned char *digest, unsigned int *size,
               const void *type, void *engine)
{
    static unsigned calls;
    const char *fault = getenv("GENERATION_SSL_FAULT");
    if (fault && (strcmp(fault, "input") == 0 || (strcmp(fault, "golden") == 0 && calls++)))
        return 0;
    int (*real_digest)(const void *, size_t, unsigned char *, unsigned int *, const void *, void *);
    real_digest = dlsym(RTLD_NEXT, "EVP_Digest");
    return real_digest(data, count, digest, size, type, engine);
}
EOF
    for fault in init input golden; do
        generation_destination
        LD_PRELOAD="$library" GENERATION_SSL_FAULT="$fault" generation_run -s LCG:1 \
            -e selftest_replay --ud-on-failure --generate-test-list-file "$destination"
        [[ "$status" -ne 0 ]]
        [[ ! -e "$destination" ]]
        if [[ "$fault" = init ]]; then
            [[ "$output" = *"Generation seed/hash activation error"* ]]
            [[ "$output" != *"Replay fixture init seed"* ]]
        else
            [[ "$output" = *"Generation SHA-256 digest error"* ]]
            [[ "$output" = *"Replay fixture cleanup retained storage"* ]]
            [[ "$output" = *"output callback cleanup released captures"* ]]
        fi
    done
}

@test "generation loaded SSL checks parent and exec-child initialization" {
    if $is_windows; then skip "Windows loaded SSL is unsupported"; fi
    generation_available
    if ! $generation_supported; then return; fi
    if ldd "$SANDSTONE_BIN" | grep -q libcrypto; then skip "Requires loaded SSL mode"; fi
    command -v cc >/dev/null || skip "Requires a C compiler for an unavailable-library fixture"
    local libdir="$BATS_TEST_TMPDIR/ssl"
    mkdir "$libdir"
    printf 'int generation_ssl_unavailable;\n' | cc -shared -fPIC -x c -o "$libdir/libcrypto.so.3" -
    generation_destination
    LD_LIBRARY_PATH="$libdir" generation_run -fexec -s LCG:1 -e selftest_replay \
        --generate-test-list-file "$destination"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
    [[ "$output" = *"Generation seed/hash activation error (OpenSSL runtime)"* ]]
    [[ "$output" != *"Replay fixture init seed"* ]]
    generation_run -fexec -s LCG:1 -e selftest_replay --ignore-os-errors \
        --wrapper-script "LD_LIBRARY_PATH='$libdir' exec \"\$0\" \"\$@\"" \
        --generate-test-list-file "$destination"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
    [[ "$output" = *"Generation child hashing error: OpenSSL runtime initialization failed"* ]]
    [[ "$output" != *"Replay fixture init seed"* ]]
}

@test "generation ordered selections preserve duplicate rows and diagnostics stay separate" {
    generation_available
    if ! $generation_supported; then return; fi
    local format
    for format in yaml tap key-value; do
        generation_destination
        generation_run -s Constant:1 -e selftest_replay -e selftest_replay \
            --output-format="$format" --max-messages=1 --max-logdata=1 -q \
            --generate-test-list-file "$destination"
        [[ "$status" -eq 0 ]]
        [[ $(wc -l < "$destination") -eq 2 ]]
        [[ $(sort -u "$destination" | wc -l) -eq 1 ]]
    done
    if [[ "$SANDSTONE_DEVICE_TYPE" = CPU ]]; then
        generation_destination
        generation_run -s LCG:1 -e selftest_replay -e selftest_crosscheck_output_c_pass \
            --generate-test-list-file "$destination"
        [[ "$status" -eq 0 ]]
        [[ $(sed -n '1s/ .*//p' "$destination") = selftest_replay ]]
        [[ $(sed -n '2s/ .*//p' "$destination") = selftest_crosscheck_output_c_pass ]]
    fi
    generation_destination
    generation_run -s LCG:1 -e selftest_replay -e selftest_fail \
        --generate-test-list-file "$destination"
    [[ "$status" -ne 0 ]]
    [[ ! -e "$destination" ]]
}
