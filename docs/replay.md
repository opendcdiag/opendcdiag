<!-- Copyright 2026 Intel Corporation. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Replay verification

`--test-list-file` accepts standalone rows, rows with an input reference, and
rows with both input and output references in the same file:

```text
test_name[:duration] [seed=ENGINE:STATE in=INPUT_SHA256 [out=OUTPUT_SHA256]] # comment
```

The seed and input reference must appear together, in the order shown. An
optional output reference follows the input reference. The seed token must be
nonempty. Each reference contains exactly 64 hexadecimal digits; letter case
does not matter. Spaces and tabs separate fields. A colon separates the name
and duration, including `name : 100`, while colons inside seed values are
preserved. Durations also accept `default`. A standalone row with a trailing
colon and no duration uses the default. Blank lines and `#` comments are allowed.

Each row schedules an independent invocation, including duplicate test names.
Rows keep their order unless `--test-list-randomize` is selected. Existing test
selection, disables, durations, list cycling, and retry options still apply.
Rows without references use standalone Cross-Check behavior.

The parser preserves the seed token without interpreting it. Only when a Replay
row is reached does the framework validate that the seed specifies a complete
state of an available RNG engine and check hashing support.

For a replay row, every fracture and retry restores the row's starting RNG state
before initialization and the test header. All slices receive the same seed and
references. After successful initialization, the framework hashes the captured
inputs before starting test threads. A mismatch starts no test threads and
records a failure. Unless `--ud-on-failure` traps, normal test cleanup runs
once and cannot turn the rejection into a skip. Capture storage remains alive
through cleanup and is released before failure-callback cleanup.

Within each slice, local Cross-Check output comparisons run after the test
threads join, when at least one test thread succeeds and no failure exists. If
local verification passes and the row supplies `out=`, each successful test thread's
complete snapshot map must match that digest. This includes test threads with
no captures, whose maps hash as `SHA-256("")`. Skipped test threads are not
checked against `out=`; an all-skipped attempt stays skipped. The maps include
any init captures already stored by Cross-Check, so a match does not establish
which thread computed a value. Repeated submissions still compare against the
first submission without repeated hashing.

A Replay output mismatch fails the invocation and reports the test thread
index and both digests. It does not mark a test thread, CPU, or device as
faulty, invoke a failure callback, or trigger `--ud-on-failure`. Local
Cross-Check failures keep their existing diagnostics and attribution.

Replay requires SSL hashing support and successful OpenSSL initialization in
each executing process. Invalid or unavailable seeds, unavailable hashing, and
runtime digest-call failures produce controlled errors (`EX_DATAERR`), not data
mismatches or standalone fallback. An output digest-call error preserves
normal cleanup, reports `Replay output SHA-256 digest error`, and stops the
run without retrying, even with `--ignore-os-errors`. Seed tokens in replay
rows are never interpreted as filenames, `help`, or `list`, and never fall back
to entropy. Legacy `-s` seed handling is unchanged.

The composite SHA-256 hashes each captured map in name order. Each entry is
framed as an eight-byte little-endian name-byte length, the name bytes, an
eight-byte little-endian payload-byte length, and the payload bytes. Hashing
uses the captured native scalar representation; references are not guaranteed
to transfer across different representations or endianness.

## Generating a control file

Use a new named destination, for example:

```sh
opendcdiag -e my_test -s LCG:1 --max-test-loop-count=5 --generate-test-list-file references.list
opendcdiag --test-list-file references.list --quick
```

Generation traverses the selected tests once, in selection order (or the initial
shuffled order with `--test-list-randomize`). Each selected test gets one case by
default. In generation, a positive `--max-test-loop-count=N` instead requests N
independent initializations, distinct starting seeds, test-thread intervals, and
cleanups. `--quick` cannot change N in either argument order. Each test thread's
framework loop limit is one; batched `TEST_LOOP` bodies keep their usual batch
granularity. All configured test threads participate in one unsliced case. Generation
does not fracture, retry, cycle the list, or schedule a workload duration.
Explicit duration, repetition, retry, slicing, and frequency variation controls
conflict with this mode; disabled retries, disabled slicing, and a watchdog
timeout are allowed.
Fixed or constant RNG controls cannot generate multiple distinct cases of a test.

An eligible case must initialize successfully, capture inputs and a complete,
matching Cross-Check output map for every configured test thread, pass every
test thread's ordinary verification, and clean up successfully. Output maps may
include init captures. Named zero-length registrations qualify. Ordinary skips
(including mixed passed/skipped test threads) and missing capture kinds omit a row
without failing the command. Failures and errors, including incomplete output
maps and OS errors even with `--ignore-os-errors`, veto the entire file. A
clean run with no eligible cases can produce an empty file. SSL hashing must
work in every executing process.

Rows contain the owned pre-init seed, initialized input digest, and output digest
from an eligible case, in that order. They contain no duration or diagnostic
text. Seed progression does not depend on callback RNG consumption or process
mode. An exec child must receive the same seed token that the parent will record.

The operator decides whether to use the generated file as a Replay baseline.
Generation records captures from runs that passed local checks; it does not
independently establish that the captured values are correct or that the
generating hardware is fault-free. Replay checks seed-derived captures against
the baseline without reproducing exact timing, inner work counts, topology, or
fracture grouping.

The destination must not exist, even as a symlink, and cannot be stdout or a
diagnostic log path. Generation cannot be combined with loading or repeated
destination options. The parent writes a private same-directory staging file,
checks writes and close, then publishes only after clean command finalization
using a no-replace operation. A concurrent destination creator wins without
having its file replaced. Linux requires filesystem/kernel support for
`renameat2(RENAME_NOREPLACE)`; Windows uses a native no-replace move. Unsupported
safe publication fails rather than falling back to replacing rename. Handled
cancellation before the final move and errors remove staging. Abrupt termination
can orphan it.
This is not a durability or crash-persistence guarantee.

Full artifact data loading is not supported. Fork, exec, and no-fork execution
remain subject to existing platform limits. Windows loaded-SSL mode remains
unsupported.
