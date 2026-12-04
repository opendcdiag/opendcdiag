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

This implementation verifies manually supplied references. It does not generate
control files or load full artifact data. Fork, exec, and no-fork execution are
supported within their existing platform limits. Windows loaded-SSL mode remains
unsupported.
