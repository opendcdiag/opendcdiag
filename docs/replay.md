<!-- Copyright 2026 Intel Corporation. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Replay input verification

`--test-list-file` accepts standalone rows and rows with a Replay input
reference in the same file:

```text
test_name[:duration] [seed=ENGINE:STATE in=INPUT_SHA256] # comment
```

The seed and input reference must appear together, in the order shown. The seed
token must be nonempty. The input reference contains exactly 64
hexadecimal digits; letter case does not matter. Spaces and tabs separate
fields. A colon separates the name and duration, including `name : 100`, but
colons inside seed values are preserved. Durations also accept `default`. A
standalone row with a trailing colon and no duration uses the default. Blank
lines and `#` comments are allowed.

Each row schedules an independent invocation, including duplicate test names.
Rows keep their order unless `--test-list-randomize` is selected. Existing test
selection, disables, durations, list cycling, and retry options still apply.
Rows without references use standalone Cross-Check behavior.

The parser preserves the seed token without interpreting it. Only when a Replay
row is reached does the framework validate that the seed specifies a complete
state of an available RNG engine and check hashing support.

For a replay row, every fracture and retry restores the row's starting RNG state
before initialization and the test header. All slices receive the same seed and
input reference. After successful initialization, the framework hashes the captured
inputs before starting workers. A mismatch starts no workers, records a failure,
and runs normal test cleanup once. Cleanup cannot turn that rejection into a
skip. Capture storage remains alive through cleanup and is released before
failure-callback cleanup.

When inputs match, workers run as usual, including local Cross-Check output
comparisons. The input reference does not check worker outputs against the
recording.

Replay requires SSL hashing support and successful OpenSSL initialization in
each executing process. Invalid or unavailable seeds, unavailable hashing, and
runtime digest-call failures produce controlled errors (`EX_DATAERR`), not data
mismatches or standalone fallback. Seed tokens in replay rows are never
interpreted as filenames, `help`, or `list`, and never fall back to entropy.
Legacy `-s` seed handling is unchanged.

The composite SHA-256 hashes the captured input map in name order. Each entry is
framed as an eight-byte little-endian name-byte length, the name bytes, an
eight-byte little-endian payload-byte length, and the payload bytes. Hashing
uses the captured native scalar representation; references are not guaranteed
to transfer across different representations or endianness. An actual empty
map hashes as SHA-256 of an empty byte sequence.

This implementation verifies manually supplied references. It does not generate
control files or load full artifact data. Fork, exec, and no-fork execution are
supported within their existing platform limits. Windows loaded-SSL mode remains
unsupported.
