# Copyright 2026 Intel Corporation.
# SPDX-License-Identifier: Apache-2.0

from collections import Counter
import ctypes
import errno
import os
from pathlib import Path
import re
import subprocess
import sys


def skip(reason):
    print(reason)
    sys.exit(77)


def choose_cpus(mode):
    allowed = sorted(os.sched_getaffinity(0))
    if mode == 'capped':
        if len(allowed) < 17:
            skip('Need at least 17 eligible logical CPUs to exercise the eight-probe cap')
        return allowed[:17]
    if mode == 'single' or len(allowed) < 3:
        if mode in ('multi', 'create'):
            skip('Need at least three eligible logical CPUs for multiple probes')
        return [allowed[-1]]
    # Use a gap whenever possible and an odd size to exercise an uneven split.
    return [allowed[0], allowed[len(allowed) // 2], allowed[-1]]


def set_affinity(cpus):
    try:
        os.sched_setaffinity(0, cpus)
    except OSError as error:
        if error.errno in (errno.EPERM, errno.EACCES, errno.ENOSYS):
            skip(f'Cannot restrict the test process CPU affinity: {error}')
        raise
    assert os.sched_getaffinity(0) == set(cpus), f'Could not set the requested mask: {cpus}'


def expected_apic_ids(shim, cpus):
    read_apic_id = ctypes.CDLL(str(shim)).topology_probe_apic_id
    read_apic_id.argtypes = []
    read_apic_id.restype = ctypes.c_int64
    expected = {}
    for cpu in cpus:
        set_affinity([cpu])
        apic_id = read_apic_id()
        if apic_id < 0:
            skip(f'CPU {cpu} does not provide the extended CPUID topology required for probing')
        expected[cpu] = apic_id
    return expected


def run_dump(binary, shim, trace_path, mode):
    env = os.environ.copy()
    env.pop('SANDSTONE_MOCK_TOPOLOGY', None)
    env.pop('SANDSTONE_USE_OS_TOPOLOGY', None)
    env.update(LD_PRELOAD=str(shim), BATS_TOPOLOGY_FAULT=mode, LC_ALL='C')
    if mode == 'os-only':
        env['SANDSTONE_USE_OS_TOPOLOGY'] = '1'

    with trace_path.open('w') as trace_file:
        fd = trace_file.fileno()
        env['BATS_TOPOLOGY_TRACE_FD'] = str(fd)
        result = subprocess.run([binary, '--dump-cpu-info'], env=env, pass_fds=(fd,), cwd=trace_path.parent,
                                capture_output=True, text=True, timeout=30)
    return result, trace_path.read_text().splitlines()


def check_probes(mode, cpus, result, trace):
    assert trace and trace[0].startswith('loaded '), 'The trace library did not load'
    events = []
    for line in trace[1:]:
        event, *values = line.split()
        events.append((event, *map(int, values)))

    if mode == 'os-only':
        assert not events, 'OS-only discovery created, joined or pinned a probe'
        return

    started = Counter()
    joined = Counter()
    pinned = []
    create_errors = []
    pin_errors = []
    for event, thread, cpu, error, self_pin in events:
        if event == 'create':
            assert error == 0, 'Unexpected pthread_create error'
            started[thread] += 1
        elif event == 'create-injected':
            assert sum(started.values()) == 1, 'The injected error was not a partial launch'
            create_errors.append(error)
        elif event == 'join':
            assert error == 0, 'A pthread_join call did not succeed'
            joined[thread] += 1
            assert joined[thread] <= started[thread], 'Joined a thread that was not created'
        elif event in ('pin', 'pin-injected'):
            assert self_pin, 'Unexpected affinity call by the control thread or targeting another thread'
            assert cpu in cpus, 'A probe requested a non-singleton or ineligible affinity mask'
            if event == 'pin':
                assert error == 0, 'A real sched_setaffinity call did not succeed'
                pinned.append((thread, cpu))
            else:
                pin_errors.append((thread, cpu, error))
        else:
            raise AssertionError(f'Unknown event: {event}')

    assert started and joined == started, 'Not every started probe was successfully joined'
    assert {thread for thread, _ in pinned} <= started.keys(), 'Pin by an untracked probe'
    if mode == 'create':
        assert sum(started.values()) == 1 and create_errors == [errno.EAGAIN] and not pin_errors
        diagnostic = re.search(r'error: topology probe could not start thread 2 of (\d+):', result.stderr)
        assert diagnostic and int(diagnostic[1]) > 1, 'Missing partial launch diagnostic'
    elif mode == 'pin':
        assert not create_errors and len(pin_errors) == 1
        thread, cpu, error = pin_errors[0]
        assert thread in started and error == errno.EINVAL
        assert f'error: topology probe could not pin to CPU {cpu}:' in result.stderr, 'Missing pinning diagnostic'
        if len(cpus) > 1:
            assert sum(started.values()) > 1, 'Expected multiple probes for the pinning error'
    else:
        assert not create_errors and not pin_errors
        probe_count = {'single': 1, 'multi': 2, 'capped': 8}[mode]
        assert sum(started.values()) == probe_count, 'Wrong number of topology probes'
        pins_by_probe = {thread: [] for thread in started}
        for thread, cpu in pinned:
            pins_by_probe[thread].append(cpu)
        size, extra = divmod(len(cpus), probe_count)
        batches = []
        start = 0
        for i in range(probe_count):
            end = start + size + (i < extra)
            batches.append(cpus[start:end])
            start = end
        assert sorted(pins_by_probe.values()) == batches, 'Wrong CPU-number batches or probe pins'


def read_optional(path):
    try:
        return path.read_text().strip()
    except (FileNotFoundError, PermissionError):
        return None


def check_dump(stdout, cpus, apic_ids):
    _, header, table = stdout.partition('\n# CPU\t')
    assert header, 'CPU dump is missing its table header'
    rows = [line.split() for line in table.splitlines()[1:]]
    assert sorted(int(row[0]) for row in rows) == cpus, 'CPU dump differs from the inherited mask'
    for logical, package, core, _, _, _, node, apic, ucode, *_ in rows:
        cpu = int(logical)
        sysfs = Path(f'/sys/devices/system/cpu/cpu{cpu}')
        if apic_ids is not None:
            assert (int(apic) & 0xffffffff) == apic_ids[cpu], f'Wrong CPUID APIC ID for CPU {cpu}'
        else:
            # Only compare these IDs on the OS path: CPUID and Linux may number cores differently.
            for value, name in [(package, 'physical_package_id'), (core, 'core_id')]:
                expected = read_optional(sysfs / 'topology' / name)
                if expected is not None:
                    assert int(value) == int(expected), f'Wrong {name} for CPU {cpu}'

        expected = read_optional(sysfs / 'microcode/version')
        if expected and int(expected, 16):
            assert int(ucode, 16) == int(expected, 16), f'Wrong microcode for CPU {cpu}'
        for node_dir in sysfs.glob('node[0-9]*'):
            if read_optional(node_dir / 'cpulist'):
                assert int(node) == int(node_dir.name[4:]), f'Wrong NUMA node for CPU {cpu}'


def main(binary, shim_path, tmpdir, mode):
    if not hasattr(os, 'sched_getaffinity') or not hasattr(os, 'sched_setaffinity'):
        skip('Python does not provide Linux CPU affinity APIs')
    cpus = choose_cpus(mode)
    shim = Path(shim_path).resolve()
    apic_ids = None if mode == 'os-only' else expected_apic_ids(shim, cpus)
    set_affinity(cpus)
    result, trace = run_dump(os.path.abspath(binary), shim, Path(tmpdir) / 'trace', mode)
    try:
        if mode in ('create', 'pin'):
            assert result.returncode == os.EX_OSERR, 'Expected EX_OSERR'
            assert not result.stdout, 'Topology startup error should not produce a CPU dump'
        else:
            assert result.returncode == 0, 'CPU topology discovery did not succeed'
            check_dump(result.stdout, cpus, apic_ids)
        check_probes(mode, cpus, result, trace)
    except (AssertionError, ValueError):
        print(f'Mode: {mode}; inherited CPUs: {cpus}; exit status: {result.returncode}')
        print(f'Stdout:\n{result.stdout}\nStderr:\n{result.stderr}\nProbe trace:\n' + '\n'.join(trace))
        raise


if __name__ == '__main__':
    main(*sys.argv[1:])
