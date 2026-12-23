#!/usr/bin/env python3
import json
import pathlib
import subprocess
import sys
import tempfile

here = pathlib.Path(__file__).resolve().parent
root = here.parent
source = here / 'fixtures' / 'ns2jb'
generator = root / 'tools' / 'gen_sdk_header.py'
thread_table = 'engine/switch2/app/thread-code.json'
expected = (here / 'fixtures' / 'sdk_constants.expected.h').read_text()
expected_thread = (here / 'fixtures' / 'sdk_constants_thread.expected.h').read_text()

with tempfile.TemporaryDirectory() as tmp:
    out = pathlib.Path(tmp) / 'sdk_constants.h'
    subprocess.run([sys.executable, str(generator),
                    str(source), '--out', str(out), '--source', 'test fixture'], check=True)
    actual = out.read_text()
assert actual == expected, actual

# Code tables merge under their prefix without disturbing the shared entries.
with tempfile.TemporaryDirectory() as tmp:
    out = pathlib.Path(tmp) / 'sdk_constants.h'
    subprocess.run([sys.executable, str(generator),
                    str(source), '--out', str(out), '--source', 'test fixture',
                    '--code', 'THREAD=' + thread_table], check=True)
    actual = out.read_text()
assert actual == expected_thread, actual


def run_with(data, code=None):
    """Write a scratch checkout with `data` (and optional code tables) and run.

    `code` is one table dict or a list of table dicts; each gets its own file
    and a THREAD= spec, so repeating the same prefix exercises duplicates.
    """
    tables = [] if code is None else (code if isinstance(code, list) else [code])
    with tempfile.TemporaryDirectory() as tmp:
        shared = pathlib.Path(tmp) / 'ns2jb' / 'engine' / 'shared'
        shared.mkdir(parents=True)
        (shared / 'sdk-functions.json').write_text(json.dumps(data))
        args = [sys.executable, str(generator), str(shared.parent.parent), '--out',
                str(pathlib.Path(tmp) / 'sdk_constants.h')]
        for index, table in enumerate(tables):
            relative = thread_table.replace('.json', '-%d.json' % index)
            path = pathlib.Path(tmp) / 'ns2jb' / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(table))
            args += ['--code', 'THREAD=' + relative]
        return subprocess.run(args, capture_output=True, text=True)


# Drift: a function without its byte pattern must fail loudly.
data = json.loads((source / 'engine' / 'shared' / 'sdk-functions.json').read_text())
data['retStub'].pop('bytes')
result = run_with(data)
assert result.returncode != 0, 'generator accepted a function without bytes'
assert 'retStub' in result.stderr, result.stderr

# Drift in a code table fails with the prefixed name.
result = run_with({'retStub': {'offset': 4096, 'bytes': 'c0035fd6'}},
                  {'create': {'offset': 4096}})
assert result.returncode != 0, 'generator accepted a code entry without bytes'
assert 'THREAD_create' in result.stderr, result.stderr

# A negative or non-integer offset is refused in both tables.
result = run_with({'retStub': {'offset': -4, 'bytes': 'c0035fd6'}})
assert result.returncode != 0 and 'retStub' in result.stderr, result.stderr
result = run_with({'retStub': {'offset': 4096, 'bytes': 'c0035fd6'}},
                  {'create': {'offset': '4096', 'bytes': 'c0035fd6'}})
assert result.returncode != 0 and 'THREAD_create' in result.stderr, result.stderr

# A code table cannot shadow a shared entry.
result = run_with({'THREAD_retStub': {'offset': 4096, 'bytes': 'c0035fd6'}},
                  {'retStub': {'offset': 8192, 'bytes': 'c0035fd6'}})
assert result.returncode != 0, 'generator accepted a duplicate function'
assert 'duplicate' in result.stderr, result.stderr

# Two code tables with the same prefix collide instead of overwriting.
result = run_with({'retStub': {'offset': 4096, 'bytes': 'c0035fd6'}},
                  [{'create': {'offset': 4096, 'bytes': 'c0035fd6'}},
                   {'create': {'offset': 8192, 'bytes': 'c0035fd6'}}])
assert result.returncode != 0, 'generator accepted a duplicate code entry'
assert 'duplicate' in result.stderr, result.stderr

# An empty code table is refused instead of silently generating nothing.
result = run_with({'retStub': {'offset': 4096, 'bytes': 'c0035fd6'}}, {})
assert result.returncode != 0, 'generator accepted an empty code table'

print('test_gen_sdk_header: ok')
