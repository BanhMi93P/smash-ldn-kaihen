#!/usr/bin/env python3
import json
import pathlib
import subprocess
import sys
import tempfile

here = pathlib.Path(__file__).resolve().parent
root = here.parent
source = here / 'fixtures' / 'ns2jb'
expected = (here / 'fixtures' / 'sdk_constants.expected.h').read_text()

with tempfile.TemporaryDirectory() as tmp:
    out = pathlib.Path(tmp) / 'sdk_constants.h'
    subprocess.run([sys.executable, str(root / 'tools' / 'gen_sdk_header.py'),
                    str(source), '--out', str(out), '--source', 'test fixture'], check=True)
    actual = out.read_text()
assert actual == expected, actual

# Drift: a function without its byte pattern must fail loudly.
data = json.loads((source / 'engine' / 'shared' / 'sdk-functions.json').read_text())
data['retStub'].pop('bytes')
with tempfile.TemporaryDirectory() as tmp:
    broken = pathlib.Path(tmp) / 'ns2jb' / 'engine' / 'shared'
    broken.mkdir(parents=True)
    (broken / 'sdk-functions.json').write_text(json.dumps(data))
    out = pathlib.Path(tmp) / 'sdk_constants.h'
    result = subprocess.run([sys.executable, str(root / 'tools' / 'gen_sdk_header.py'),
                             str(broken.parent.parent), '--out', str(out)],
                            capture_output=True, text=True)
    assert result.returncode != 0, 'generator accepted a function without bytes'
    assert 'retStub' in result.stderr, result.stderr

print('test_gen_sdk_header: ok')
