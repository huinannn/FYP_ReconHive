"""One-time local build: python -m detect.http_inspection.build_native.

Requires a C compiler. Uses only pinned bundled source; no network or installer.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

PACKAGE=Path(__file__).resolve().parent


def digest(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def library_path():
    return PACKAGE/'native'/('libinjection.dll' if sys.platform=='win32' else 'libinjection.so')


def build():
    vendor=PACKAGE/'vendor'
    source=json.loads((vendor/'source_manifest.json').read_text())
    for name,sha in source['files_sha256'].items():
        if digest(vendor/name)!=sha: raise ValueError('Pinned parser source hash mismatch: '+name)
    target=library_path()
    if target.exists():
        manifest=json.loads(target.with_suffix('.json').read_text())
        if manifest['sha256']!=digest(target): raise ValueError('Existing native library hash mismatch')
        return target
    compiler=shutil.which('gcc') or shutil.which('cc')
    if not compiler:raise RuntimeError('A C compiler is required to build HTTP inspection; see docs/http-inspection.md')
    target.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='http-parser-build-') as temp:
        binary=Path(temp)/target.name
        command=[compiler,'-shared','-O2']+([] if sys.platform=='win32' else ['-fPIC'])
        command+=['-I',str(vendor),str(vendor/'libinjection_sqli.c'),'-o',str(binary)]
        subprocess.run(command,check=True,capture_output=True,text=True,timeout=60)
        data=binary.read_bytes()
    # Exclusive creation avoids replacing a library currently in use.
    with target.open('xb') as handle:handle.write(data)
    manifest={'sha256':digest(target),'source_commit':source['commit'],
              'expected_version':source['expected_version'],'build_command':command,'platform':sys.platform}
    with target.with_suffix('.json').open('x') as handle:json.dump(manifest,handle,indent=2)
    return target


if __name__=='__main__':print(build())
