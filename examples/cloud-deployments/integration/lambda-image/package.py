"""Package the fixed HTTP workload and the three binaries from a verified ARM64 build."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

HERE = Path(__file__).resolve().parent


def package(build, output):
    manifest = json.loads((build / 'binary-manifest.json').read_text())
    revision = manifest['box_revision']
    if not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('Expected the full Box source revision')
    files = {name: (HERE / name).read_bytes() for name in ('Dockerfile', 'app.py')}
    files['practice.py'] = (HERE.parents[1] / 'eks/app/practice.py').read_bytes()
    for name in ('box', 'strands-box-sock-alias', 'strands-box-contain-trampoline'):
        path = 'box-core/' + name
        data = (build / path).read_bytes()
        if data[:6] != b'\x7fELF\x02\x01' or data[18:20] != b'\xb7\x00':
            raise ValueError('Expected a Linux ARM64 binary: ' + path)
        if hashlib.sha256(data).hexdigest() != manifest['files'][path]:
            raise ValueError('Build digest mismatch: ' + path)
        files[path] = data
    identity = {'revision': revision, 'binary_sha256': manifest['files']['box-core/box']}
    files['box-package.json'] = json.dumps(identity, sort_keys=True).encode()
    with zipfile.ZipFile(output, 'x') as archive:
        for name, data in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    return identity


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path, help='Directory containing binary-manifest.json and box-core/')
    parser.add_argument('output', type=Path, help='A new ZIP file for the Lambda image builder')
    args = parser.parse_args()
    print(json.dumps(package(args.build, args.output), sort_keys=True))
