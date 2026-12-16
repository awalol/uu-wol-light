"""Restore pinned build dependencies, or the exact original RE sample.

Downloaded files live under ignored tools/.cache. They are verified before
extraction. This script never installs or starts software system-wide.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import tarfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / 'tools/.cache'
PACKAGES = {
    'zig': {
        'url': 'https://ziglang.org/download/0.13.0/zig-windows-x86_64-0.13.0.zip',
        'filename': 'zig-0.13.0.zip',
        'sha256': 'd859994725ef9402381e557c60bb57497215682e355204d754ee3df75ee3c158',
        'directory': 'zig-windows-x86_64-0.13.0',
    },
    'bearssl': {
        'url': 'https://www.bearssl.org/bearssl-0.6.tar.gz',
        'filename': 'bearssl-0.6.tar.gz',
        'sha256': '6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14',
        'directory': 'bearssl-0.6',
    },
}


def download(url, destination, expected):
    if not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(destination.name + '.tmp')
        request = urllib.request.Request(url, headers={'User-Agent': 'UU-WOL-build'})
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open('wb') as out:
            while chunk := response.read(1024 * 1024):
                out.write(chunk)
        digest = hashlib.sha256(temporary.read_bytes()).hexdigest()
        if digest != expected:
            temporary.unlink()
            raise ValueError('SHA256 mismatch for ' + destination.name)
        temporary.replace(destination)
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    if digest != expected:
        raise ValueError('SHA256 mismatch for cached ' + destination.name)
    return destination


def extract(package, directory):
    directory.mkdir(parents=True, exist_ok=True)
    root = directory.resolve()
    if package.suffix == '.zip':
        with zipfile.ZipFile(package) as archive:
            for member in archive.infolist():
                path = (directory / member.filename).resolve()
                if not path.is_relative_to(root):
                    raise ValueError('Archive member escapes cache')
                if member.external_attr >> 16 & 0o170000 == 0o120000:
                    raise ValueError('Symlink not supported in ZIP dependency')
            archive.extractall(directory)
    else:
        with tarfile.open(package, 'r:gz') as archive:
            archive.extractall(directory, filter='data')


def build_dependencies():
    for name, info in PACKAGES.items():
        package = download(info['url'], CACHE / info['filename'], info['sha256'])
        directory = CACHE / info['directory']
        sentinel = directory / ('zig.exe' if name == 'zig' else 'inc/bearssl.h')
        if not sentinel.is_file():
            extract(package, CACHE)
        print(name + ': ' + str(directory))


def original_sample():
    manifest = json.loads((ROOT / 'analysis/sample-manifest.json').read_text())
    package = download(manifest['archive']['url'], CACHE / 'uu-mipsel-v14.14.4.tar.gz',
                       manifest['archive']['sha256'])
    with tarfile.open(package, 'r:gz') as archive:
        member = archive.getmember('uuplugin')
        if not member.isfile() or member.size != manifest['binary']['bytes']:
            raise ValueError('Unexpected sample member')
        data = archive.extractfile(member).read()
    if hashlib.sha256(data).hexdigest() != manifest['binary']['sha256']:
        raise ValueError('Original binary hash mismatch')
    destination = ROOT / 'analysis/uuplugin'
    destination.write_bytes(data)
    print('Restored verified original sample: ' + str(destination))
    print('The sample was not executed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sample-only', action='store_true', help='Only recover the pinned original RE sample')
    parser.add_argument('--list', action='store_true', help='Print pinned metadata without downloading')
    args = parser.parse_args()
    if args.list:
        print(json.dumps(PACKAGES, indent=2))
    elif args.sample_only:
        original_sample()
    else:
        build_dependencies()
