"""Ready-made firmware: the signed list of a release, and getting a newer one.

  python3 -m desktop.release make DIR                     DIR has one bundle per board (desktop/bundle.py): writes
                                                          DIR/firmware.json with their hashes
  python3 -m desktop.release sign DIR --device serial:/dev/ttyACM0     the device shows the version and signs the list
  python3 -m desktop.release check DIR                    what the app checks

The list is signed by an owner key at the name CONTEXT, with both signatures, as any owner action is.  KEY below is
that key.  Whoever publishes a version of their own puts theirs there."""

import argparse
import hashlib
import http.client
import json
import os
import re
import sys

from authority import transport
from authority.message import verify_owner_message

from . import telling
from .bundle import Bundle, BundleError
from .setup import SetupError

KIND = 'allodial-key firmware 1'
CONTEXT = 'allodial-key.release'
KEY = None          # (curve key, hash-based key) in hex: none yet, so nothing is offered from the network
URL = 'https://github.com/AvilaLabs/Allodial-Key/releases/latest/download/'
NAME = 'firmware.json'
LIST_MAX, FILE_MAX = 100_000, 8 << 20


class ReleaseError(Exception):
    """Said to the person as it is."""


def number(version: str) -> tuple:
    """1.0.42 < 1.0.42-126-gebdaed76 < 1.0.43: a version as git describe gives it, to compare."""
    m = re.fullmatch(r'v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?:-(\d{1,6})-g[0-9a-f]+)?(-dirty)?', version)
    if not m:
        raise ValueError('version')
    return tuple(int(x or 0) for x in m.groups()[:4])


def newer(version: str, than: str) -> bool:
    try:
        return number(version) > number(than)
    except ValueError:
        return False


def statement(d: dict) -> str:
    """What is signed, and what the device shows: the version, and the hash of the list of files."""
    files = json.dumps(d['files'], sort_keys=True, separators=(',', ':')).encode()
    return f'firmware {d["version"]} files {hashlib.sha256(files).hexdigest()}'


def make(folder: str) -> dict:
    files, versions = [], set()
    for name in sorted(n for n in os.listdir(folder) if n.endswith('.zip')):
        path = os.path.join(folder, name)
        b = Bundle.read(path)
        if b.debug:
            raise ReleaseError(f'{name} is test software.')
        with open(path, 'rb') as f:
            raw = f.read()
        files.append({'board': b.board, 'name': name, 'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
        versions.add(b.version)
    if len(versions) != 1 or len({f['board'] for f in files}) != len(files):
        raise ReleaseError('The files must be of one version, one for each board.')
    version = versions.pop()
    if version.endswith('-dirty'):
        raise ReleaseError('These were built from files that are not committed.')
    number(version)
    return {'kind': KIND, 'version': version, 'files': files}


def check(raw: bytes, key=None) -> dict:
    """The list, once its signatures are right."""
    key = key or KEY
    if not key:
        raise ReleaseError('No release has been signed yet.')
    try:
        d = json.loads(raw) if len(raw) <= LIST_MAX else None
        if d['kind'] != KIND:
            raise ValueError('kind')
        number(d['version'])
        for f in d['files']:
            if not (re.fullmatch(r'[\w.-]{1,80}\.zip', f['name']) and re.fullmatch('[0-9a-f]{64}', f['sha256'])
                    and isinstance(f['board'], str) and type(f['size']) is int and 0 < f['size'] <= FILE_MAX):
                raise ValueError('files')
        good = verify_owner_message(*(bytes.fromhex(k) for k in key), CONTEXT, statement(d),
                                    bytes.fromhex(d['sig']), bytes.fromhex(d['hash_sig']))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ReleaseError('The list of the release is damaged.') from None
    if not good:
        raise ReleaseError('The list of the release is not signed with the key this app knows. Nothing was installed.')
    return d


def get(home: str, name: str, most: int, url: str = None) -> bytes:
    """One file of the newest release, through Tor if everything goes through that."""
    try:
        with transport.opener(telling.ready(home), follow=True).open((url or URL) + name, timeout=30) as r:
            raw = transport.body(r, most, 900)
    except SetupError as e:
        raise ReleaseError(str(e)) from None
    except (OSError, ValueError, http.client.HTTPException):
        raise ReleaseError('The releases could not be reached. Try again later.') from None
    if len(raw) > most:
        raise ReleaseError('The release is damaged.')
    return raw


def look(board: str, have: str, fetch, key=None):
    """The file for this board in the newest release, with its version, or None if it is not newer."""
    d = check(fetch(NAME, LIST_MAX), key)
    f = next((f for f in d['files'] if f['board'] == board), None)
    return dict(f, version=d['version']) if f and newer(d['version'], have) else None


def download(file: dict, path: str, fetch) -> Bundle:
    """Get the file `look` named, and nothing else in its place."""
    raw = fetch(file['name'], file['size'])
    if len(raw) != file['size'] or hashlib.sha256(raw).hexdigest() != file['sha256']:
        raise ReleaseError('The software that arrived is not the one in the signed list. Nothing was installed.')
    with open(path, 'wb') as f:
        f.write(raw)
    b = Bundle.read(path, file['sha256'])
    if (b.board, b.version, b.debug) != (file['board'], file['version'], False):
        raise ReleaseError('The release is damaged.')
    return b


def main(argv=None):
    p = argparse.ArgumentParser(prog='desktop.release', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('what', choices=('make', 'sign', 'check'))
    p.add_argument('folder')
    p.add_argument('--device')
    p.add_argument('--home', default=os.environ.get('AUTHORITY_HOME', 'authority-home'))
    a = p.parse_args(argv)
    path = os.path.join(a.folder, NAME)
    try:
        d = make(a.folder)
        if a.what != 'make':
            with open(path, 'rb') as f:
                raw = f.read()
            if {k: v for k, v in json.loads(raw).items() if k in d} != d:
                raise ReleaseError('The files here are not those in the list.')
        if a.what == 'check':
            check(raw)
            print(f'{d["version"]}: signed, and the files are right')
            return 0
        if a.what == 'sign':
            from authority.cli import connect
            if not a.device:
                raise SystemExit('give --device')
            with connect(a.device, a.home) as dev:
                keys = dev.get_owner_keys(CONTEXT)
                sig = dev.sign(CONTEXT, statement(d), expect_pubkey=keys[0], expect_hash_pubkey=keys[1])
            d.update(sig=sig.sig.hex(), hash_sig=sig.hash_sig.hex())
            print('KEY =', tuple(k.hex() for k in keys))
        with open(path, 'w') as f:
            json.dump(d, f, indent=1)
            f.write('\n')
        print(f'{path}: {statement(d)}')
        return 0
    except (ReleaseError, BundleError, OSError, ValueError) as e:
        raise SystemExit(f'refused: {e}')


if __name__ == '__main__':
    sys.exit(main())
