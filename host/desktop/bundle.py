"""One board's firmware in one file: a zip with firmware.json and the parts to write, each with its SHA-256.

  python3 -m desktop.bundle BUILD_DIR BOARD OUT.zip       from an ESP-IDF build folder

The hashes find a damaged file, not a false one: whoever can change the file can change them.  What makes it genuine
is where its own SHA-256 comes from (`Bundle.read(path, sha256)`).
"""

import hashlib
import json
import os
import re
import sys
import zipfile

FORMAT = 1
PART_MAX = 4 << 20
PARTS_MAX = 16
SIZES = {'4MB': 4 << 20, '8MB': 8 << 20, '16MB': 16 << 20}


class BundleError(Exception):
    pass


class Bundle:
    def __init__(self, board: str, chip: str, version: str, debug: bool, flash_size: int, parts):
        self.board, self.chip, self.version, self.debug = board, chip, version, debug
        self.flash_size, self.parts = flash_size, sorted(parts)
        end = 0
        for offset, data in self.parts:
            if offset < end or offset % 0x1000 or not data or offset + len(data) > flash_size:
                raise BundleError('the parts overlap or do not fit')
            end = offset + len(data)

    @classmethod
    def from_build(cls, folder: str, board: str) -> 'Bundle':
        with open(os.path.join(folder, 'flasher_args.json')) as f:
            args = json.load(f)
        with open(os.path.join(folder, 'project_description.json')) as f:
            about = json.load(f)
        with open(os.path.join(folder, 'config', 'sdkconfig.json')) as f:
            debug = bool(json.load(f).get('DEBUG_MODE'))
        parts = []
        for offset, name in args['flash_files'].items():
            with open(os.path.join(folder, name), 'rb') as f:
                parts.append((int(offset, 16), f.read()))
        return cls(board, args['extra_esptool_args']['chip'], about['project_version'], debug,
                   SIZES[args['flash_settings']['flash_size']], parts)

    def write(self, path: str) -> str:
        """Returns the file's SHA-256.  The same firmware always gives the same file."""
        parts = [{'offset': o, 'file': f'{o:06x}.bin', 'sha256': hashlib.sha256(d).hexdigest()} for o, d in self.parts]
        about = {'format': FORMAT, 'board': self.board, 'chip': self.chip, 'version': self.version,
                 'debug': self.debug, 'flash_size': self.flash_size, 'parts': parts}
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
            for name, data in [('firmware.json', json.dumps(about, indent=1).encode()),
                               *((p['file'], d) for p, (_, d) in zip(parts, self.parts))]:
                info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, data)
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()

    @classmethod
    def read(cls, path: str, sha256: str = None) -> 'Bundle':
        try:
            with open(path, 'rb') as f:
                if sha256 and hashlib.sha256(f.read()).hexdigest() != sha256:
                    raise BundleError('this is not the file that was published')
                with zipfile.ZipFile(f) as z:
                    about = json.loads(cls._part(z, 'firmware.json'))
                    if about['format'] != FORMAT:
                        raise BundleError('made for a newer version of this app')
                    if len(about['parts']) > PARTS_MAX:
                        raise BundleError('the file is damaged')
                    parts = []
                    for p in about['parts']:
                        data = cls._part(z, p['file'])
                        if hashlib.sha256(data).hexdigest() != p['sha256']:
                            raise BundleError('the file is damaged')
                        parts.append((int(p['offset']), data))
            text = [str(about[k]) for k in ('board', 'chip', 'version')]
            if not all(re.fullmatch(r'[\w.+-]{1,64}', t) for t in text):
                raise BundleError('the file is damaged')
            return cls(*text, bool(about['debug']), int(about['flash_size']), parts)
        except (OSError, KeyError, TypeError, ValueError, zipfile.BadZipFile) as e:
            raise BundleError(f'cannot read the software file: {e}') from None

    @staticmethod
    def _part(z: zipfile.ZipFile, name: str) -> bytes:
        if z.getinfo(name).file_size > PART_MAX:
            raise BundleError('the file is damaged')
        return z.read(name)


if __name__ == '__main__':
    print(Bundle.from_build(sys.argv[1], sys.argv[2]).write(sys.argv[3]))
