"""What differs from one system to another, where more than one module needs it."""

import contextlib
import os
import sys
import tempfile
import time


def data_folder(system: str = sys.platform) -> str:
    """Where the app keeps its files, unless told otherwise."""
    if system == 'darwin':
        data = os.path.expanduser('~/Library/Application Support')
    elif system == 'win32':
        data = os.environ.get('APPDATA') or os.path.expanduser('~\\AppData\\Roaming')
    else:
        data = os.environ.get('XDG_DATA_HOME') or os.path.expanduser('~/.local/share')
    return os.path.join(data, 'allodial-key')


def sync_folder(path: str):
    """Have the names in a folder on the disk too, and not only what is in the files.  Windows has no way to ask."""
    if sys.platform == 'win32':
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def patiently(do, *a):
    """do(*a).  Windows refuses to open, replace or delete a file while another program is at it, such as a virus
    scanner: there, try again for two seconds."""
    end = time.monotonic() + 2
    while True:
        try:
            return do(*a)
        except PermissionError:
            if sys.platform != 'win32' or time.monotonic() >= end:
                raise
            time.sleep(0.02)


def replace(new: str, path: str):
    patiently(os.replace, new, path)


def write(path: str, raw: bytes):
    """All of it, or the file is as it was."""
    os.makedirs(os.path.dirname(path) or '.', mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.' + os.path.basename(path) + '.', dir=os.path.dirname(path) or '.')     # a name of its own, readable by this user only
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    with contextlib.suppress(OSError):      # some sticks and network folders cannot
        sync_folder(os.path.dirname(path) or '.')
