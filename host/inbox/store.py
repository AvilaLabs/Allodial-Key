"""Sealed messages on disk.  One file each, and the folder it is in says what state it has:

  open/ID.sealed           the everyday key may fetch it
  held/ID.DOMAIN.sealed    waits for an owner signature; DOMAIN is where it says it came from
  held/ID.DOMAIN+.sealed   the same, and the sender's signature proves it
  deleted/ID.sealed        deleted by the everyday key, kept for KEEP_DELETED seconds, then erased

A state change is one rename, so a crash leaves a message in one state or the other.  Nothing here ever sees
an unsealed message.
"""

import os
import re
import threading
import time

from authority.system import sync_folder

ID_RE = re.compile(r'[0-9a-f]{16}')
DOMAIN_RE = re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,58}[a-z0-9])?')
KEEP_DELETED = 7 * 86400
COUNT_MAX = 50000               # messages: the list of them is sent whole
STATES = ('open', 'held', 'deleted')
UNKNOWN = 'unknown'
NOT_PROVEN = ' (not proven)'


class Full(Exception):
    pass


def clean_domain(domain) -> str:
    """A sender's domain fit for a file name and the device's screen, or 'unknown'."""
    d = domain.lower().rstrip('.') if isinstance(domain, str) else ''
    return d if DOMAIN_RE.fullmatch(d) and '..' not in d else UNKNOWN


def origin(domain, proven: bool) -> str:
    """How a held message's sender is written on the device's screen: github.com, or github.com (not proven)."""
    d = clean_domain(domain)
    return d if proven and d != UNKNOWN else d + NOT_PROVEN


class MailStore:
    def __init__(self, path: str, quota: int, now=time.time):
        self.path, self.quota, self.now = path, quota, now
        self.lock = threading.RLock()
        for d in (*STATES, 'tmp'):
            os.makedirs(self._dir(d), mode=0o700, exist_ok=True)
        for name in os.listdir(self._dir('tmp')):       # left by a crash, never acknowledged
            os.unlink(os.path.join(self._dir('tmp'), name))
        self.files = {}         # id -> (state, origin() or None, size)
        for state in STATES:
            for name in os.listdir(self._dir(state)):
                mid, _, rest = name.partition('.')
                if ID_RE.fullmatch(mid) and name.endswith('.sealed'):
                    rest = rest.removesuffix('sealed').removesuffix('.')
                    self.files[mid] = (state, origin(rest.removesuffix('+'), rest.endswith('+')) if state == 'held' else None,
                                       os.path.getsize(os.path.join(self._dir(state), name)))

    def _dir(self, state: str) -> str:
        return os.path.join(self.path, state)

    def _file(self, mid: str) -> str:
        state, sender, _ = self.files[mid]
        if state != 'held':
            return os.path.join(self._dir(state), f'{mid}.sealed')
        name = sender.removesuffix(NOT_PROVEN) if sender.endswith(NOT_PROVEN) else sender + '+'
        return os.path.join(self._dir(state), f'{mid}.{name}.sealed')

    def used(self) -> int:
        """What counts against the quota.  Deleted mail, which is kept for a while in case it was not the holder who
        deleted it, has as much room again of its own: so somebody who filled the inbox keeps nobody waiting."""
        with self.lock:
            size = {s: sum(n for state, _, n in self.files.values() if (state == 'deleted') == s) for s in (False, True)}
            return size[False] + max(0, size[True] - self.quota)

    def add(self, sealed: bytes, held_from: str = None, proven: bool = False) -> str:
        """Keep a sealed message, held if it says whom from; it is on the disk when this returns.  Full if there is no
        room."""
        with self.lock:
            self.purge()
            if self.used() + len(sealed) > self.quota or len(self.files) >= COUNT_MAX:
                raise Full('no room')
            if held_from is not None:       # half at most: only the device can clear it away, and the rest goes on
                held = [n for state, _, n in self.files.values() if state == 'held']
                if sum(held) + len(sealed) > self.quota // 2 or len(held) >= COUNT_MAX // 2:
                    raise Full('no room for more held mail')
            while True:         # ids sort by arrival
                mid = f'{int(self.now() * 1000) & (2**48 - 1):012x}{os.urandom(2).hex()}'
                if mid not in self.files:
                    break
            tmp = os.path.join(self._dir('tmp'), mid)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, 'wb') as f:
                    f.write(sealed)
                    f.flush()
                    os.fsync(f.fileno())
                self.files[mid] = ('held', origin(held_from, proven), len(sealed)) if held_from is not None \
                    else ('open', None, len(sealed))
                os.rename(tmp, self._file(mid))
            except OSError:
                self.files.pop(mid, None)
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
            sync_folder(self._dir(self.files[mid][0]))
            return mid

    def list(self) -> list:
        with self.lock:
            return [{'id': mid, 'state': state, 'size': size} | ({'from': sender} if state == 'held' else {})
                    for mid, (state, sender, size) in sorted(self.files.items())]

    def state(self, mid) -> str:
        """open, held, deleted, or None if there is no such message."""
        with self.lock:
            return self.files[mid][0] if isinstance(mid, str) and mid in self.files else None

    def sender(self, mid: str) -> str:
        with self.lock:
            return self.files[mid][1]

    def read(self, mid: str) -> bytes:
        with self.lock:
            with open(self._file(mid), 'rb') as f:
                return f.read()

    def move(self, mid: str, state: str):
        """held to open, open to deleted, deleted to open."""
        with self.lock:
            old, was = self._file(mid), self.files[mid]
            self.files[mid] = (state, None, was[2])
            try:
                os.rename(old, self._file(mid))
            except OSError:
                self.files[mid] = was
                raise
            if state == 'deleted':
                os.utime(self._file(mid), (self.now(), self.now()))     # when it was deleted
            sync_folder(self._dir(was[0]))
            sync_folder(self._dir(state))

    def erase(self, mid: str):
        with self.lock:
            os.unlink(self._file(mid))
            state = self.files.pop(mid)[0]
            sync_folder(self._dir(state))

    def purge(self):
        """Erase what was deleted long enough ago."""
        with self.lock:
            for mid in [m for m, (s, _, _) in self.files.items() if s == 'deleted']:
                path = self._file(mid)
                if self.now() - os.path.getmtime(path) > KEEP_DELETED:
                    os.unlink(path)
                    del self.files[mid]
