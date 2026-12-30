"""The secret store on Windows (secret_store.py): files that Windows encrypts for this user (DPAPI), so that nobody else
opens them, on this computer or from a copy.  Its Credential Manager takes no more than 2560 bytes for one secret."""

import ctypes
import os
import re
from ctypes import c_uint32, c_void_p

from .secret_store import HINT, KINDS, SecretStoreError, check_kind_name, named
from .sites import write
from .system import patiently

NO_WINDOW = 1       # CRYPTPROTECT_UI_FORBIDDEN


class Blob(ctypes.Structure):
    _fields_ = [('size', c_uint32), ('data', c_void_p)]


def crypt(what: str, data: bytes, label: str) -> bytes:
    """`what` is CryptProtectData or CryptUnprotectData.  The label is mixed in, so that one secret cannot
    stand in for another."""
    lib, k = ctypes.WinDLL('crypt32', use_last_error=True), ctypes.WinDLL('kernel32')
    f, p = getattr(lib, what), c_void_p
    f.argtypes, k.LocalFree.argtypes, k.LocalFree.restype = [p, p, p, p, p, c_uint32, p], [p], p
    kept = [ctypes.create_string_buffer(b, len(b)) for b in (data, label.encode())]
    given, extra, out = *(Blob(len(b), ctypes.addressof(b)) for b in kept), Blob()
    if not f(ctypes.byref(given), None, ctypes.byref(extra), None, None, NO_WINDOW, ctypes.byref(out)):
        raise SecretStoreError(f'Windows refused {what} for the {label} secret '
                               f'(error {ctypes.get_last_error()}); {HINT}')
    raw = ctypes.string_at(out.data, out.size)
    ctypes.memset(out.data, 0, out.size)
    k.LocalFree(out.data)
    return raw


class DpapiStore:
    _FILE = re.compile(r'(everyday|holder|earlier|seed|given)-([0-9a-f-]+)\.dpapi')

    def __init__(self, directory: str):
        self.dir = directory

    def describe(self) -> str:
        return f'files in {self.dir} encrypted by Windows'

    def _file(self, kind: str, name: str) -> str:
        check_kind_name(kind, name)
        return os.path.join(self.dir, f'{kind}-{name}.dpapi')

    def get(self, kind: str, name: str):
        try:
            with patiently(open, self._file(kind, name), 'rb') as f:
                return crypt('CryptUnprotectData', f.read(), f'{kind} {name}')
        except FileNotFoundError:
            return None

    def put(self, kind: str, name: str, data: bytes):
        """Store, then read the value back and compare: raises unless it is the same bytes."""
        data = bytes(data)
        write(self._file(kind, name), crypt('CryptProtectData', data, f'{kind} {name}'))
        if self.get(kind, name) != data:
            raise SecretStoreError(f'the {kind} secret {name} was not kept exactly (read-back differs); {HINT}')

    def delete(self, kind: str, name: str):
        try:
            patiently(os.unlink, self._file(kind, name))
        except FileNotFoundError:
            pass

    def names(self, kind: str) -> list:
        if kind not in KINDS:
            raise SecretStoreError(f'unknown kind {kind!r}')
        try:
            found = [self._FILE.fullmatch(n) for n in os.listdir(self.dir)]
        except FileNotFoundError:
            return []
        return sorted(m[2] for m in found if m and m[1] == kind and named(kind, m[2]))
