"""The code that connects a phone to a computer which keeps the seed itself (hot.py).

There is no device to give the phone the everyday key then, so the code has to hold it: an unlock secret, as in
computers.py, would open nothing.  A picture of the screen must not be enough to have the key.  So it is sealed with
characters that were drawn for this one code, and the computer shows them only once the code is gone.

The list of sites comes along as a device would carry it, sealed with the everyday key, unless it is too long for that."""

import base64
import hashlib
import json
import os
import secrets

from authority import aead
from authority import sites as S

from . import replace
from .computers import Book
from .setup import SetupError

KIND = 'allodial-key phone 1'
LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'        # none that is taken for another: no I, O, 0 or 1
LENGTH = 12
ROUNDS = 300_000            # about a second on a phone
LIST_MAX = 44_000           # some 85 codes, one after the other
SECONDS = 120               # for which the code is shown


def characters() -> str:
    """60 bits, in groups of four"""
    c = ''.join(secrets.choice(LETTERS) for _ in range(LENGTH))
    return ' '.join(c[i:i + 4] for i in range(0, LENGTH, 4))


def _head(d: dict, carried: bytes) -> bytes:
    return '|'.join(str(x) for x in (d['kind'], d['salt'], d['rounds'], d['nonce'], hashlib.sha256(carried).hexdigest())).encode()


def _plain(store, now: S.Now, seeds: list) -> bytes:
    """Every everyday key that is here, the one in use first: there is no device to ask for an earlier one."""
    keys = [(now.generation, now.branches)]
    for g in sorted({now.generation, *replace.kept(store)}, reverse=True):
        keys += [(g, b) for b in replace.keys(store, g) if (g, b) not in keys]
    return json.dumps({'keys': [[g, [[c.hex(), k.hex()] for c, k in b]] for g, b in keys], 'seeds': seeds},
                      separators=(',', ':')).encode()


def code(home: str, store, typed: str) -> tuple:
    """(what to show the phone, whether the list is in it).  `typed`: from characters()."""
    now = replace.current(home, store)
    if now is None:
        raise SetupError('This computer has no everyday key.')
    raw = S.read(home)
    sites = replace.open_list(store, raw) if raw else S.Sites()
    if sites is None:
        raise SetupError('The list of sites on this computer does not open with its everyday key.')
    carried = b'' if sites.empty() else sites.carry(now.branches, now.generation)
    fits = len(carried) <= LIST_MAX
    carried = carried if fits else b''
    d = {'kind': KIND, 'salt': os.urandom(16).hex(), 'rounds': ROUNDS, 'nonce': os.urandom(12).hex()}
    key = hashlib.pbkdf2_hmac('sha512', typed.replace(' ', '').encode(), bytes.fromhex(d['salt']), ROUNDS, 32)
    sealed = aead.encrypt(key, bytes.fromhex(d['nonce']), _head(d, carried), _plain(store, now, Book(home).seeds))
    return json.dumps({**d, 'sealed': base64.b64encode(sealed).decode(), 'list': base64.b64encode(carried).decode()},
                      separators=(',', ':')), fits
