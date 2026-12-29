"""The list of sites for the program that shows it, Allodial Suite (docs/PROTOCOL.md section 13).

The program shows that it is the one that got the encryption key of its name (section 12).  Without that nothing happens,
and nothing is said about whether there is a list:

    ask      TH("authority/v0/sites-ask", key_g), with the newest key of that name
    proof    HMAC-SHA256(ask, everything in the address between "?" and "&proof=")

A proof counts once and for two minutes.  What a person typed or named goes into the address sealed, as a browser keeps the
address in its history:

    about    nonce || ChaCha20-Poly1305(TH("authority/v0/sites-about", key_g), nonce, JSON, and spaces up to steps of 32)

The answer is sealed for the key pair that the program made for this request, as
an encryption key is, with a tag of its own:

    plain    00 || be32(length) || the list as the device carries it || JSON
"""

import base64
import hmac
import json
import os
import re
import urllib.parse

from . import aead, encryption, secp
from . import protocol as P
from . import sites as S

NAME = 'program:allodial-suite'
ACTION = 'sites'
DO = ('get', 'add', 'change', 'other', 'rename', 'remove')
FRESH = 120             # seconds that a request counts
USED_MAX = 500          # proofs that are remembered before the oldest goes
LISTS_MAX = 60000       # characters, of all lists in a request
LIST_MAX = 44000        # bytes of one, more than a device carries
FIELDS = {'action', 'context', 'to', 'return', 'list', 'time', 'random', 'do', 'entry', 'about', 'proof'}
VERSION = b'\0'


def key_of(encryption_key: bytes) -> bytes:
    return secp.tagged_hash('authority/v0/sites-ask', encryption_key)


def about(what: dict, encryption_key: bytes, nonce: bytes = None) -> str:
    """What the program does with a site and a login that somebody typed there."""
    inside = json.dumps(what, separators=(',', ':')).encode()
    nonce = nonce or os.urandom(12)
    return to_text(nonce + aead.encrypt(_about_key(encryption_key), nonce, b'', inside + b' ' * (-len(inside) % 32)))


def _about_key(encryption_key: bytes) -> bytes:
    return secp.tagged_hash('authority/v0/sites-about', encryption_key)


def _read_about(text: str, encryption_key: bytes) -> dict:
    try:
        raw = from_text(text)
        d = json.loads(aead.decrypt(_about_key(encryption_key), raw[:12], b'', raw[12:]))
        site, login = d['site'], d['login']
        if set(d) != {'site', 'login'} or not (site + login).isprintable() or len(site) > 2000 or len(login) > 100:
            raise ValueError('about')
        return d
    except (aead.BadTag, ValueError, KeyError, TypeError, RecursionError):
        raise P.ProtocolError('bad site or login') from None


def to_text(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def from_text(text: str) -> bytes:
    return base64.b64decode(text + '=' * (-len(text) % 4), altchars=b'-_', validate=True)


def prove(query: str, encryption_key: bytes) -> str:
    """What the program does: the part of its address behind the question mark, with the proof."""
    return f'{query}&proof={hmac.digest(key_of(encryption_key), query.encode(), "sha256").hex()}'


def is_one(query: str) -> bool:
    return 'sites' in urllib.parse.parse_qs(query, keep_blank_values=True).get('action', ())


def proved(query: str, encryption_key: bytes) -> bool:
    asked, _, proof = query.rpartition('&proof=')
    good = hmac.digest(key_of(encryption_key), asked.encode('utf-8', 'replace'), 'sha256').hex()
    return hmac.compare_digest(good.encode(), proof.encode('utf-8', 'replace'))


def read(query: str, encryption_key: bytes) -> dict:
    """What a proved request asks for.  ProtocolError if it may not."""
    q = urllib.parse.parse_qs(query, keep_blank_values=True, errors='strict')
    if any(len(v) != 1 for v in q.values()) or set(q) - FIELDS:
        raise P.ProtocolError('unknown or repeated parameter')
    q = {k: v[0] for k, v in q.items()}
    if q['action'] != ACTION or q.get('context') != NAME or not encryption.program_return_allowed(q.get('return')):
        raise P.ProtocolError('only the program that shows the list can ask for it')
    time, random, lists, do = q.get('time') or '', q.get('random') or '', q.get('list') or '', q.get('do')
    if not re.fullmatch('[0-9]{1,12}', time) or not re.fullmatch('[0-9a-f]{32}', random):
        raise P.ProtocolError('bad time or random part')
    if len(lists) > LISTS_MAX or not re.fullmatch('[A-Za-z0-9_,-]*', lists):
        raise P.ProtocolError('bad list')
    if do is not None and do not in DO:
        raise P.ProtocolError('unknown thing to do')
    entry, typed = q.get('entry'), q.get('about')
    if (entry is not None) != (do not in (None, 'add')) or typed is not None and do != 'add':
        raise P.ProtocolError('an entry, or a site and a login, that do not belong to what is to be done')
    if entry is not None and not re.fullmatch('[0-9a-f]{1,64}', entry):
        raise P.ProtocolError('bad entry')
    return {'context': NAME, 'action': ACTION, 'return': q['return'], 'to': encryption.fields({'to': q.get('to')})['to'],
            'time': int(time), 'random': random, 'lists': [x for x in lists.split(',') if x],
            'do': do, 'entry': entry, **(_read_about(typed, encryption_key) if typed else {'site': '', 'login': ''})}


class Used:
    """The requests that were answered, so that none counts twice, whatever the clock does.  One is forgotten only to keep the
    file small, and then none that is as old counts any more."""

    def __init__(self, d=None):
        d = d or {}
        self.seen, self.floor = dict(d.get('seen', {})), d.get('floor', 0)

    def inside(self) -> dict:
        return {'seen': self.seen, 'floor': self.floor}

    def take(self, request: dict, now: float) -> bool:
        t, random = request['time'], request['random']
        if abs(now - t) > FRESH or t <= self.floor or random in self.seen:
            return False
        self.seen[random] = t
        while len(self.seen) > USED_MAX:
            oldest = min(self.seen, key=self.seen.get)
            self.floor = max(self.floor, self.seen.pop(oldest))
        return True


def lists_of(request: dict) -> list:
    """The bytes of each list that came along, None for what is no base64url"""
    out = []
    for text in request['lists']:
        try:
            out.append(from_text(text))
        except ValueError:
            out.append(None)
    return out


def seal(request: dict, carried: bytes, shown: dict, e: int = None) -> str:
    plain = VERSION + len(carried).to_bytes(4, 'big') + carried + json.dumps(shown, separators=(',', ':')).encode()
    raw = encryption.seal_plain(bytes.fromhex(request['to']), request['context'], plain, 'authority/v0/sites-answer', e)
    return to_text(raw)


def open_answer(secret: bytes, answer: str) -> tuple:
    """(the list, what is shown of it): what the program does with an answer.  ValueError if it is not for this secret."""
    plain = encryption.open_plain(secret, NAME, from_text(answer), 'authority/v0/sites-answer')
    n = int.from_bytes(plain[1:5], 'big')
    if plain[:1] != VERSION or len(plain) < 5 + n:
        raise ValueError('not an answer')
    return plain[5:5 + n], json.loads(plain[5 + n:])
