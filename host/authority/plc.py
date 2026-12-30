"""Public accounts of the AT Protocol, which Bluesky uses (docs/PUBLIC.md): their records in the directory.

An account is named by a DID, did:plc: and 24 characters.  Its record is a row of operations, each signed by one of the
keys that the one before it named, and each naming the one before by hash.  The first one's hash is the DID.  An
operation is a dict here, as the directory gives it in JSON, and is signed as DAG-CBOR.

Nothing here trusts the directory: History checks a whole row, and what is left for the directory to do is to hold
something back.
"""

import base64
import datetime
import hashlib
import re
from typing import NamedTuple, Optional

from . import cbor, screen
from . import keys as K
from .secp import G, ecdsa_verify, int_from, parse_compressed, point_mul, ser_compressed, tagged_hash
from .xrpc import request

DIRECTORY = 'https://plc.directory'
DID_TAG, MULTI_TAG = 'authority/v0/plc/did', 'authority/v0/plc/multi'
BRANCH = 5
SERVICE, SERVICE_TYPE, POSTS = 'atproto_pds', 'AtprotoPersonalDataServer', 'atproto'
OP_MAX, KEYS_MAX, ITEMS_MAX, TEXT_MAX = 7500, 5, 10, 256
LOG_MAX = 1 << 24         # a record of a few thousand operations.  Most have three
WINDOW = datetime.timedelta(hours=72)       # in which a key can undo what a lesser one signed
_B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
_DID = re.compile(r'did:plc:[a-z2-7]{24}')
_KEY = re.compile(r'did:key:z[1-9A-HJ-NP-Za-km-z]+')
_TEXT = re.compile(r'[!-~]+')
_K1, _P256 = b'\xe7\x01', b'\x80\x24'


class PlcError(Exception):
    pass


def did_valid(did) -> bool:
    return isinstance(did, str) and bool(_DID.fullmatch(did))


def secret(seeds, identity: int, did: str) -> bytes:
    """The device's private key for an account, m/P'/w'/5'/d0'/d1'/d2'/d3', or with several seeds the hash of all of
    theirs.  Only the device does this.  It is here so that the tests can check it."""
    if not did_valid(did) or not 1 <= len(seeds) <= K.SLOTS_MAX:
        raise ValueError('bad account number or seeds')
    path = [i | K.HARDENED for i in (K.PURPOSE, K._index(identity, 'wallet'), BRANCH, *K.name_words(DID_TAG, did))]
    keys = [K.derive(s, path)[0].to_bytes(32, 'big') for s in seeds]
    return keys[0] if len(keys) == 1 else tagged_hash(MULTI_TAG, b''.join(keys))


def public(key: bytes) -> bytes:
    return ser_compressed(point_mul(G, int_from(key)))


def _b58(raw: bytes) -> str:
    n, out = int.from_bytes(raw, 'big'), ''
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return '1' * (len(raw) - len(raw.lstrip(b'\0'))) + out


def _unb58(text: str) -> bytes:
    if len(text) > TEXT_MAX:            # the time goes with the square of it
        raise ValueError('too long')
    n = 0
    for c in text:
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes(len(text) - len(text.lstrip('1'))) + raw


def did_key(pubkey: bytes) -> str:
    """How a record writes a public key of Bitcoin's curve."""
    parse_compressed(pubkey)
    return 'did:key:z' + _b58(_K1 + pubkey)


def _k1_key(text: str) -> Optional[bytes]:
    """The public key, or None if it is of another kind."""
    raw = _unb58(text[len('did:key:z'):])
    if len(raw) != 35 or raw[:2] != _K1:
        return None
    return raw[2:]


def encode(op: dict) -> bytes:
    return cbor.encode(op)


def cid(op: dict) -> str:
    """What the next operation calls this one, with its signature."""
    raw = b'\x01\x71\x12\x20' + hashlib.sha256(encode(op)).digest()
    return 'b' + base64.b32encode(raw).decode().lower().rstrip('=')


def did_of(first: dict) -> str:
    return 'did:plc:' + base64.b32encode(hashlib.sha256(encode(first)).digest()).decode().lower()[:24]


def unsigned(op: dict) -> dict:
    return {k: v for k, v in op.items() if k != 'sig'}


def _sig(op: dict) -> bytes:
    text = op.get('sig')
    if not isinstance(text, str) or not re.fullmatch(r'[A-Za-z0-9_-]{86}', text):
        raise PlcError('a signature is damaged')
    raw = base64.urlsafe_b64decode(text + '==')
    if base64.urlsafe_b64encode(raw).decode().rstrip('=') != text:
        raise PlcError('a signature is damaged')
    return raw


def signed(op: dict, sig: bytes) -> dict:
    return dict(op, sig=base64.urlsafe_b64encode(sig).decode().rstrip('='))


def _text(x) -> bool:
    return isinstance(x, str) and len(x) <= TEXT_MAX and bool(_TEXT.fullmatch(x))


def check(op) -> dict:
    """An operation that the device can read (main/authority_plc.c), signed or not.  PlcError otherwise."""
    def ok():
        if not isinstance(op, dict) or op.keys() - {'sig'} != {'type', 'prev', 'services', 'alsoKnownAs', 'rotationKeys',
                                                               'verificationMethods'} or op['type'] != 'plc_operation':
            return False
        prev, keys, names, methods, services = (op[k] for k in ('prev', 'rotationKeys', 'alsoKnownAs', 'verificationMethods',
                                                                'services'))
        return (prev is None or _text(prev) and len(prev) == 59) and ('sig' not in op or _text(op['sig'])) \
            and isinstance(keys, list) and 1 <= len(keys) <= KEYS_MAX and all(_text(k) and _KEY.fullmatch(k) for k in keys) \
            and len(set(keys)) == len(keys) \
            and isinstance(names, list) and len(names) <= ITEMS_MAX and all(map(_text, names)) \
            and len(set(names)) == len(names) \
            and isinstance(methods, dict) and len(methods) <= ITEMS_MAX \
            and all(_text(n) and _text(k) and _KEY.fullmatch(k) for n, k in methods.items()) \
            and isinstance(services, dict) and len(services) <= ITEMS_MAX \
            and all(_text(n) and isinstance(s, dict) and s.keys() == {'type', 'endpoint'} and all(map(_text, s.values()))
                    for n, s in services.items()) \
            and len(encode(op)) <= OP_MAX
    if not ok():
        raise PlcError('This record holds something that the device cannot show, so it will not sign for it.')
    return op


def modern(op: dict) -> dict:
    """An operation as it has been written since 2023, which is how the directory reads an older one too."""
    if op.get('type') != 'create':
        return op
    name, at = op['handle'], op['service']
    return {'type': 'plc_operation', 'rotationKeys': keys_of(op), 'verificationMethods': {POSTS: op['signingKey']},
            'alsoKnownAs': [name if name.startswith('at://') else 'at://' + name],
            'services': {SERVICE: {'type': SERVICE_TYPE, 'endpoint': at if at.startswith('http') else 'https://' + at}},
            'prev': op['prev'], 'sig': op['sig']}


def keys_of(op: dict) -> list:
    """The keys that may sign what follows, the first one over all others."""
    if op.get('type') == 'create':              # how it was written before 2023
        return list(dict.fromkeys([op['recoveryKey'], op['signingKey']]))
    return op['rotationKeys'] if op.get('type') == 'plc_operation' else []


class Entry(NamedTuple):
    op: dict
    cid: str
    when: datetime.datetime
    signer: Optional[int]       # which of the keys before it, None if it is one of the others that cannot be checked here
    undone: bool


class History:
    """The whole row of an account, checked."""

    def __init__(self, did: str, log):
        """`log`: what the directory gives at /DID/log/audit."""
        if not did_valid(did):
            raise PlcError('That is not an account number (did:plc:...).')
        try:
            self.did, self.entries = did, self._read(did, log)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError):
            raise PlcError('The directory gave a record that cannot be read.') from None

    @staticmethod
    def _read(did: str, log) -> list:
        if not isinstance(log, list) or not log:
            raise PlcError('The directory has no record of this account.')
        out, by_cid, live = [], {}, []
        for i, e in enumerate(log):
            op, when = e['operation'], datetime.datetime.fromisoformat(e['createdAt'].replace('Z', '+00:00'))
            name = cid(op)
            if e['did'] != did or e['cid'] != name or when.tzinfo is None or out and when < out[-1].when:
                raise PlcError('The record of this account does not fit together.')
            if i == 0:
                if op['prev'] is not None or did_of(op) != did:
                    raise PlcError('The record does not begin with this account.')
                keys = keys_of(op)
            else:
                if op.get('type') not in ('plc_operation', 'plc_tombstone') or op['prev'] not in by_cid:
                    raise PlcError('The record of this account does not fit together.')
                keys = keys_of(by_cid[op['prev']])
            by = signer(op, keys)
            if i:
                at = next((j for j, x in enumerate(live) if x.cid == op['prev']), None)
                if at is None:
                    raise PlcError('The record of this account does not fit together.')
                over = live[at + 1:]
                if over:        # it undoes the ones after that one
                    first = over[0]
                    if when - first.when > WINDOW or None not in (by, first.signer) and by >= first.signer:
                        raise PlcError('The directory undid a change that it may not undo.')
                    live = live[:at + 1]
            entry = Entry(op, name, when, by, False)
            by_cid[name] = op
            live.append(entry)
            out.append(entry)
        left = {x.cid for x in live}
        if any((e['nullified'] is True) == (x.cid in left) for e, x in zip(log, out)):
            raise PlcError('The directory undid a change that it may not undo.')
        return [x._replace(undone=x.cid not in left) for x in out]

    @property
    def live(self) -> list:
        return [x for x in self.entries if not x.undone]

    @property
    def now(self) -> dict:
        """The operation that says how the account is now."""
        return self.live[-1].op

    @property
    def closed(self) -> bool:
        return self.now.get('type') == 'plc_tombstone'

    def undoable(self, key: str, now: datetime.datetime = None, since: str = None):
        """(the entry to go back to, until when), or None: the one before the first change that `key` can still undo.
        That is one signed by a lesser key less than 72 hours ago, since the operation with the CID `since`, or without one,
        since `key` itself last signed.  All that came after it goes too.  A change that this computer's clock has in the
        future is a recent one."""
        now = now or datetime.datetime.now(datetime.timezone.utc)
        found, live = None, self.live
        for before, x in zip(live, live[1:]):
            if before.cid == since:
                found = None
            keys = keys_of(before.op)
            if key not in keys:
                continue
            by = _least(keys) if x.signer is None else x.signer
            if by == keys.index(key) and since is None:
                found = None
            elif not found and by > keys.index(key) and now - x.when < WINDOW:
                found = before, x.when + WINDOW
        return found if live[-1].cid != since else None

    def contested(self, key: str, now: datetime.datetime = None):
        """Until when a key that was above can undo that `key` was put first, or None if none can."""
        now = now or datetime.datetime.now(datetime.timezone.utc)
        live = self.live
        for before, x in reversed(list(zip(live, live[1:]))):
            if keys_of(x.op)[:1] != [key]:
                return None
            if keys_of(before.op)[:1] != [key]:
                return x.when + WINDOW if x.signer != 0 and now - x.when < WINDOW else None
        return None


def _least(keys: list) -> int:
    """The highest rank that a signature can have which none of the keys that are checked here made."""
    return min(i for i, k in enumerate(keys) if _k1_key(k) is None)


def signer(op: dict, keys: list) -> Optional[int]:
    """Which of the keys signed it, None if that is one of several of the kind that is not checked here (P-256)."""
    msg, sig, other = hashlib.sha256(encode(unsigned(op))).digest(), _sig(op), []
    for i, text in enumerate(keys):
        pubkey = _k1_key(text)
        if pubkey is None:
            other.append(i)
        elif ecdsa_verify(msg, pubkey, sig):
            return i
    if not other:
        raise PlcError('A change in the record is not signed by a key of the account.')
    return other[0] if len(other) == 1 else None


def server(op: dict) -> Optional[str]:
    return (op.get('services') or {}).get(SERVICE, {}).get('endpoint') or op.get('service')


def host(url) -> str:
    """Where an address of a server leads, or '' if it is not one with nothing else in it, such as text for a person to read."""
    m = re.fullmatch(r'https?://([A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?)/?', url) if isinstance(url, str) else None
    return m[1].lower() if m else ''


def handle(op: dict) -> Optional[str]:
    return next((n[len('at://'):] for n in op.get('alsoKnownAs') or [] if n.startswith('at://')), None) or op.get('handle')


def after(op: dict, **changes) -> dict:
    """The next operation, not signed: as `op` but for the changes."""
    return check(dict(unsigned(check(modern(op))), prev=cid(op), **changes))


def with_first(op: dict, key: str, *instead) -> list:
    """The keys of the record with this one before the others, and those it is there `instead` of gone."""
    keys = [key] + [k for k in keys_of(op) if k not in (key, *instead)]
    if len(keys) > KEYS_MAX:
        raise PlcError('This account has five keys in control already, which is as many as there can be.')
    return keys


def changed(a: dict, b: dict) -> set:
    """Which parts of the record are not the same."""
    a, b = modern(a), modern(b)
    return {k for k in ('services', 'alsoKnownAs', 'rotationKeys', 'verificationMethods') if a.get(k) != b.get(k)}


def _order(a, b) -> bool:
    at = [b.index(x) for x in a if x in b]
    return at != sorted(at)


def pages(did: str, a: dict, b: dict, key_a: str, key_b: str, wallet: int = 0):
    """The device's screens for signing `b` after `a`, as emit_plc_changes in main/authority_pages.c makes them, or None
    if it cannot show them."""
    def value(head, text, title='Change'):
        return screen._value_pages(title, head, text)

    def in_order(d):
        return sorted(d, key=lambda k: (len(k), k))
    out = []
    try:
        for n in in_order(b['services']):
            s = b['services'][n]
            if a['services'].get(n) == s:
                continue
            if (n, s['type']) == (SERVICE, SERVICE_TYPE):
                out += value('New server', s['endpoint'])
            else:
                out += value('Service', n) + value('Its type', s['type']) + value('Its address', s['endpoint'])
        for n in in_order(a['services'].keys() - b['services'].keys()):
            out += value('Without service', n)
        x, y = a['alsoKnownAs'], b['alsoKnownAs']
        for i, n in enumerate(y):
            out += value(f'New name, #{i + 1}', n) if n not in x else []
        for n in x:
            out += value('Without name', n) if n not in y else []
        if _order(x, y):
            out.append(('Change', 'Its names come in\nanother order'))
        x, y = a['verificationMethods'], b['verificationMethods']
        for n in in_order(y):
            if x.get(n) != y[n]:
                out += value('New key for posts', y[n]) if n == POSTS else value('Key for', n) + value('It is', y[n])
        for n in in_order(x.keys() - y.keys()):
            out += value('Without key for', n)
        x, y = a['rotationKeys'], b['rotationKeys']
        if key_a != key_b:
            out.append(('Change', 'This device\nreplaces its old key'))
        if x[0] != key_a:
            out.append(('Change', 'This device comes\nbefore the other\nkeys in control'))
        for i, k in enumerate(y):
            out += value(f'New key in control, #{i + 1}', k) if k != key_b and k not in x else []
        for k in x:
            out += value('Without key in control', k) if k != key_a and k not in y else []
        if _order([k for k in x if k not in (key_a, key_b)], [k for k in y if k not in (key_a, key_b)]):
            out.append(('Change', 'The other keys in\ncontrol come in\nanother order'))
        if not out:
            if SERVICE in b['services']:
                out += value('Go back to server', b['services'][SERVICE]['endpoint'], 'Go Back')
            out.append(('Go Back', 'What was changed\nsince is undone'))
        ident = hashlib.sha256(encode(b)).digest()[:4].hex()
        out = (value('Change the account', a['alsoKnownAs'][0], 'Public Account') if a['alsoKnownAs'] else []) \
            + value('Its number (DID)', did, 'Public Account') + screen._wallet(wallet, 'Public Account') + out \
            + [('Confirm', f'Change the account?\nID {ident}')]
    except screen._Overflow:
        return None
    return out if len(out) <= screen.PAGES_MAX and all(screen.fits(t) for _, t in out) else None


def key_pages(did: str, wallet: int = 0):
    return screen._value_pages('Public Account', 'Make a key for', did) + screen._wallet(wallet, 'Public Account') \
        + [('Confirm', 'It can take the\naccount back later.\nShare its public half?')]


class Directory:
    """The directory over HTTP.  `opener` as transport.opener gives it."""

    def __init__(self, opener, url: str = DIRECTORY):
        self.opener, self.url = opener, url

    def history(self, did: str) -> History:
        if not did_valid(did):
            raise PlcError('That is not an account number (did:plc:...).')
        return History(did, request(self.opener, f'{self.url}/{did}/log/audit', limit=LOG_MAX))

    def submit(self, did: str, op: dict):
        request(self.opener, f'{self.url}/{did}', op)
