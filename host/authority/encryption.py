"""A key for a site or a program that encrypts what it keeps for you (docs/PROTOCOL.md section 12).

A signature shows who somebody is, but encrypting takes a key.  This one is made from the everyday secret for the name that
asks (docs/DESIGN.md section 3) and tells nothing about it.  So it signs in nowhere and says nothing about the key any other
name gets, and nobody has it who only broke the curve:

    key_g    TH("authority/v0/encryption-key-2", everyday secret of generation g for that name)

The one who asks makes a key pair for one use and sends the public key `to` along.  The answer is sealed for it:

    e, E     a key pair made here, for this answer
    shared   SHA256(ser(e * to)), a compressed point
    seal     TH("authority/v0/key-answer", shared || to || E || name)
    answer   E || ChaCha20-Poly1305(seal, nonce 0, plain)
    plain    be32(g) || key_g, one after the other.  The first is the one to encrypt with
"""

import hashlib
import os
import re
import urllib.parse

from . import aead, secp
from . import keys as K
from . import protocol as P

PROGRAM = re.compile(r'program:[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?')       # no site can have such a name: that is no port
RETURN = re.compile(r'http://(?:127\.0\.0\.1|localhost):([1-9][0-9]{3,4})/')
EARLIER_MAX = 8
KEYS_MAX = 300          # in one answer, which has to fit in an address
TAG = 'authority/v0/encryption-key-2'
ANSWER_TAG = 'authority/v0/key-answer'


def is_program(name) -> bool:
    return isinstance(name, str) and PROGRAM.fullmatch(name) is not None


def program_return_allowed(url) -> bool:
    """The answer to a program goes to this computer only: a port that anybody may listen at, and nothing behind it."""
    m = RETURN.fullmatch(url) if isinstance(url, str) else None
    return m is not None and 1024 <= int(m[1]) <= 65535


def fields(q: dict) -> dict:
    """What a request for a key has beside the name and the return address."""
    to, earlier = q.get('to') or '', q.get('earlier')
    if not re.fullmatch('0[23][0-9a-f]{64}', to):
        raise P.ProtocolError('bad public key')
    try:
        secp.parse_compressed(bytes.fromhex(to))
    except ValueError:
        raise P.ProtocolError('bad public key') from None
    numbers = []
    if earlier is not None:
        if not re.fullmatch(r'[0-9]{1,4}(,[0-9]{1,4})*', earlier):
            raise P.ProtocolError('bad numbers of earlier keys')
        numbers = [int(n) for n in earlier.split(',')]
        if len(set(numbers)) != len(numbers) or len(numbers) > EARLIER_MAX or max(numbers) > P.GENERATION_MAX:
            raise P.ProtocolError('bad numbers of earlier keys')
    return {'to': to, 'earlier': numbers}


def key_for(branches, name: str) -> bytes:
    return secp.tagged_hash(TAG, K.everyday_secret(branches, name))


def keys_for(name: str, found) -> list:
    """[(generation, key)] of [(generation, branches)], each once.  An everyday key is made of all the seeds there are.  What
    was encrypted before some of them were added took the first ones only, and those keys come too."""
    out = []
    for g, branches in found:
        for n in range(len(branches), 0, -1):
            pair = g, key_for(branches[:n], name)
            if pair not in out:
                out.append(pair)
    return out


def _seal_key(shared_point, to: bytes, mine: bytes, about: bytes, tag: str) -> bytes:
    shared = hashlib.sha256(secp.ser_compressed(shared_point)).digest()
    return secp.tagged_hash(tag, shared + to + mine + about)


def _scalar() -> int:
    while True:
        k = int.from_bytes(os.urandom(32), 'big')
        if 0 < k < secp.N:
            return k


def seal(to: bytes, name: str, keys: list, e: int = None) -> bytes:
    return seal_plain(to, name.encode(), b''.join(g.to_bytes(4, 'big') + k for g, k in keys), ANSWER_TAG, e)


def seal_plain(to: bytes, about: bytes, plain: bytes, tag: str, e: int = None) -> bytes:
    e = e or _scalar()
    mine = secp.ser_compressed(secp.point_mul(secp.G, e))
    return mine + aead.encrypt(_seal_key(secp.point_mul(secp.parse_compressed(to), e), to, mine, about, tag), bytes(12), b'', plain)


def open_plain(secret: bytes, about: bytes, answer: bytes, tag: str) -> bytes:
    k = int.from_bytes(secret, 'big')
    to, theirs = secp.ser_compressed(secp.point_mul(secp.G, k)), answer[:33]
    return aead.decrypt(_seal_key(secp.point_mul(secp.parse_compressed(theirs), k), to, theirs, about, tag), bytes(12), b'', answer[33:])


def open_answer(secret: bytes, name: str, answer: bytes) -> list:
    """[(generation, key)]: what the one who asked does with an answer.  ValueError if it is not for this secret."""
    plain = open_plain(secret, name.encode(), answer, ANSWER_TAG)
    if not plain or len(plain) % 36:
        raise ValueError('not an answer')
    return [(int.from_bytes(plain[i:i + 4], 'big'), plain[i + 4:i + 36]) for i in range(0, len(plain), 36)]


def keys_asked(request: dict, newest: int, branches_of, given=()) -> list:
    """`branches_of(generation)`: every everyday key there is with that number, as its branches.  `given`: the keys this name
    got before.  It gets them again, as nothing else may be able to make them once a seed was replaced.  The one to encrypt
    with comes first, then what matters most: those of now, those asked for, and the rest from the newest on."""
    if any(g > newest for g in request['earlier']):
        raise P.ProtocolError('that everyday key is newer than the one here')
    numbers = [newest, *(g for g in request['earlier'] if g != newest)]
    keys = keys_for(request['context'], [(g, b) for g in numbers for b in branches_of(g)])
    return keys + sorted((k for k in given if k not in keys), key=lambda k: (k[0] not in request['earlier'], -k[0]))


def answer(request: dict, keys: list) -> dict:
    """`keys` of keys_asked"""
    first, *rest = keys[:KEYS_MAX]
    keys = [first, *sorted(rest, key=lambda k: -k[0])]
    return {'answer': seal(bytes.fromhex(request['to']), request['context'], keys).hex()}
