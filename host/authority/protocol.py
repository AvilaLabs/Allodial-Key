"""The recognizer protocol, version 0: what both sides build and parse.  See docs/PROTOCOL.md.

Statements are messages by the message rules, signed (owner or everyday key)
as TH("authority/v0/message", len(context) || context || statement).  The
hash chain of section 6 uses the same tagged hash as the rest of the tree.
"""

import json
import re

from .keys import INDEX_MAX, SLOTS_MAX
from .message import message_valid
from .secp import tagged_hash

VERSION = 'v0'
PATH = '/authority/v0/'
CHALLENGE_LEN = 16
CHALLENGE_TTL = 300             # seconds
CHAIN_SEED_TAG = 'authority/v0/chain/seed'
CHAIN_TAG = 'authority/v0/chain'
CHAIN_LENGTH_MAX = 10000        # as in docs/PROTOCOL.md section 5, and on the device
CHAIN_SKIP = 16
NO_CONTACT = 'none'
DEPTH_MAX, VALUES_MAX, FIELDS_MAX = 16, 1000, 64     # of a request's JSON
# Counters move in bounded steps, so that none can be driven to its ceiling and freeze the account
GENERATION_MAX = 1023           # the device's own bound on any generation
SIGNUP_GENERATION_MAX = 1023    # sign-up: a generation below 1024
REPLACE_STEP = 64               # replace: greater than the stored generation, at most this much more
COUNTER_STEP = 1024             # contact sequence and chain series: greater than stored, at most this much more
DEVICE_SEQUENCE_MAX = 2**20     # the most the device signs for a sequence or a series
STATEMENT_STARTS = ('sign up', 'sign in', 'contact', 'chain', 'swap', 'move')
REQUESTS = ('signup', 'signin', 'replace', 'contact', 'chain', 'swap', 'move', 'signin-chain', 'find')
SWAP_STEP = COUNTER_STEP        # swap and move: sequence greater than the stored swap sequence, at most this much more


class ProtocolError(ValueError):
    pass


# -- fields ------------------------------------------------------------------

def _number(text: str):
    """A whole number from 0 up is an int.  Any other is a float, which no field takes."""
    return int(text) if text[0] != '-' and len(text) <= 20 else float(text)


def _fields(pairs: list) -> dict:
    d = dict(pairs)
    if len(d) != len(pairs) or len(d) > FIELDS_MAX:
        raise ValueError('a field twice, or too many')
    return d


def _never(word: str):
    raise ValueError(word)          # NaN and the like, which Python would take


def read_body(raw):
    """The JSON of a request (docs/PROTOCOL.md section 8), or None if it isn't such JSON."""
    try:
        v = json.loads(raw.decode() if isinstance(raw, bytes) else raw, object_pairs_hook=_fields, parse_int=_number,
                       parse_constant=_never)
        todo, values = [(v, 1)], 0
        while todo:
            one, depth = todo.pop()
            values += 1
            if values > VALUES_MAX:
                return None
            if isinstance(one, str):
                one.encode()        # half of a pair of surrogates is no character
            elif isinstance(one, (dict, list)):
                if depth > DEPTH_MAX:
                    return None
                if isinstance(one, dict):
                    ''.join(one).encode()
                todo += [(x, depth + 1) for x in (one.values() if isinstance(one, dict) else one)]
        return v
    except (ValueError, RecursionError):
        return None


def hex_field(value, length: int, what: str = 'value') -> bytes:
    """Strict lowercase hex of exactly `length` bytes."""
    if not isinstance(value, str) or re.fullmatch(r'[0-9a-f]{%d}' % (2 * length), value) is None:
        raise ProtocolError(f'bad {what}')
    return bytes.fromhex(value)


def bytes_field(value, length: int, what: str = 'value') -> bytes:
    """Raw bytes of exactly `length`: the typed counterpart of hex_field for builders."""
    if not isinstance(value, (bytes, bytearray)) or len(value) != length:
        raise ProtocolError(f'bad {what}')
    return bytes(value)


def int_field(value, lo: int, hi: int, what: str = 'number') -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise ProtocolError(f'bad {what}')
    return value


def address_valid(address) -> bool:
    """A contact address is one word of printable ASCII (no spaces)."""
    return (isinstance(address, str) and 1 <= len(address) <= 256
            and all(0x21 <= ord(c) <= 0x7E for c in address))


# -- statements ----------------------------------------------------------------

def _checked(statement: str) -> str:
    if not message_valid(statement):
        raise ProtocolError('statement is not a valid message')
    return statement


def default_threshold(count: int) -> int:
    """The threshold a holder picks for n seeds when it is not told: one of one, then a majority
    (2 of 2, 2 of 3, 3 of 5)."""
    return count // 2 + 1 if count > 1 else 1


def signup_statement(key_set: bytes, everyday_pk: bytes, generation: int, challenge: bytes) -> str:
    """The key set names every slot's curve and hash-based owner key, so the curve signatures bind the
    hash-based keys: otherwise whoever relays a sign-up could keep the curve signatures and attach hash
    keys and signatures of their own."""
    int_field(generation, 0, SIGNUP_GENERATION_MAX, 'generation')
    key_set = bytes_field(key_set, 32, 'key set')
    everyday_pk = bytes_field(everyday_pk, 32, 'everyday key')
    challenge = bytes_field(challenge, CHALLENGE_LEN, 'challenge')
    return _checked(f'sign up keys {key_set.hex()} everyday {everyday_pk.hex()} generation {generation} '
                    f'challenge {challenge.hex()}')


def signin_statement(challenge: bytes) -> str:
    challenge = bytes_field(challenge, CHALLENGE_LEN, 'challenge')
    return _checked(f'sign in challenge {challenge.hex()}')


def statement_start(message: str) -> bool:
    """True if the message begins with the first words of a statement defined here
    ('sign up', 'sign in', 'contact', 'chain', 'swap', 'move'): the device signs those only through the
    requests that build them itself (mirrors main/authority_message.c)."""
    return isinstance(message, str) and any(
        message == w or message.startswith(w + ' ') for w in STATEMENT_STARTS)


def contact_statement(address: str, sequence: int) -> str:
    """address NO_CONTACT removes the contact."""
    if not address_valid(address):
        raise ProtocolError('bad address')
    int_field(sequence, 0, 2**63 - 1, 'sequence')
    return _checked(f'contact {address} sequence {sequence}')


def chain_statement(generation: int, series: int, anchor: bytes, length: int) -> str:
    int_field(generation, 0, INDEX_MAX, 'generation')
    int_field(series, 0, 2**63 - 1, 'series')
    int_field(length, 1, CHAIN_LENGTH_MAX, 'length')
    anchor = bytes_field(anchor, 32, 'anchor')
    return _checked(f'chain generation {generation} series {series} anchor {anchor.hex()} length {length}')


def swap_statement(slot: int, curve: bytes, hash_pk: bytes, sequence: int) -> str:
    """Slot `slot` (1 to 15) now holds this key pair; signed by any m current slots."""
    int_field(slot, 1, SLOTS_MAX, 'slot')
    curve = bytes_field(curve, 32, 'curve key')
    hash_pk = bytes_field(hash_pk, 32, 'hash key')
    int_field(sequence, 0, 2**63 - 1, 'sequence')
    return _checked(f'swap slot {slot} curve {curve.hex()} hash {hash_pk.hex()} sequence {sequence}')


def move_statement(old_key_set: bytes, key_set: bytes, everyday_pk: bytes, generation: int, sequence: int) -> str:
    """The account that has the first key set now: its keys, their number and the threshold become those of the second, and
    its everyday key this one.  Signed by the keys there are and by the new ones."""
    old_key_set = bytes_field(old_key_set, 32, 'key set')
    key_set = bytes_field(key_set, 32, 'key set')
    everyday_pk = bytes_field(everyday_pk, 32, 'everyday key')
    int_field(generation, 0, INDEX_MAX, 'generation')
    int_field(sequence, 0, 2**63 - 1, 'sequence')
    return _checked(f'move keys {old_key_set.hex()} to {key_set.hex()} everyday {everyday_pk.hex()} '
                    f'generation {generation} sequence {sequence}')


# -- hash chain (section 6) ----------------------------------------------------

def chain_seed(codes, series: int) -> bytes:
    """x_0, from the chain codes that come with the everyday keys for the context, one per seed (keys.everyday_codes).  Not
    from the private key: who can break the curve gets that from the public one, and the chain is there for that day."""
    if not isinstance(codes, (list, tuple)) or not 1 <= len(codes) <= SLOTS_MAX:
        raise ProtocolError(f'1 to {SLOTS_MAX} chain codes')
    return tagged_hash(CHAIN_SEED_TAG, b''.join(bytes_field(c, 32, 'chain code') for c in codes)
                       + int_field(series, 0, 2**32 - 1, 'series').to_bytes(4, 'big'))


def chain_step(i: int, previous: bytes) -> bytes:
    """x_i from x_(i-1)."""
    return tagged_hash(CHAIN_TAG, int_field(i, 0, 2**32 - 1, 'position').to_bytes(4, 'big')
                       + bytes_field(previous, 32, 'chain value'))


def chain_value(x0: bytes, i: int) -> bytes:
    """x_i."""
    x = bytes_field(x0, 32, 'chain seed')
    for j in range(1, int_field(i, 0, CHAIN_LENGTH_MAX, 'position') + 1):
        x = chain_step(j, x)
    return x


def chain_anchor(x0: bytes, length: int) -> bytes:
    """x_n, what the recognizer stores."""
    return chain_value(x0, int_field(length, 1, CHAIN_LENGTH_MAX, 'length'))


def chain_accepts(current: bytes, position: int, value: bytes) -> bool:
    """True if value is x_(position-1) for the chain whose current value, at
    position, is `current`."""
    ok = (isinstance(position, int) and not isinstance(position, bool) and 1 <= position <= 2**32 - 1
          and isinstance(current, (bytes, bytearray)) and len(current) == 32
          and isinstance(value, (bytes, bytearray)) and len(value) == 32)
    return ok and chain_step(position, value) == current


def chain_find(current: bytes, position: int, value: bytes):
    """The position of a value that comes at most CHAIN_SKIP steps below the current one, or None.  More than one step
    is for sign-ins that were lost on the way: the holder never sends the same value twice."""
    for low in range(position - 1, max(position - CHAIN_SKIP, 0) - 1, -1):
        x = value
        for i in range(low + 1, position):
            x = chain_step(i, x)
        if chain_accepts(current, position, x):
            return low
    return None
