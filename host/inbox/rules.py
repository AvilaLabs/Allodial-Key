"""What the inbox's server and its holder agree on: the owner's statements, and what an address may be.

Both statements are signed by the owner key on the device, as text the device shows (DESIGN.md section 7), for
the inbox's context.  The server writes each one again from what it knows and checks the signatures on that,
so what the device showed is what the server does.
"""

import re

from authority import protocol as P
from authority.message import message_valid

PATH = '/inbox/v0/'
NAME_RE = re.compile(r'[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?')
DOMAIN_RE = re.compile(r'(?=.{1,64}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+')
OPEN, HELD, OFF = 'open', 'held', 'off'
POLICIES = (OPEN, HELD, OFF)
RELEASE_MAX = 4                 # what fits in one signed message, whatever the senders' names


def address_name(local: str) -> str:
    """The address a local part belongs to: lower case, without a +tag."""
    return local.lower().partition('+')[0]


def address_statement(name: str, policy: str, sequence: int) -> str:
    """Mail to `name` is taken and the everyday key may read it (open), is taken and waits for the owner (held),
    or is refused (off)."""
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise P.ProtocolError('bad address name')
    if policy not in POLICIES:
        raise P.ProtocolError('an address is open, held or off')
    P.int_field(sequence, 1, P.DEVICE_SEQUENCE_MAX, 'sequence')
    return f'inbox address {name} {policy} sequence {sequence}'


def _named(verb: str, messages) -> str:
    if not 1 <= len(messages) <= RELEASE_MAX or len({m for m, _ in messages}) != len(messages):
        raise P.ProtocolError(f'1 to {RELEASE_MAX} different messages')
    s = f'inbox {verb} ' + ', '.join(f'{m} from {d}' for m, d in messages)
    if not message_valid(s):
        raise P.ProtocolError('the messages do not fit in one statement')
    return s


def discard_statement(messages) -> str:
    """These held messages are erased without having been read."""
    return _named('discard', messages)


def discard_all_statement(count: int, last: str) -> str:
    """Every held message up to this one, by the order they came in, is erased.  Said again later it means nothing new."""
    return f'inbox discard all {P.int_field(count, 1, 10**9, "count")} held up to {last}'


def release_statement(messages) -> str:
    """The everyday key may read these held messages: [(id, the sender's domain as the server recorded it,
    with whether it is proven: store.origin)].  It needs no challenge: an id is never used twice, and a message is released once."""
    return _named('release', messages)
