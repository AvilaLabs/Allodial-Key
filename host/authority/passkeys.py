"""Passkeys (WebAuthn) for sites that take one and do not know this key (docs/PASSKEYS.md).  The device makes the keys
and signs, or a seed that is kept on this computer does (desktop/hot.py); here is also what stands around that, as
browsers and sites expect it.

  m/P'/w'/4'/s0'/s1'/s2'/s3'      b, what the passkeys of a site are made from
  id  = salt || TH("authority/v0/passkey/id", b || salt)[:16]
  key = TH("authority/v0/passkey/key", b || salt), on NIST's P-256

With several seeds b is TH("authority/v0/passkey/multi", k1 || ... || kn).  The device does this by
itself, and secret() and key_of() are for a seed on this computer, and so that the tests can check the device.

There is a second, weaker kind, for a phone without its device.  It comes from the everyday key, so whoever has that can use
it.  All its tags are its own (EVERYDAY), and so is its place in the tree:

  m/P'/w'/1'/g'/s0'/s1'/s2'/s3'   b, everyday_secret()

An id says which of the two it is only to somebody who has b."""

import base64
import hashlib
import json
import re

from . import keys as K
from . import passwords
from .message import context_valid
from .p256 import ORDER
from .secp import tagged_hash

DEVICE, EVERYDAY = 'authority/v0/passkey/', 'authority/v0/everyday-passkey/'
BRANCH = 4
SALT, ID, DATA = 16, 32, 37
IDS_MAX = 32                # that the device looks at in one request
ES256 = -7                  # the one kind of signature made here, by the number sites ask for it with
FLAGS = 0x1d                # present, verified by the PIN, can be backed up and is.  With a new key also 0x40
UNCHECKED = 0x19            # the same, but nobody has checked who is there
CREATE, GET = 'webauthn.create', 'webauthn.get'


def secret(seeds, identity: int, site: str) -> bytes:
    if not context_valid(site) or not 1 <= len(seeds) <= K.SLOTS_MAX:
        raise ValueError('bad site or seeds')
    path = [i | K.HARDENED for i in (K.PURPOSE, K._index(identity, 'wallet'), BRANCH, *K.name_words(DEVICE + 'site', site))]
    keys = [K.derive(s, path)[0].to_bytes(32, 'big') for s in seeds]
    return keys[0] if len(keys) == 1 else tagged_hash(DEVICE + 'multi', b''.join(keys))


def everyday_secret(branches, site: str) -> bytes:
    """The b of the weaker kind.  `branches` are the everyday branches, one per seed."""
    if not context_valid(site) or not 1 <= len(branches) <= K.SLOTS_MAX:
        raise ValueError('bad site or branches')
    path = [i | K.HARDENED for i in K.name_words(EVERYDAY + 'site', site)]
    keys = [passwords.below(branch, path) for branch in branches]
    return keys[0] if len(keys) == 1 else tagged_hash(EVERYDAY + 'multi', b''.join(keys))


def id_of(b: bytes, salt: bytes, kind: str = DEVICE) -> bytes:
    if len(b) != 32 or len(salt) != SALT:
        raise ValueError('bad salt')
    return salt + tagged_hash(kind + 'id', b + salt)[:ID - SALT]


def is_of(b: bytes, passkey_id: bytes, kind: str = DEVICE) -> bool:
    return len(passkey_id) == ID and id_of(b, passkey_id[:SALT], kind) == passkey_id


def key_of(b: bytes, passkey_id: bytes, kind: str = DEVICE) -> int:
    if not is_of(b, passkey_id, kind):
        raise ValueError('not a passkey of these seeds')
    d = int.from_bytes(tagged_hash(kind + 'key', b + passkey_id[:SALT]), 'big')
    if not 0 < d < ORDER:
        raise ValueError('no key: the device takes another salt')
    return d


# -- as the standard writes it

def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def unb64(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch('[A-Za-z0-9_-]*', text) or len(text) % 4 == 1:
        raise ValueError('not base64url')
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def client_data(kind: str, challenge: str, origin: str, crossed: bool) -> bytes:
    """What the browser says about the request, and the signature covers.  `crossed`: from a frame in another site's page."""
    unb64(challenge)
    return json.dumps({'type': kind, 'challenge': challenge, 'origin': origin, 'crossOrigin': crossed},
                      separators=(',', ':')).encode()


def use_data(site: str, flags: int = FLAGS) -> bytes:
    """The authenticator data of a sign-in.  Nobody counts them, so the number is 0."""
    return hashlib.sha256(site.encode()).digest() + bytes([flags]) + bytes(4)


def _public(pubkey: bytes) -> bytes:
    """x || y as a COSE key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}"""
    if len(pubkey) != 64:
        raise ValueError('bad public key')
    return bytes.fromhex('a5010203262001215820') + pubkey[:32] + bytes.fromhex('225820') + pubkey[32:]


def new_data(site: str, passkey_id: bytes, pubkey: bytes) -> bytes:
    """The authenticator data of a new passkey.  The maker's number is zeros: it would only say which program this is."""
    if len(passkey_id) != ID:
        raise ValueError('bad id')
    return hashlib.sha256(site.encode()).digest() + bytes([FLAGS | 0x40]) + bytes(4) + bytes(16) \
        + len(passkey_id).to_bytes(2, 'big') + passkey_id + _public(pubkey)


def attestation(data: bytes) -> bytes:
    """{"fmt": "none", "attStmt": {}, "authData": data}: nobody vouches for the device, and nothing names it."""
    if not 24 <= len(data) < 256:
        raise ValueError('bad data')
    return b'\xa3cfmtdnonegattStmt\xa0hauthDataX' + bytes([len(data)]) + data


def _spki(pubkey: bytes) -> bytes:
    return bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004') + pubkey


def _credential(passkey_id: bytes, response: dict, usb: bool = False, extensions=()) -> dict:
    return {'id': b64(passkey_id), 'rawId': b64(passkey_id), 'type': 'public-key',
            'authenticatorAttachment': 'cross-platform' if usb else 'platform',
            'clientExtensionResults': dict(extensions), 'response': response}


def created(site: str, passkey_id: bytes, pubkey: bytes, client: bytes, usb: bool = False, props: bool = False) -> dict:
    """The answer to a site that asked for a passkey, as PublicKeyCredential.toJSON() writes it.  `usb`: it asked for one on
    a thing that is plugged in, and is told that; others mostly ask for the computer's own.  `props`: it wants to know
    whether it can sign in without a name."""
    data = new_data(site, passkey_id, pubkey)
    return _credential(passkey_id, {
        'clientDataJSON': b64(client), 'attestationObject': b64(attestation(data)), 'authenticatorData': b64(data),
        'publicKey': b64(_spki(pubkey)), 'publicKeyAlgorithm': ES256, 'transports': ['usb' if usb else 'internal']},
        usb, {'credProps': {'rk': True}} if props else {})


def signed(passkey_id: bytes, data: bytes, signature: bytes, client: bytes, user: bytes) -> dict:
    """The answer that signs in.  `user`: the site's own number for the account, which it gave when the passkey was made."""
    return _credential(passkey_id, {'clientDataJSON': b64(client), 'authenticatorData': b64(data), 'signature': b64(signature),
                                    **({'userHandle': b64(user)} if user else {})})
