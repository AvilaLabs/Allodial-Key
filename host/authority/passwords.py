"""Passwords for sites that want one, made from the seed (docs/PASSWORDS.md).  Nothing is stored: a site's name and a
number, 0 at first, give the same password again.

  everyday     m/P'/w'/1'/g'/s0'/s1'/s2'/s3'/n'   made here, from the everyday branch
  device only  m/P'/w'/3'/s0'/s1'/s2'/s3'/n'      made on the device, one at a time, each approved there

  si = be32(h[4i:4i+4]) & 0x7fffffff,  h = TH("authority/v0/password/site", site)

With several seeds the secret is TH("authority/v0/password/multi", k1 || ... || kn): every seed is needed.
"""

import hashlib
import re
from urllib.parse import urlsplit

from . import keys as K
from .message import context_valid
from .secp import tagged_hash

SITE_TAG = 'authority/v0/password/site'
MULTI_TAG = 'authority/v0/password/multi'
TEXT_TAG = 'authority/v0/password/text'
LIST_TAG = 'authority/v0/password/list'
BRANCH = 3
NUMBER_MAX = 1023
ID = 6              # bytes of a mark that tells one key from another
LETTERS = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'     # base58: nothing looks like another
# Xk3mPq-9vRt2b-HnW8cd; for a site that takes no more than 16 characters, Xk3mPq9vRt2bHnW8, or Xk3mPq9vRt2bHnW! if it
# wants a symbol too.  A style never changes once it is in use: every password made with it would change.
LONG, PLAIN, SYMBOL = 'long', 'plain', 'symbol'
STYLES = {LONG: (0, 18), PLAIN: (1, 16), SYMBOL: (2, 15)}


def site_name(text: str) -> str:
    """The site in what a person typed or pasted, an address or a name: 'https://www.Shop.example/login' is
    'shop.example'.  ValueError if there is none."""
    text = text.strip()
    # the four letters that browsers keep apart, and that the older way to write a name in ASCII takes for others
    if not text or re.search(r'[\sß\u1e9eς\u200c\u200d]', text):
        raise ValueError('not a site')
    try:
        host = urlsplit(text if '://' in text else '//' + text).hostname or ''
        host = host.rstrip('.').encode('idna').decode('ascii').lower() if not host.isascii() else host.rstrip('.')
    except ValueError:      # UnicodeError too
        raise ValueError('not a site') from None
    host = host.removeprefix('www.') if host.count('.') > 1 else host
    if not context_valid(host) or not re.fullmatch(r'[a-z0-9_-]+(\.[a-z0-9_-]+)*', host):
        raise ValueError('not a site')
    return host


def _path(site: str, number: int) -> list:
    if not context_valid(site):
        raise ValueError('bad site')
    if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number <= NUMBER_MAX:
        raise ValueError('bad number')
    return [i | K.HARDENED for i in K.name_words(SITE_TAG, site) + [number]]


def _combine(secrets: list) -> bytes:
    if not 1 <= len(secrets) <= K.SLOTS_MAX:
        raise ValueError(f'1 to {K.SLOTS_MAX} seeds')
    return secrets[0] if len(secrets) == 1 else tagged_hash(MULTI_TAG, b''.join(secrets))


def below(branch, path: list) -> bytes:
    """The secret at a path of hardened steps below an everyday branch."""
    chain, secret = branch
    k = int.from_bytes(secret, 'big')
    if not 0 < k < K.N or len(chain) != 32 or len(secret) != 32:
        raise ValueError('bad everyday branch')
    for i in path:
        k, chain = K.ckd_priv(k, chain, i)
    return k.to_bytes(32, 'big')


def everyday_key(branches, site: str, number: int = 0) -> bytes:
    """What an everyday password is written from: `branches` are the everyday branches, one per seed."""
    path = _path(site, number)
    return _combine([below(b, path) for b in branches])


def device_key(seeds, identity: int, site: str, number: int = 0) -> bytes:
    """What the device gives for a device-only password."""
    path = [K.PURPOSE | K.HARDENED, K._index(identity, 'wallet') | K.HARDENED, BRANCH | K.HARDENED] + _path(site, number)
    return _combine([K.derive(s, path)[0].to_bytes(32, 'big') for s in seeds])


def list_key(branches) -> bytes:
    """What the list of sites is sealed with."""
    path = [i | K.HARDENED for i in K.name_words(LIST_TAG, '')]
    return _combine([below(b, path) for b in branches])


def key_id(branches) -> str:
    """A mark of an everyday key, for the list to name it by."""
    return hashlib.sha256(list_key(branches)).hexdigest()[:2 * ID]


def write(key: bytes, style: str = LONG) -> str:
    """The password itself.  The digits of a hash in base 58, taken again until there is a capital, a small letter and a
    digit, which many sites ask for."""
    code, length = STYLES[style]
    if len(key) != 32:
        raise ValueError('bad key')
    for attempt in range(256):
        v, out = int.from_bytes(tagged_hash(TEXT_TAG, key + bytes([code, attempt])), 'big'), ''
        for _ in range(length):
            v, d = divmod(v, 58)
            out = LETTERS[d] + out
        if all(re.search(c, out) for c in ('[A-Z]', '[a-z]', '[0-9]')):
            return {LONG: '-'.join(out[i:i + 6] for i in range(0, length, 6)), PLAIN: out, SYMBOL: out + '!'}[style]
    raise ValueError('bad key')     # never: the chance is far below 2^-900
