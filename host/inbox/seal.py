"""Sealing a message to the holder's key, so that only they can open it.  docs/INBOX.md section 3.

The server knows one thing about the holder: the everyday public key P that the recognizer keeps, which only
an owner signature can set or change.  The mail key is made from it in public, the way Taproot (BIP341)
tweaks a key:

  mail key M = P + t*G         t = TH("authority/inbox/v0/mailkey", P)
  its secret m = p + t         p the everyday private key, negated if P's full point has an odd y

so the server can seal to M with no message from the holder, and nobody can point the mail at another key
without the device.  Each message gets a key of its own:

  e random, E = e*G
  key = TH("authority/inbox/v0/seal", x(e*M) || x(E) || x(M))
  sealed = "AKM0" || generation (4 bytes) || x(E) || ChaCha20-Poly1305(key, nonce 0, first 40 bytes, message)

Points are x-only, as in BIP340.  The key is used once, so the nonce can be fixed.
"""

import os

from authority import aead
from authority.secp import G, N, int_from, lift_x, point_add, point_mul, tagged_hash, xbytes

MAILKEY_TAG = 'authority/inbox/v0/mailkey'
SEAL_TAG = 'authority/inbox/v0/seal'
MAGIC = b'AKM0'
HEAD_LEN = 40
OVERHEAD = HEAD_LEN + aead.TAG_LEN
_NONCE = bytes(12)


class SealError(ValueError):
    pass


def _lift(x: bytes):
    pt = lift_x(int_from(x)) if len(x) == 32 else None
    if pt is None:
        raise SealError('not a public key')
    return pt


def mail_pubkey(everyday_pk: bytes) -> bytes:
    """M (x-only) from the everyday public key."""
    t = int_from(tagged_hash(MAILKEY_TAG, everyday_pk))
    pt = point_add(_lift(everyday_pk), point_mul(G, t)) if t < N else None
    if pt is None:
        raise SealError('no mail key for this everyday key')     # chance about 2^-128
    return xbytes(pt)


def mail_seckey(everyday_sk: bytes) -> bytes:
    """m, whose public key is mail_pubkey of the everyday key's."""
    p = int_from(everyday_sk)
    if not 0 < p < N:
        raise SealError('bad everyday key')
    pt = point_mul(G, p)
    t = int_from(tagged_hash(MAILKEY_TAG, xbytes(pt)))
    m = ((p if pt[1] % 2 == 0 else N - p) + t) % N
    if t >= N or m == 0:
        raise SealError('no mail key for this everyday key')
    return m.to_bytes(32, 'big')


def _key(shared: bytes, e_pk: bytes, m_pk: bytes) -> bytes:
    return tagged_hash(SEAL_TAG, shared + e_pk + m_pk)


def seal(m_pk: bytes, generation: int, message: bytes, e: bytes = None) -> bytes:
    """`e` is for the tests' fixed vectors only: it must be random and never used twice."""
    k = int_from(e if e is not None else os.urandom(32)) % N
    if k == 0:
        raise SealError('bad one-time key')
    e_pk = xbytes(point_mul(G, k))
    head = MAGIC + generation.to_bytes(4, 'big') + e_pk
    key = _key(xbytes(point_mul(_lift(m_pk), k)), e_pk, m_pk)
    return head + aead.encrypt(key, _NONCE, head, message)


def generation_of(sealed: bytes) -> int:
    """The everyday generation it was sealed for."""
    if len(sealed) < OVERHEAD or sealed[:4] != MAGIC:
        raise SealError('not a sealed message')
    return int.from_bytes(sealed[4:8], 'big')


def unseal(m_sk: bytes, sealed: bytes) -> bytes:
    generation_of(sealed)
    m = int_from(m_sk)
    if not 0 < m < N:
        raise SealError('bad mail key')
    head, e_pk = sealed[:HEAD_LEN], sealed[8:HEAD_LEN]
    key = _key(xbytes(point_mul(_lift(e_pk), m)), e_pk, xbytes(point_mul(G, m)))
    try:
        return aead.decrypt(key, _NONCE, head, sealed[HEAD_LEN:])
    except aead.BadTag:
        raise SealError('it cannot be opened with this key, or it was changed')
