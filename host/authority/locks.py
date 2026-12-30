"""The key for one locked file (docs/LOCKS.md): a program that has files can lock one with a key that only the seed gives, one
at a time, each approved on the device.

  m/P'/w'/6'/h0'/h1'/h2'/h3',  hi = be32(h[4i:4i+4]) & 0x7fffffff
  h = TH("authority/v0/lock/file", len(name) || name || id || len(label) || label)

The label is in the path, so that a computer that shows another one than the file's gets a key that opens nothing.
"""

from . import keys as K
from .message import context_valid, message_valid
from .secp import tagged_hash

FILE_TAG = 'authority/v0/lock/file'
MULTI_TAG = 'authority/v0/lock/multi'
KEY_TAG = 'authority/v0/lock/key'
BRANCH = 6
ID = 16
LABEL_MAX = 60


def label_valid(label) -> bool:
    return isinstance(label, str) and len(label) <= LABEL_MAX and message_valid(label)


def file_hash(name: str, file: bytes, label: str) -> bytes:
    if not context_valid(name) or not isinstance(file, bytes) or len(file) != ID or not label_valid(label):
        raise ValueError('bad name, id or label')
    return tagged_hash(FILE_TAG, bytes([len(name)]) + name.encode() + file + bytes([len(label)]) + label.encode())


def file_key(seeds, identity: int, name: str, file: bytes, label: str) -> bytes:
    """What the device gives, from the seeds in slot order."""
    h = file_hash(name, file, label)
    path = [i | K.HARDENED for i in (K.PURPOSE, K._index(identity, 'wallet'), BRANCH, *K.words_of(h))]
    secrets = [K.derive(s, path)[0].to_bytes(32, 'big') for s in seeds]
    if not 1 <= len(secrets) <= K.SLOTS_MAX:
        raise ValueError(f'1 to {K.SLOTS_MAX} seeds')
    return tagged_hash(KEY_TAG, secrets[0] if len(secrets) == 1 else tagged_hash(MULTI_TAG, b''.join(secrets)))
