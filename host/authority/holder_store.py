"""The holder's secrets: the second factor that unlocks the device.

When a PIN is set the device makes a long random secret and hands it to this
computer, over a cable or by QR code and never by Bluetooth; at every unlock it
asks for it back.  The secret is kept here, in a JSON file {holder id (hex):
secret (hex)}, and nothing is on the internet.  Lose the file and the device
can only be restored from the seed words.

The file is 0600 in a directory made 0700, and every write replaces it
atomically (temp file, fsync, rename, fsync of the directory), because the
device is told the secret is safe only after save() returns.

The device keeps a tag of the secret, which this computer can make too and nobody else can.  With it the device
proves that it is the right one before anybody enters a PIN on it, and the secret goes back to it masked, so that
a device that only passes messages on cannot read it.  Answers of the device that carry a secret come sealed with it
(docs/DESIGN.md section 7).
"""

import json
import os
import re

from .secp import tagged_hash
from .system import write


class HolderFileError(Exception):
    pass


class NotOurDevice(HolderFileError):
    """The device did not prove that it made one of the secrets kept here.  Nothing was given to it."""

    def __init__(self):
        super().__init__('this is not a device this computer knows: do not enter a PIN on it.  If it is yours, it was '
                         'set up again or this computer was removed from it.  Then connect this computer again, or '
                         'restore the device from its seed words')


def tag(secret: bytes) -> bytes:
    return tagged_hash('authority/v0/holder/tag', secret)


def proof(secret: bytes, holder_id: bytes, host_nonce: bytes, device_nonce: bytes) -> bytes:
    """What the device answers to authority_prove."""
    return tagged_hash('authority/v0/holder/proof', tag(secret) + holder_id + host_nonce + device_nonce)


def masked(secret: bytes, holder_id: bytes, device_nonce: bytes, host_nonce: bytes) -> bytes:
    """The secret as it goes to the device at an unlock."""
    mask = tagged_hash('authority/v0/holder/mask', tag(secret) + holder_id + device_nonce + host_nonce)
    return bytes(a ^ b for a, b in zip(secret, mask, strict=True))


def answer_key(secret: bytes, holder_id: bytes, device_nonce: bytes, host_nonce: bytes) -> bytes:
    """What the device seals an answer with that has a secret in it.  Both nonces are new for each."""
    return tagged_hash('authority/v0/holder/answer', tag(secret) + holder_id + device_nonce + host_nonce)


class OneHolder:
    """A single secret, as the device client expects a holder file: ids(), get(id)."""

    def __init__(self, holder_id: bytes, secret: bytes):
        self._id, self._secret = holder_id, secret

    def ids(self) -> list:
        return [self._id]

    def get(self, holder_id: bytes):
        return self._secret if holder_id == self._id else None


class HolderFile:
    def __init__(self, path: str):
        self.path = path

    def _load(self) -> dict:
        try:
            with open(self.path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        except ValueError:
            raise HolderFileError(f'{self.path} is not valid JSON; not touching it')
        if not isinstance(data, dict) or not all(re.fullmatch('[0-9a-f]{32}', k) and isinstance(s, str) and re.fullmatch('[0-9a-f]{64}', s)
                                                 for k, s in data.items()):
            raise HolderFileError(f'{self.path} is not a holder file; not touching it')
        return data

    def ids(self) -> list:
        return [bytes.fromhex(k) for k in self._load()]

    def get(self, holder_id: bytes):
        """The secret for a holder id, or None."""
        s = self._load().get(holder_id.hex())
        return bytes.fromhex(s) if s else None

    def save(self, holder_id: bytes, secret: bytes):
        """Durably add a secret.  Returns only once it is on disk."""
        if len(holder_id) != 16 or len(secret) != 32:
            raise HolderFileError('a holder id is 16 bytes and a secret 32')
        data = self._load()
        data[holder_id.hex()] = secret.hex()
        self._write(data)

    def delete(self, holder_id: bytes):
        """Durably drop a holder's secret (nothing if it is not there)."""
        data = self._load()
        if data.pop(holder_id.hex(), None) is not None:
            self._write(data)

    def _write(self, data: dict):
        write(self.path, json.dumps(data, indent=1).encode())
