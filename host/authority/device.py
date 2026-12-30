"""Talk to the device over USB serial, Bluetooth LE, or TCP (the libjade daemon).

The wire format is the firmware's CBOR RPC: each request is a CBOR map
{id, method, params}; each reply is {id, result} or {id, error}.  The
device may also send {log: ...} messages, which are passed to a callback.

No third-party packages: serial uses termios directly (Linux/macOS) or
kernel32 (Windows, authority/winserial.py); Bluetooth
uses a kernel L2CAP socket (Linux only, authority/ble.py).
"""

import errno
import hashlib
import hmac
import os
import select
import socket
import sys
import time
from typing import NamedTuple

from . import aead, cbor
from .secp import ae_host_commit, ae_host_verify, ecdsa_host_commit, ecdsa_host_verify, is_xonly_pubkey, parse_compressed
from . import hashsig, locks, passkeys, passwords, plc, screen
from . import protocol as P
from .holder_store import HolderFileError, NotOurDevice, answer_key, masked, proof
from .keys import EVERYDAY_LEN, INDEX_MAX, key_set, replace_hash
from .message import MessageError, check, context_valid, message_hash


LIST_PART, LIST_MAX = 2048, 28608     # of the list of sites the device carries (main/list_store.h)
MANY_AT_ONCE = 30     # rows of contacts, or curve signatures for them, in one message


class DeviceError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(f'{message} (code {code})')
        self.code = code
        self.message = message
        self.data = data


class CableNeeded(DeviceError):
    """A new computer gets its secret over a cable or by QR code, as there is nothing yet to seal it with.  Whoever records it
    on its way through the air, and breaks the curve that Bluetooth pairs with, could open everything that is sealed with it."""

    def __init__(self):
        super().__init__(0, 'connect the cable for this')
        self.args = ('connect the cable for this.  After that the device also works over Bluetooth',)


class SignatureWrong(DeviceError):
    """A hash-based signature came out wrong on the device, which then sent nothing of it (docs/DESIGN.md section 8).  Whatever
    had already come of the exchange is thrown away, and a new one is complete by itself."""


class KeyMismatch(DeviceError):
    """The device answered an owner action with keys other than the ones expected for some signers (a seed
    replaced on the device that the recognizer has not been told about).  `signers` are the positions, in the
    list of slots asked for, of the signers whose keys differ.  Nothing was signed."""

    def __init__(self, what, signers):
        super().__init__(0, f'device used an unexpected {what} (a seed replaced here and not swapped there, or a '
                            'mistyped passphrase: a wrong one gives another valid seed, not an error)')
        self.signers = list(signers)


class SignupResult(NamedTuple):
    """What the device derived and signed for an account: the keys it named in the statement, one pair per
    slot in slot order, the threshold, the key set they make, the everyday key, and the signatures of the
    signers (in the order they were asked)."""
    keys: list
    threshold: int
    key_set: bytes
    everyday: bytes
    signatures: list

    @property
    def owner(self) -> bytes:
        return self.keys[0][0]

    @property
    def hash_owner(self) -> bytes:
        return self.keys[0][1]

    @property
    def signature(self) -> 'OwnerSignature':
        return self.signatures[0]


class OwnerSignature(NamedTuple):
    """An owner signature: BIP340 and hash-based, over the same hash.  A
    recognizer requires both (message.verify_owner)."""
    sig: bytes
    hash_sig: bytes


USER_CANCELLED = -32000
TOO_OFTEN = -32004      # the list was rewritten so many times that it has to wait (main/write_limit.h)
DAMAGED = -32600
# What may be asked of a device that has not proved itself: nothing in the answers is relied on.  auth_user() and
# _holder_exchange() look after their own messages.
UNPROVED = ('get_version_info', 'add_entropy', 'logout', 'cancel', 'auth_user', 'authority_holder', 'authority_prove')
# their answers carry a secret, or in the case of the watch-only key what recognizes a person at every site
SEALED = 'authority_get_watchonly', 'authority_get_everyday', 'authority_get_password', 'authority_get_lock'
UNREAD_ID = '00'  # the id of the device's reply to bytes it could not read
UNREAD_S = 5  # it gives up on a partial request after at most 3 seconds
REPEAT_ID = 'again-'
REPEATS_MAX = 5
QUIET_S = 0.5  # the device writes a message in one go: after this long, what is not whole is damaged
SUM = b'\x63sum\x44'


def _sum(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]


def framed(msg: dict) -> bytes:
    """A message as it goes over the line: with "sum" as its first entry, the first 4 bytes of the double SHA-256 of
    the message without it, as Bitcoin's own messages have (docs/DESIGN.md section 7)."""
    data = cbor.encode(msg)
    return bytes([data[0] + 1]) + SUM + _sum(data) + data[1:]


def sum_ok(raw: bytes) -> bool:
    """False for a message that carries a checksum and is not what it was made for."""
    n = 1 + len(SUM)
    return raw[1:n] != SUM or raw[n:n + 4] == _sum(bytes([raw[0] - 1]) + raw[n + 4:])
ONE_SEED = (1,)


class MoveResult(NamedTuple):
    """What the device derived and signed for an account that moves to its keys: as SignupResult, `signatures` for the
    new keys (in the order of the slots asked for) and `old_signatures` for the keys the account has now (likewise)."""
    keys: list
    threshold: int
    key_set: bytes
    everyday: bytes
    signatures: list
    old_signatures: list


def old_slots(old, slots) -> tuple:
    """The signers (a subset of `slots`, once each) that sign with their old seed, in ascending order."""
    ok = isinstance(old, (tuple, list)) and all(isinstance(x, int) and not isinstance(x, bool) for x in old)
    if not ok or len(set(old)) != len(old) or not set(old) <= set(slots):
        raise MessageError(f'the old seeds are some of the signers {tuple(slots)!r}, once each: {old!r}')
    return tuple(sorted(old))


def signing_slots(slots) -> tuple:
    """The slots an owner action is signed by (docs/PROTOCOL.md section 2), one signature per slot: distinct
    slots of 1 to 15.  The device checks that they are exactly its threshold and that it holds them."""
    ok = isinstance(slots, (tuple, list)) and 1 <= len(slots) <= P.SLOTS_MAX and all(
        isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= P.SLOTS_MAX for x in slots)
    if not ok or len(set(slots)) != len(slots):
        raise MessageError(f'the signers are 1 to {P.SLOTS_MAX} distinct slots of 1 to {P.SLOTS_MAX}: {slots!r}')
    return tuple(slots)


class DeviceBusy(DeviceError):
    """Another program has the port open."""


def open_port(path: str) -> int:
    try:
        return os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError as e:
        if sys.platform == 'darwin' and e.errno == errno.EBUSY:
            raise DeviceBusy(0, 'another program is using the device') from None
        raise


def read_port(fd: int, timeout: float) -> bytes:
    if not select.select([fd], [], [], timeout)[0]:
        return b''
    data = os.read(fd, 4096)
    if not data and sys.platform == 'darwin':
        raise OSError(errno.ENXIO, 'the device was unplugged')
    return data


def claim_port(fd: int, wait: float = 3):
    """Hold a port against our other programs until it is closed: two readers would take each other's replies."""
    import fcntl
    end = time.monotonic() + wait
    while True:
        try:
            return fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= end:
                raise DeviceBusy(0, 'another program is using the device') from None
            time.sleep(0.05)


class _Serial:
    def __init__(self, path: str, baud: int = 115200):
        self.fd = open_port(path)
        try:
            claim_port(self.fd)
            self._set_up(baud)
        except BaseException:
            os.close(self.fd)
            raise

    def _set_up(self, baud: int):
        import termios
        import tty
        tty.setraw(self.fd)
        attrs = termios.tcgetattr(self.fd)
        speed = getattr(termios, f'B{baud}')
        attrs[4] = attrs[5] = speed
        attrs[2] |= termios.CLOCAL | termios.CREAD
        attrs[2] &= ~termios.HUPCL  # don't drop DTR (and reset the board) on close
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def write(self, data: bytes):
        view = memoryview(data)
        while view:
            select.select([], [self.fd], [], 5)
            n = os.write(self.fd, view)
            view = view[n:]

    def read(self, timeout: float) -> bytes:
        return read_port(self.fd, timeout)

    def close(self):
        os.close(self.fd)


class _Tcp:
    def __init__(self, host: str, port: int):
        self.s = socket.create_connection((host, port), timeout=10)

    def write(self, data: bytes):
        self.s.sendall(data)

    def read(self, timeout: float) -> bytes:
        r, _, _ = select.select([self.s], [], [], timeout)
        if not r:
            return b''
        data = self.s.recv(4096)
        if not data:
            raise ConnectionError('device closed the connection')
        return data

    def close(self):
        self.s.close()


class Device:
    def __init__(self, transport, on_log=None, on_noise=None):
        self.t = transport
        self.buf = b''
        # Not from 1: over QR the device goes on showing its last answer, and the next program must not take it for its own
        self.next_id = int.from_bytes(os.urandom(6), 'big')
        self.hurt = False       # something arrived that was no message
        self.heard = 0.0        # when anything last arrived
        self.waiting = None     # the id of the request whose reply is due, and its length
        self.sent = 0
        self.repeats = self.repeat_sent = 0
        self.on_log = on_log
        self.on_noise = on_noise
        # A message over QR is two codes held up by hand, so the proof is left out there.  The secret is masked anyway.
        self.by_hand = getattr(transport, 'by_hand', False)
        self.bluetooth = getattr(transport, 'bluetooth', False)
        self.holder, self.proved = None, False
        self.shared = None      # (id, secret) of the holder that this device has shown it knows, for sealed answers

    @classmethod
    def serial(cls, path: str = '/dev/ttyUSB0', **kw):
        if sys.platform == 'win32':
            from .winserial import Port
            return cls(Port(path), **kw)
        return cls(_Serial(path), **kw)

    @classmethod
    def tcp(cls, host: str = 'localhost', port: int = 30121, **kw):
        return cls(_Tcp(host, port), **kw)

    @classmethod
    def ble(cls, address: str, address_type: str = 'random', **kw):
        """Bluetooth LE to a device already paired with BlueZ (see ble.py).
        The firmware's own address type is random."""
        from . import ble
        return cls(ble.connect(address, address_type), **kw)

    def close(self):
        self.t.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()

    # -- framing --------------------------------------------------------

    def _noise(self, data: bytes):
        if self.on_noise:
            self.on_noise(data)

    def _take(self):
        """The next message in what has arrived, or None.  Sets `hurt` if something there was not one."""
        while self.buf:
            # Every message is a CBOR map.  Anything else at the front is
            # noise (boot or panic text on the same UART); skip it, or a
            # stray byte that reads as a huge length would swallow the
            # replies behind it.
            i = 0
            while i < len(self.buf) and not 0xa0 <= self.buf[i] <= 0xbb:
                i += 1
            if i:
                self._noise(self.buf[:i])
                self.buf, self.hurt = self.buf[i:], True
                continue
            try:
                msg, used = cbor.decode_prefix(self.buf)
            except EOFError:
                return None  # need more bytes
            except (cbor.CborError, UnicodeDecodeError, ValueError):
                self._noise(self.buf[:1])
                self.buf, self.hurt = self.buf[1:], True  # resync past noise
                continue
            raw, self.buf = self.buf[:used], self.buf[used:]
            if not isinstance(msg, dict):
                continue
            # Behind something damaged only a checksum tells a message from a piece of one: the bytes of the damaged
            # one's own checksum can look like the head of a shorter message that has none.
            if 'id' in msg and sum_ok(raw) and ('sum' in msg or not self.hurt):
                msg.pop('sum', None)
                return msg
            if 'log' in msg and self.on_log:
                log = msg['log']
                self.on_log(log.decode(errors='replace') if isinstance(log, bytes) else str(log))
            elif 'log' not in msg:
                self._noise(raw)
                self.hurt = True  # a damaged reply, or a piece of one
        return None

    def _ask_again(self):
        """Something arrived damaged while a reply was due.  It may have been the reply, which the device keeps for a
        few seconds: ask for that, not for the thing itself, which must not be done twice."""
        if self.waiting is None:
            return
        self.repeats += 1
        if self.repeats > REPEATS_MAX:
            raise DeviceError(-32600, 'the answer was damaged on its way from the device. If you approved something there, it may have been done: '
                              'look before you do it again')
        # never as long as the request, so that a rejection says which of the two it is about
        rid = REPEAT_ID + str(self.repeats)
        data = framed({'id': rid, 'method': 'repeat', 'params': {'id': self.waiting}})
        if len(data) == self.sent:
            data = framed({'id': rid + '.', 'method': 'repeat', 'params': {'id': self.waiting}})
        self.repeat_sent = len(data)
        self.t.write(data)

    def _read_message(self, timeout: float):
        deadline = time.monotonic() + timeout
        while True:
            msg = self._take()
            if msg is not None:
                e = msg['error'] if isinstance(msg.get('error'), dict) else {}
                rejected = e.get('data') if msg['id'] == UNREAD_ID or e.get('code') == DAMAGED else None
                if self.repeat_sent and isinstance(rejected, bytes) and rejected != str(self.sent).encode():
                    self.repeat_sent = 0
                    self._ask_again()  # that request was damaged itself, and this may be about a piece of it
                    continue
                if str(msg['id']).startswith(REPEAT_ID):
                    self.repeats = self.repeat_sent = 0  # there was no reply yet: the noise was something else
                    continue
                return msg
            left = deadline - time.monotonic()
            unclear = bool(self.buf) or self.hurt
            if left <= 0 and not unclear:
                raise TimeoutError('no reply from device')
            got = self.t.read(min(left, 0.5) if not unclear else 0.1)
            if got:
                self.buf += got
                self.heard = time.monotonic()
            elif unclear and time.monotonic() - self.heard >= QUIET_S:
                if self.buf:  # cut short, or a length that was damaged: look behind its first byte
                    self._noise(self.buf[:1])
                    self.buf, self.hurt = self.buf[1:], True
                else:
                    self.hurt = False
                    self._ask_again()

    def send(self, rid: str, method: str, params=None) -> bytes:
        """Write a request without waiting; the reply is due from _read_message()."""
        data = framed({'id': rid, 'method': method} | ({} if params is None else {'params': params}))
        self.waiting, self.sent, self.repeats, self.repeat_sent = rid, len(data), 0, 0
        self.t.write(data)
        return data

    def call(self, method: str, params=None, timeout: float = 600):
        if self.holder is not None and not self.proved and method not in UNPROVED:
            self.prove()
        if method in SEALED and self.shared:
            return self._sealed(method, params, timeout)
        return self._call(method, params, timeout)

    def _sealed(self, method: str, params, timeout: float):
        """A request whose answer carries a secret.  It comes sealed with what this computer and the device share."""
        (hid, secret), nonce = self.shared, os.urandom(32)
        r = self._call(method, dict(params or {}, holder=hid, nonce=nonce), timeout)
        theirs, sealed = (r.get('nonce'), r.get('sealed')) if isinstance(r, dict) else (None, None)
        if not (isinstance(theirs, bytes) and len(theirs) == 32 and isinstance(sealed, bytes)):
            raise DeviceError(0, 'the device did not seal its answer: update its firmware')
        try:
            return cbor.decode(aead.decrypt(answer_key(secret, hid, theirs, nonce), bytes(12), method.encode(), sealed))
        except ValueError:
            raise DeviceError(0, 'the answer was changed on its way from the device: nothing was taken') from None

    def _call(self, method: str, params, timeout: float):
        self.next_id += 1
        rid = str(self.next_id)
        unread, again = 0, 0
        data = self.send(rid, method, params)
        deadline = time.monotonic() + timeout
        try:
            while True:
                left = deadline - time.monotonic()
                try:
                    reply = self._read_message(min(left, UNREAD_S) if unread else left)
                except TimeoutError:
                    if unread:
                        raise DeviceError(-32600, 'the request was damaged on its way to the device: try again') \
                            from None
                    raise
                if reply.get('id') == UNREAD_ID and isinstance(reply.get('error'), dict):
                    # Bytes the device could not read as a request: the serial line has no checksum, and has been seen
                    # to change one.  If they are exactly ours then nothing was done with them, and they can be sent
                    # again.
                    n = reply['error'].get('data')
                    unread += int(n) if isinstance(n, bytes) and n.isdigit() else 0
                    if unread == len(data) and again < 2:
                        unread, again = 0, again + 1
                        self.t.write(data)
                    elif unread > len(data):
                        unread = 0  # left over from something else
                    continue
                if reply.get('id') != rid:
                    continue  # stale reply to an earlier, abandoned request
                if 'error' in reply:
                    e = reply['error'] if isinstance(reply['error'], dict) else {}
                    # nobody reads the words of one that has yet to prove that it is ours: they may be a look-alike's
                    known = self.holder is None or self.proved or self.by_hand
                    raise DeviceError(e.get('code'), e.get('message') if known else 'no reason given', e.get('data'))
                return reply.get('result')
        finally:
            self.waiting = None

    def awake(self, tries: int = 6):
        """Waits for a board that was plugged in just now.  What it is told in its first second is lost."""
        for i in range(tries):
            try:
                self.call('get_version_info', {'nonblocking': True}, timeout=1.5)
                return self
            except TimeoutError:
                if i == tries - 1:
                    raise

    # -- device methods -------------------------------------------------

    def expect(self, holder):
        """From now on this has to be a device that made one of the secrets in `holder` (a HolderFile): it is made to
        prove that before anything of it is believed, once for this connection and again before a PIN is entered."""
        self.holder, self.proved, self.shared = holder, False, None
        return self

    def prove(self, holder=None, timeout: float = 10):
        """Have the device prove that it knows a secret in `holder` (default: the one it was opened with).  A look-alike
        cannot, whatever it claims to be: NotOurDevice.  HolderFileError if there is no secret here to ask with."""
        holder = holder if holder is not None else self.holder
        if self.by_hand:
            self.proved = True
            return
        self.proved, self.shared = False, None
        ids = holder.ids() if holder is not None else []
        if not ids:
            raise HolderFileError('this computer has no unlock secret for the device: do not enter a PIN on it')
        for hid in ids:
            secret = holder.get(hid)
            if secret is None:
                continue
            for _ in range(3):
                nonce = os.urandom(32)
                try:
                    r = self.call('authority_prove', {'id': hid, 'nonce': nonce}, timeout)
                    break
                except DeviceError as e:
                    r = None    # it does not know this one, or it says so
                    if e.code != DAMAGED:       # on the way there, which happens
                        break
            theirs, shown = (r.get('nonce'), r.get('proof')) if isinstance(r, dict) else (None, None)
            if isinstance(theirs, bytes) and len(theirs) == 32 and isinstance(shown, bytes) \
                    and hmac.compare_digest(shown, proof(secret, hid, nonce, theirs)):
                self.proved, self.shared = True, (hid, secret)
                return
        raise NotOurDevice

    def version_info(self):
        return self.call('get_version_info', timeout=10)

    def add_entropy(self, entropy: bytes):
        return self.call('add_entropy', {'entropy': entropy})

    def auth_user(self, network: str = 'mainnet', epoch=None, holder=None, timeout: float = 600, new: bool = False,
                  asking=lambda: None):
        """Unlock the device (PIN on the device), or set its PIN the first time.

        'holder' is a HolderFile: the device's second factor, a secret kept
        here.  When a PIN is set the device sends a new secret, which is saved
        to the file BEFORE the device is told it is stored; at unlock the device
        offers its holders' ids and is sent the secret of one this computer
        holds, masked.  The device checks it
        before it counts a PIN attempt, so nothing this computer sends can use
        up the user's attempts.  Returns the final result, as the device
        replies to the last message of the exchange.

        The device has to prove itself first (prove), or nobody is asked for a
        PIN: `asking` is called once it has.  Only one that has no PIN yet
        cannot.  It is taken for new if this computer has no secret at all, and
        otherwise only with `new`, as a look-alike would claim to be new too.
        Only then is a secret taken from it."""
        first = holder is not None and not holder.ids()
        if not new and (not first or self.by_hand or self.version_info().get('JADE_HAS_PIN')):
            self.prove(holder)
        else:
            self.proved, self.shared = False, None
            if self.bluetooth:
                raise CableNeeded
        asking()
        result = self.call('auth_user', {'network': network, 'epoch': int(time.time()) if epoch is None else epoch},
                           timeout)
        return self._holder_exchange(result, holder, timeout, new or first)

    def _holder_exchange(self, result, holder, timeout, new: bool):
        """Answer the device's holder requests until it gives a final result.  `new`: it is to make a secret for this
        computer.  Else none is taken, and one that is here is never changed."""
        while isinstance(result, dict) and ('holder_store' in result or 'holder_get' in result):
            if holder is None:
                self._cancel_holder()
                raise HolderFileError('the device wants its holder secret but no holder file was given')
            if 'holder_store' in result:
                req = result['holder_store']
                try:
                    hid, secret = req['id'], req['secret']
                except (TypeError, KeyError):
                    hid = secret = None
                if not (isinstance(hid, bytes) and len(hid) == 16 and isinstance(secret, bytes) and len(secret) == 32):
                    self._cancel_holder()
                    raise DeviceError(0, 'bad holder_store request')
                if not new or holder.get(hid) not in (None, secret):
                    self._cancel_holder()
                    raise NotOurDevice
                holder.save(hid, secret)  # on disk before the device is told
                self.shared = hid, secret
                result = self.call('authority_holder', {'id': hid, 'stored': True}, timeout)
            else:
                if not self.proved:     # it was taken for a new one, and wants the secret of one that is not
                    self._cancel_holder()
                    raise NotOurDevice
                req = result['holder_get']
                ids, theirs = (req.get('ids'), req.get('nonce')) if isinstance(req, dict) else (None, None)
                if not (isinstance(ids, list) and ids and all(isinstance(i, bytes) and len(i) == 16 for i in ids)
                        and isinstance(theirs, bytes) and len(theirs) == 32):
                    self._cancel_holder()
                    raise DeviceError(0, 'bad holder_get request')
                for hid in ids:  # the first holder we hold a secret for
                    secret = holder.get(hid)
                    if secret is not None:
                        break
                else:
                    self._cancel_holder()
                    raise HolderFileError(
                        f'no secret in {holder.path} for any of this device\'s holders '
                        f'({", ".join(i.hex() for i in ids)}): this computer cannot unlock it.  Use another holder, '
                        'or restore the device from its seed words (and set a new PIN).')
                nonce, self.shared = os.urandom(32), (hid, secret)
                result = self.call('authority_holder', {'id': hid, 'nonce': nonce,
                                                        'secret': masked(secret, hid, theirs, nonce)}, timeout)
        return result

    def add_holder(self, holder, timeout: float = 600):
        """Add a holder (this computer, or a second one): the device asks you to confirm and to enter
        the PIN on it, then sends a new secret, which is saved to 'holder' (a HolderFile) BEFORE the
        device is told it is stored.  The device must be unlocked.  Returns the new holder's id."""
        if self.bluetooth:
            raise CableNeeded
        before = set(holder.ids()) if holder is not None else set()
        if not self._holder_exchange(self.call('authority_add_holder', None, timeout), holder, timeout, True):
            raise DeviceError(0, 'the device did not add a holder')
        (new,) = set(holder.ids()) - before
        return new

    def remove_holder(self, holder_id: bytes, timeout: float = 600):
        """Remove a holder by id (the device asks you to confirm); the last one cannot be removed."""
        return self.call('authority_remove_holder', {'id': holder_id}, timeout)

    def list_holders(self):
        """The ids of the holders that can unlock the device."""
        return self.call('authority_list_holders', timeout=10)['ids']

    def _cancel_holder(self):
        """Tell a device waiting for the holder exchange that we are giving up (it sends no reply)."""
        self.next_id += 1
        self.t.write(framed({'id': str(self.next_id), 'method': 'cancel'}))

    def debug_set_mnemonic(self, mnemonic: str, passphrase=None, temporary=False, mnemonics=None, threshold=None,
                           device_only=None, passphrases=None, old=None, origin=None):
        """Debug builds only: load a test seed without PIN setup.  `mnemonics` (the words of slots 2 and up)
        with `threshold` loads a key set of n = 1 + len(mnemonics) seeds; `device_only` lists the slots kept
        on the device only; `passphrases` has a text for each of slots 2 and up ("" for none).  `old` is a list
        of (slot, words): the old seed of a slot (also with one seed).  `origin` is where the first seed comes from."""
        params = {'mnemonic': mnemonic, 'passphrase': passphrase, 'temporary_wallet': temporary}
        if mnemonics:
            params.update(mnemonics=list(mnemonics), threshold=threshold)
            if device_only:
                params['device_only'] = list(device_only)
            if passphrases:
                params['passphrases'] = list(passphrases)
        if old:
            params['old'] = [[slot, words] for slot, words in old]
        if origin:
            params['origin'] = origin
        return self.call('debug_set_mnemonic', params)

    @staticmethod
    def _base(wallet: int) -> dict:
        if not (isinstance(wallet, int) and 0 <= wallet <= INDEX_MAX):
            raise MessageError('invalid wallet')
        return {'wallet': wallet} if wallet else {}

    def seed_marks(self):
        """([mark of each seed], {slot: mark of its old seed}), in hex: the seeds are known again by them."""
        r = self.call('authority_get_keyset', timeout=10)
        try:
            now, old = r['marks'], dict(zip(r['old'], r['old_marks'], strict=True))
            if len(now) != r['slots'] or any(len(bytes(m)) != 8 for m in [*now, *old.values()]):
                raise ValueError('marks')
            return [m.hex() for m in now], {slot: m.hex() for slot, m in old.items()}
        except (TypeError, KeyError, ValueError, AttributeError):
            raise DeviceError(0, 'bad key set reply') from None

    def seed_origins(self):
        """(where each seed comes from, {slot: the same of its old seed}), as numbers (docs/DESIGN.md, section 6).  Older
        firmware does not say it, and what is not understood is not known either: 0."""
        r = self.call('authority_get_keyset', timeout=10)
        try:
            now, old = ([v if v in (2, 3, 16, 18, 19) else 0 for v in bytes(r.get(k, b''))] for k in ('origins', 'old_origins'))
            return (now if len(now) == r['slots'] else [0] * r['slots'],
                    dict(zip(r['old'], old if len(old) == len(r['old']) else [0] * len(r['old']))))
        except (TypeError, KeyError, ValueError, AttributeError):
            raise DeviceError(0, 'bad key set reply') from None

    def words_checked(self) -> bool:
        """Whether the words of every seed that has a paper were typed back on the device since it was unlocked (Options, Device,
        Check paper).  A seed that is only on the device has none, and a key set of such seeds can't be checked."""
        r = self.call('authority_get_keyset', timeout=10)
        try:
            papers = set(range(1, r['slots'] + 1)) - set(r['device_only'])
            return bool(papers) and papers <= set(r.get('checked', ()))
        except (TypeError, KeyError):
            raise DeviceError(0, 'bad key set reply') from None

    def key_set_info(self):
        """(slots n, threshold m, [device-only slots], [slots with an old seed]): the key set the device holds.
        No key, so the device shows nothing for it."""
        r = self.call('authority_get_keyset', timeout=10)
        try:
            n, m, only, old = r['slots'], r['threshold'], r['device_only'], r['old']
        except (TypeError, KeyError):
            raise DeviceError(0, 'bad key set reply')
        if not (isinstance(n, int) and 1 <= n <= P.SLOTS_MAX and isinstance(m, int) and 1 <= m <= n
                and isinstance(only, list) and all(isinstance(x, int) and 1 <= x <= n for x in only)
                and isinstance(old, list) and all(isinstance(x, int) and 1 <= x <= n for x in old)
                and len(set(old)) == len(old)):
            raise DeviceError(0, 'bad key set reply')
        return n, m, only, old

    def _shown(self, slots, old) -> dict:
        """What the pages of a request depend on beyond its text: nothing without an old seed (its request is the
        same as ever); with one, the key set and who signs, so the page naming the old seeds is checked too."""
        old = old_slots(old, signing_slots(slots))
        if not old:
            return {}
        n, m = self.key_set_info()[:2]
        return dict(slots=n, threshold=m, signers=tuple(slots), old=old)

    @staticmethod
    def _slot_params(slot: int) -> dict:
        if not (isinstance(slot, int) and not isinstance(slot, bool) and 1 <= slot <= P.SLOTS_MAX):
            raise MessageError('invalid slot')
        return {'slot': slot} if slot != 1 else {}

    def get_owner_keys(self, context: str, wallet: int = 0, slot: int = 1, old: bool = False):
        """The owner key pair of the seed in a slot (default 1) for a context (the device asks first):
        (curve key, hash-based key).  A recognizer stores both.  `old`: of the slot's old seed."""
        if not context_valid(context):
            raise MessageError('invalid context')
        extra = {'old': True} if old else {}
        r = self.call('authority_get_pubkey',
                      dict(self._base(wallet), context=context, **self._slot_params(slot), **extra))
        try:
            pk, hpk = r['pubkey'], r['hash_pubkey']
        except (TypeError, KeyError):
            raise DeviceError(0, 'bad pubkey reply')
        if not (isinstance(pk, bytes) and is_xonly_pubkey(pk) and isinstance(hpk, bytes)
                and len(hpk) == hashsig.PK_LEN):
            raise DeviceError(0, 'bad pubkey reply')
        return pk, hpk

    def get_pubkey(self, context: str, wallet: int = 0, slot: int = 1, old: bool = False) -> bytes:
        """The owner's curve key for a context."""
        return self.get_owner_keys(context, wallet, slot, old)[0]

    def get_watchonly(self, wallet: int = 0, slot: int = 1):
        """The watch-only key of the seed in a slot (default 1): (chain code, 33-byte public key)."""
        return self._watchonly(wallet, slot)[:2]

    def get_contacts_key(self, wallet: int, slot: int = 1):
        """For a wallet with contacts (docs/PROTOCOL.md section 15): (chain code, 33-byte public key, hash_owner)."""
        cc, pk, hash_owner = self._watchonly(wallet, slot)
        if not isinstance(hash_owner, bytes) or len(hash_owner) != hashsig.PK_LEN:
            raise DeviceError(0, 'bad watch-only reply')
        return cc, pk, hash_owner

    def _watchonly(self, wallet: int, slot: int):
        r = self.call('authority_get_watchonly', dict(self._base(wallet), **self._slot_params(slot)))
        try:
            cc, pk = r['chain_code'], r['pubkey']
            parse_compressed(pk)
        except (TypeError, KeyError, ValueError):
            raise DeviceError(0, 'bad watch-only reply')
        if not isinstance(cc, bytes) or len(cc) != 32:
            raise DeviceError(0, 'bad watch-only reply')
        return cc, pk, r.get('hash_owner')

    def get_everyday_branches(self, generation: int, wallet: int = 0):
        """The everyday branches of a generation, one per seed in slot order: [(chain code, private key)].
        The everyday key for a context needs all of them (keys.everyday_seckey_from_branches)."""
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')
        r = self.call('authority_get_everyday', dict(self._base(wallet), generation=generation))
        try:
            if isinstance(r, dict) and 'branches' in r:
                branches = [(cc, k) for cc, k in r['branches']]
            else:
                branches = [(r['chain_code'], r['privkey'])]
        except (TypeError, KeyError, ValueError):
            raise DeviceError(0, 'bad everyday reply')
        if not (1 <= len(branches) <= P.SLOTS_MAX and all(isinstance(cc, bytes) and len(cc) == 32
                                                         and isinstance(k, bytes) and len(k) == 32
                                                         for cc, k in branches)):
            raise DeviceError(0, 'bad everyday reply')
        return branches

    def get_password_key(self, site: str, number: int = 0, wallet: int = 0, old: bool = False,
                         seeds: int = None) -> bytes:
        """What a device-only password is written from (passwords.write).  `old`: as before a seed was replaced.
        `seeds`: how many seeds the device had when the password was made, if some were added since; without it the
        password is made of all there are now."""
        if not context_valid(site) or not (isinstance(number, int) and 0 <= number <= passwords.NUMBER_MAX):
            raise MessageError('invalid site or number')
        if seeds is not None and not (isinstance(seeds, int) and 1 <= seeds <= P.SLOTS_MAX):
            raise MessageError('invalid number of seeds')
        r = self.call('authority_get_password', dict(self._base(wallet), site=site, number=number,
                                                     **({'old': True} if old else {}),
                                                     **({'seeds': seeds} if seeds is not None else {})))
        key = r.get('key') if isinstance(r, dict) else None
        if not isinstance(key, bytes) or len(key) != 32:
            raise DeviceError(0, 'bad password reply')
        return key

    def get_lock_key(self, name: str, file: bytes, label: str, wallet: int = 0, old: bool = False, seeds: int = None) -> bytes:
        """The key of one file that a program has locked (docs/LOCKS.md).  `old` and `seeds` as for a password."""
        locks.file_hash(name, file, label)
        if seeds is not None and not (isinstance(seeds, int) and 1 <= seeds <= P.SLOTS_MAX):
            raise MessageError('invalid number of seeds')
        r = self.call('authority_get_lock', dict(self._base(wallet), name=name, id=file, label=label,
                                                 **({'old': True} if old else {}),
                                                 **({'seeds': seeds} if seeds is not None else {})))
        key = r.get('key') if isinstance(r, dict) else None
        if not isinstance(key, bytes) or len(key) != 32:
            raise DeviceError(0, 'bad reply for a file')
        return key

    def new_passkey(self, site: str, exclude=(), wallet: int = 0):
        """(id, public key) of a new passkey for a site (docs/PASSKEYS.md).  The public key is None if one of the ids in
        `exclude` is this device's: the account has one, and no other was made."""
        r = self._passkey('authority_new_passkey', site, wallet, {'exclude': list(exclude)[:passkeys.IDS_MAX]})
        pubkey = r.get('pubkey')
        if pubkey is None and r['id'] not in exclude or pubkey is not None and (not isinstance(pubkey, bytes) or len(pubkey) != 64):
            raise DeviceError(0, 'bad passkey reply')
        return r['id'], pubkey

    def use_passkey(self, site: str, ids, client_hash: bytes, wallet: int = 0):
        """Sign in with the first of these passkeys that this device made: (id, authenticator data, signature)."""
        r = self._passkey('authority_use_passkey', site, wallet, {'ids': list(ids), 'client_hash': client_hash})
        data, sig = r.get('data'), r.get('signature')
        if r['id'] not in ids or not isinstance(sig, bytes) or not isinstance(data, bytes) \
                or data != hashlib.sha256(site.encode()).digest() + bytes([passkeys.FLAGS]) + bytes(4):
            raise DeviceError(0, 'bad passkey reply')
        return r['id'], data, sig

    def _passkey(self, method: str, site: str, wallet: int, params: dict) -> dict:
        if not context_valid(site):
            raise MessageError('invalid site')
        r = self.call(method, dict(self._base(wallet), site=site, **params))
        if not isinstance(r, dict) or not isinstance(r.get('id'), bytes) or len(r['id']) != passkeys.ID:
            raise DeviceError(0, 'bad passkey reply')
        return r

    def get_plc_key(self, did: str, wallet: int = 0) -> str:
        """This device's key for a public account (docs/PUBLIC.md), as the account's record writes it."""
        if not plc.did_valid(did):
            raise MessageError('invalid account number')
        r = self.call('authority_get_plc_key', dict(self._base(wallet), did=did))
        try:
            return plc.did_key(r['pubkey'])
        except (TypeError, KeyError, ValueError):
            raise DeviceError(0, 'bad key reply') from None

    def get_plc_keys(self, did: str, now: dict, wallet: int = 0) -> tuple:
        """The same, and those keys in the record `now` that are this device's too, from seeds that were replaced since or from
        before some were added: (key, [earlier ones])."""
        if not plc.did_valid(did):
            raise MessageError('invalid account number')
        plc.check(now)
        r = self.call('authority_get_plc_key', dict(self._base(wallet), did=did, **{'from': plc.encode(now)}))
        try:
            key, earlier = plc.did_key(r['pubkey']), r['earlier']
            if not isinstance(earlier, list) or not all(isinstance(k, str) and k != key and k in plc.keys_of(now) for k in earlier):
                raise ValueError('earlier')
            return key, earlier
        except (TypeError, KeyError, ValueError):
            raise DeviceError(0, 'bad key reply') from None

    def sign_plc(self, did: str, now: dict, new: dict, wallet: int = 0) -> dict:
        """The operation `new`, signed by this device's key in `now`, which is the one before it.  The signature is checked
        in the same way as an owner's: over this operation, by a key of `now`, and with our entropy in its nonce."""
        if not plc.did_valid(did):
            raise MessageError('invalid account number')
        plc.check(now), plc.check(new)
        raw, rho = plc.encode(new), os.urandom(32)
        ident = hashlib.sha256(raw).digest()
        r = self.call('authority_sign_plc', {**self._base(wallet), 'did': did, 'from': plc.encode(now), 'to': raw,
                                             'ae_host_commitment': ecdsa_host_commit(rho)})
        try:
            if not isinstance(r, dict) or r.get('id') != ident:
                raise DeviceError(0, 'device is signing something else')
            pubkey, commitment = r.get('pubkey'), r.get('signer_commitment')
            try:
                known = plc.did_key(pubkey) in now['rotationKeys']
                parse_compressed(commitment)
            except (TypeError, ValueError):
                raise DeviceError(0, 'bad commitment reply') from None
            if not known:
                raise DeviceError(0, 'device is signing with another key')
            out = self.call('authority_signature', {'ae_host_entropy': rho})
            sig = out.get('signature') if isinstance(out, dict) else None
            if not isinstance(sig, bytes) or not ecdsa_host_verify(ident, pubkey, sig, rho, commitment):
                raise DeviceError(0, 'device returned a bad signature')
        except BaseException:
            self._abort_exchange()
            raise
        return plc.signed(new, sig)

    def get_list(self, unless: bytes = None):
        """The sealed list of sites the device carries, and its hash: (hash, bytes), without the bytes if the hash is
        `unless`.  With none on the device both are zeros and nothing."""
        parts, size, digest = [], None, None
        while size is None or len(parts) * LIST_PART < size:
            r = self.call('authority_get_list', {'part': len(parts)}, timeout=20)
            if not isinstance(r, dict) or not isinstance(r.get('data'), bytes) or not isinstance(r.get('hash'), bytes) \
                    or not isinstance(r.get('size'), int) or (size is not None and (size, digest) != (r['size'], r['hash'])) \
                    or not 0 <= r['size'] <= LIST_MAX or len(r['data']) != min(LIST_PART, r['size'] - len(parts) * LIST_PART):
                raise DeviceError(0, 'bad list reply')
            size, digest = r['size'], r['hash']
            if digest == unless:
                return digest, None
            parts.append(r['data'])
        raw = b''.join(parts)
        if digest != (hashlib.sha256(raw).digest() if raw else bytes(32)):
            raise DeviceError(0, 'the list was damaged on its way from the device')
        return digest, raw

    def put_list(self, raw: bytes, was: bytes) -> bytes:
        """Have the device carry this list instead of the one whose hash is `was`.  Its hash."""
        digest = hashlib.sha256(raw).digest()
        for i in range(0, len(raw), LIST_PART):
            self.call('authority_put_list', {'was': was, 'size': len(raw), 'hash': digest, 'part': i // LIST_PART,
                                             'data': raw[i:i + LIST_PART]}, timeout=20)
        return digest

    def get_everyday(self, generation: int, wallet: int = 0):
        """The everyday branch of a generation for a device with one seed: (chain code, private key)."""
        branches = self.get_everyday_branches(generation, wallet)
        if len(branches) != 1:
            raise MessageError(f'this device holds {len(branches)} seeds: use get_everyday_branches')
        return branches[0]

    def _owner_signature(self, method: str, params: dict, expect_id, expect_pubkey, expect_hash_pubkey,
                         slots=ONE_SEED, listed: bool = False, old=(), named: bool = False):
        """The anti-exfil exchange with each signer.  Returns (reply, [OwnerSignature per signer, in the order
        of `slots`]) only after checking every signature: the BIP340 one is valid, over the expected
        hash, with the nonce the device committed to before seeing our entropy; the hash-based one is
        valid, over the same hash, with the randomizer fixed by the device's part (sent before our entropy)
        and our entropy, so its every byte is determined and checked.  expect_id(reply) gives the hash the
        device must be signing.  expect_pubkey and expect_hash_pubkey are None, the key of the one signer,
        or a list with one per signer.

        With one signer on slot 1 the request and replies are the single-seed ones; with more (or `listed`,
        which a sign-up needs for the keys of every slot) the list shape described in
        main/process/authority_rpc.c.  `reply` is the device's first reply: for the list shape with the
        signers' own keys in 'pubkeys' and 'hash_pubkeys' (by signer), whatever the shape.  `old` are the signers
        whose old seed signs (the expected keys are then theirs).  `named`: `params` say who signs already."""
        slots = signing_slots(slots)
        old = old_slots(old, slots)
        k = len(slots)
        listed = listed or k != 1
        rhos = [os.urandom(32) for _ in slots]
        extra = {} if named or slots == ONE_SEED else {'signers': list(slots)}
        if old:
            extra['old'] = list(old)
        if listed:
            req = dict(params, ae_host_commitments=[ae_host_commit(r) for r in rhos], **extra)
        else:
            req = dict(params, ae_host_commitment=ae_host_commit(rhos[0]), **extra)
        reply = self.call(method, req)
        try:
            if not isinstance(reply, dict):
                raise DeviceError(0, 'bad commitment reply')
            try:
                rid = reply['id']
                if listed:
                    signing, keys = reply['signing'], reply['keys']
                    if not (isinstance(signing, list) and len(signing) == k and isinstance(keys, list)):
                        raise TypeError
                    commitments = [c for c, _ in signing]
                    rdevs = [d for _, d in signing]
                    if 'key_set' in reply:        # a sign-up or a move: every slot's keys, the signers' among them
                        pairs = [(a, b) for a, b in keys]
                        if not all(1 <= x <= len(pairs) for x in slots):
                            raise TypeError
                        pubkeys = [pairs[x - 1][0] for x in slots]
                        hpks = [pairs[x - 1][1] for x in slots]
                    else:
                        if len(keys) != k:
                            raise TypeError
                        pubkeys = [a for a, _ in keys]
                        hpks = [b for _, b in keys]
                else:
                    commitments, pubkeys, rdevs, hpks = ([reply['signer_commitment']], [reply['pubkey']],
                                                         [reply['hash_rdev']], [reply['hash_pubkey']])
            except (TypeError, KeyError, ValueError):
                raise DeviceError(0, 'bad commitment reply')
            reply['pubkeys'], reply['hash_pubkeys'] = pubkeys, hpks
            if rid != expect_id(reply):
                raise DeviceError(0, 'device is signing something else')
            for want, got, what in ((expect_pubkey, pubkeys, 'key'), (expect_hash_pubkey, hpks, 'hash key')):
                if want is None:
                    continue
                want = [want] if isinstance(want, (bytes, bytearray)) else list(want)
                if len(want) != k:
                    raise MessageError(f'expected {what}s for {k} signers')
                wrong = [i for i, (w, g) in enumerate(zip(want, got)) if w is not None and w != g]
                if wrong:
                    raise KeyMismatch(what, wrong)
            # Anti-exfil step 3: check the device's commitments before revealing rho
            for commitment, pubkey, rdev, hpk in zip(commitments, pubkeys, rdevs, hpks):
                try:
                    parse_compressed(commitment)
                except (TypeError, ValueError):
                    raise DeviceError(0, 'bad signer commitment: not revealing entropy')
                if not (isinstance(pubkey, bytes) and is_xonly_pubkey(pubkey)):
                    raise DeviceError(0, 'bad pubkey in reply')
                if not (isinstance(rdev, bytes) and len(rdev) == hashsig.N and isinstance(hpk, bytes)
                        and len(hpk) == hashsig.PK_LEN):
                    raise DeviceError(0, 'bad hash commitment: not revealing entropy')
            r = self.call('authority_signature', {'ae_host_entropies': rhos} if listed else {'ae_host_entropy': rhos[0]})
            try:
                sigs = list(r['signatures']) if listed else [r['signature']]
                parts = r['hash_signature_parts']
            except (TypeError, KeyError):
                raise DeviceError(0, 'bad signature reply')
            if len(sigs) != k:
                raise DeviceError(0, 'bad signature reply')
            for sig, pubkey, rho, commitment in zip(sigs, pubkeys, rhos, commitments):
                if not isinstance(sig, bytes) or not ae_host_verify(rid, pubkey, sig, rho, commitment):
                    raise DeviceError(0, 'anti-exfil check failed: signature rejected')
            if not (isinstance(parts, int) and 1 <= parts <= 16):
                raise DeviceError(0, 'bad signature reply')
            hsigs = []
            for j in range(k):
                if 'hash_signature' in r and not listed:
                    # over QR the reply carries it whole (a round trip is a code shown and a code scanned)
                    hsig = r['hash_signature']
                    if not isinstance(hsig, bytes):
                        raise DeviceError(0, 'bad hash signature')
                else:
                    hsig = b''
                    for i in range(parts):
                        chunk = self.call('authority_hash_signature', dict({'part': i}, **({'signer': j} if listed else {})))
                        if not isinstance(chunk, bytes):
                            raise DeviceError(0, 'bad hash signature part')
                        hsig += chunk
                if hsig[:hashsig.N] != hashsig.randomizer(rdevs[j], rhos[j]) or not hashsig.verify(hpks[j], rid, hsig):
                    raise DeviceError(0, 'anti-exfil check failed: hash signature rejected')
                hsigs.append(hsig)
        except BaseException as e:
            self._abort_exchange()      # the device waits for the next message of the exchange: end it
            if isinstance(e, DeviceError) and e.message == hashsig.WRONG:
                raise SignatureWrong(e.code, "The signature didn't come out right, so nothing of it is used. Try again.") from None
            raise
        return reply, [OwnerSignature(s, h) for s, h in zip(sigs, hsigs)]

    def replace_many(self, names, wallets, count, rows, slots=ONE_SEED, old=(), lists=None):
        """Tell many contacts of new keys with one approval (docs/PROTOCOL.md section 15).  contacts.tell() works out what goes in
        and makes the rows.  `names`: [name, which] in order, `wallets`: what the device is told of each, `count`: how many rows
        that gives.  `rows` gets the new everyday key of each and says what has to be signed: for each wallet the message
        of the hash-based signatures with the key of each signer, and for each row that of the curve signatures with those keys.
        `lists`, for a move: the hash of what each contact has, and then `slots` are all of the device's and `old` those whose
        old seed signs too.
        Yields the hash-based signatures, a list for each wallet, and then the curve signatures of row after row.  Everything
        is checked, and a row whose signatures came out counts even if the rest never comes."""
        move = lists is not None
        k = len(slots) + (len(old) if move else 0)
        rhos = [os.urandom(32) for _ in range(k)]
        params = dict(names=names, wallets=wallets, ae_host_commitments=[ae_host_commit(r) for r in rhos])
        params.update({'move': True, 'old_slots': list(old)} if move else {'signers': list(slots), 'old': list(old)})
        params = {n: v for n, v in params.items() if n not in ('old', 'old_slots') or v}
        done = False
        try:
            r = self.call('authority_replace_many', params)
            keys = []
            if not isinstance(r, dict) or r.get('next') != 0:
                raise DeviceError(0, 'bad reply')
            while len(keys) < count:
                at = len(keys)
                r = self.call('authority_many_keys', dict({'from': at}, **({'lists': lists[at:at + MANY_AT_ONCE]} if move else {})))
                some = r.get('keys') if isinstance(r, dict) else None
                if not isinstance(some, list) or len(some) != min(MANY_AT_ONCE, count - at) or r.get('next') != at + len(some) \
                        or not all(isinstance(x, bytes) and len(x) == EVERYDAY_LEN and is_xonly_pubkey(x[:32]) for x in some):
                    raise DeviceError(0, 'bad everyday key')
                keys += some
            tops, rows = rows(keys)
            r = self.call('authority_many_tops', {})
            try:
                parts = [[(d, h) for d, h in some] for some in r['tops']]
            except (TypeError, KeyError, ValueError):
                raise DeviceError(0, 'bad commitment reply') from None
            if [[h for _, h in some] for some in parts] != [list(keys) for _, keys in tops] \
                    or not all(isinstance(d, bytes) and len(d) == hashsig.N for some in parts for d, _ in some):
                raise DeviceError(0, 'the device signs with other keys')
            r = self.call('authority_signature', {'ae_host_entropies': rhos})
            if not isinstance(r, dict) or r.get('hash_signatures') != k * len(tops) \
                    or not isinstance(r.get('hash_signature_parts'), int) or not 1 <= r['hash_signature_parts'] <= 16:
                raise DeviceError(0, 'bad signature reply')
            out = []
            for w, (message, keys) in enumerate(tops):
                out.append([])
                for i, key in enumerate(keys):
                    chunks = [self.call('authority_hash_signature', {'signer': w * k + i, 'part': p})
                              for p in range(r['hash_signature_parts'])]
                    if not all(isinstance(c, bytes) for c in chunks):
                        raise DeviceError(0, 'bad hash signature part')
                    sig = b''.join(chunks)
                    if sig[:hashsig.N] != hashsig.randomizer(parts[w][i][0], rhos[i]) or not hashsig.verify(key, message, sig):
                        raise DeviceError(0, 'anti-exfil check failed: hash signature rejected')
                    out[w].append(sig)
            yield out
            at = 0
            while at < len(rows):
                some = [(change, key) for change, keys in rows[at:at + MANY_AT_ONCE // k] for key in keys]
                rhos = [os.urandom(32) for _ in some]
                r = self.call('authority_many_rows', {'from': at, 'ae_host_commitments': [ae_host_commit(x) for x in rhos]})
                commitments = r.get('signer_commitments') if isinstance(r, dict) and r.get('next') == at else None
                try:
                    if len(commitments) != len(some):
                        raise ValueError
                    for c in commitments:
                        parse_compressed(c)
                except (TypeError, ValueError):
                    raise DeviceError(0, 'bad signer commitment: not revealing entropy') from None
                r = self.call('authority_signature', {'ae_host_entropies': rhos})
                sigs = r.get('signatures') if isinstance(r, dict) else None
                if not isinstance(sigs, list) or len(sigs) != len(some) or r.get('next') != at + len(some) // k:
                    raise DeviceError(0, 'bad signature reply')
                for (change, key), sig, rho, c in zip(some, sigs, rhos, commitments):
                    if not isinstance(sig, bytes) or not ae_host_verify(change, key, sig, rho, c):
                        raise DeviceError(0, 'anti-exfil check failed: signature rejected')
                at = r['next']
                done = at == len(rows)
                yield from (sigs[i:i + k] for i in range(0, len(sigs), k))
        except DeviceError as e:
            if e.message == hashsig.WRONG:
                raise SignatureWrong(e.code, "The signature didn't come out right, so nothing of it is used. Try again.") from None
            raise
        finally:
            if not done:
                self._abort_exchange()

    def _abort_exchange(self):
        """End an exchange the device is waiting in (its answer to a message that is not the next one is an
        error, and it is then free)."""
        try:
            self.call('cancel', timeout=10)
        except (DeviceError, OSError, TimeoutError):
            pass

    @staticmethod
    def _out(sigs):
        """One signer: its OwnerSignature; more: the list"""
        return sigs[0] if len(sigs) == 1 else sigs

    def sign(self, context: str, message: str, wallet: int = 0, expect_pubkey: bytes = None,
             expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Have the device sign a message with the context's owner key (of each signing slot).  One signer
        gives its OwnerSignature, more a list in the order of `slots`.  `old`: the signers that sign with their
        old seed.

        Pass expect_pubkey whenever the key is known (for example from the
        watch-only key): without it the signature is checked against the key
        the device reports, which a verifier holding the real key would
        still catch."""
        check(context, message)  # don't send what the device must refuse anyway
        if P.statement_start(message):
            raise MessageError('this is a protocol statement: the device signs it only through '
                               'signup, contact, swap or move, which build it from its own keys')
        mh = message_hash(context, message)
        if screen.pages(screen.SIGN, wallet=wallet, context=context, message=message, hash32=mh,
                        **self._shown(slots, old)) is None:
            raise MessageError('the device cannot show this message without hiding a space '
                               '(it needs a place to break each line between two non-space characters)')
        params = dict(self._base(wallet), context=context, message=message)
        return self._out(self._owner_signature('authority_sign', params, lambda r: mh, expect_pubkey,
                                               expect_hash_pubkey, slots, old=old)[1])

    def replace(self, context: str, generation: int, wallet: int = 0, expect_pubkey: bytes = None,
                expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Have the owner key replace the context's everyday key with the one
        from 'generation'.  Returns (new everyday key, OwnerSignature or list)."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')

        def expect_id(reply):
            return replace_hash(context, generation, self._everyday(reply))

        params = dict(self._base(wallet), context=context, generation=generation)
        reply, sigs = self._owner_signature('authority_replace', params, expect_id, expect_pubkey,
                                            expect_hash_pubkey, slots, old=old)
        return self._everyday(reply), self._out(sigs)

    @staticmethod
    def _everyday(reply) -> bytes:
        """Both halves of the everyday key that the device made and names in its reply"""
        both = [reply.get(f) for f in ('everyday_pubkey', 'everyday_hash')] if isinstance(reply, dict) else [None]
        if not all(isinstance(k, bytes) and len(k) == 32 for k in both) or not is_xonly_pubkey(both[0]):
            raise DeviceError(0, 'bad everyday key in reply')
        return b''.join(both)

    @classmethod
    def _account_keys(cls, reply, n: int, m: int, listed: bool) -> tuple:
        """(key set, everyday key) of an account the device makes or moves: the key set is made here, from the key pairs
        the device reports, which are left in reply['all_keys']."""
        epk = cls._everyday(reply)
        keys = [(a, b) for a, b in reply['keys']] if listed else [(reply['pubkey'], reply['hash_pubkey'])]
        if len(keys) != n or listed and reply.get('threshold') != m or not all(
                isinstance(a, bytes) and is_xonly_pubkey(a) and isinstance(b, bytes) and len(b) == hashsig.PK_LEN
                for a, b in keys):
            raise DeviceError(0, 'bad keys in reply')
        ks = key_set(keys, m)
        if listed and reply.get('key_set') != ks:
            raise DeviceError(0, 'the device\'s key set is not the one of its keys')
        reply['all_keys'], reply['the_key_set'] = keys, ks
        return ks, epk

    def signup(self, context: str, generation: int, challenge: bytes, wallet: int = 0, expect_pubkey: bytes = None,
               expect_hash_pubkey: bytes = None, slots=ONE_SEED, key_set_info=None) -> SignupResult:
        """Create an account: the device derives its own everyday key for (generation, context) and the owner
        key pair of every seed, composes the sign-up statement from them, the threshold and the challenge,
        and signs it.  The statement is rebuilt here from the keys the device reports and must hash to what
        it signed, so the host cannot name a key.  The caller checks that the everyday key is the one it
        expects (the host holding the branches for this generation derives it too).  With one seed the
        statement names the key set of its one key pair.  `key_set_info` (slots, threshold) is what the device
        holds (key_set_info()); without it the device is asked."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')
        challenge = P.bytes_field(challenge, P.CHALLENGE_LEN, 'challenge')
        n, m = (key_set_info or self.key_set_info())[:2]

        def statement(reply):
            return P.signup_statement(*self._account_keys(reply, n, m, n > 1), generation, challenge)

        if screen.pages(screen.SIGNUP, wallet=wallet, generation=generation, context=context, challenge=challenge,
                        hash32=bytes(32), slots=n, threshold=m, signers=slots) is None:
            raise MessageError('the device cannot show this request')
        params = dict(self._base(wallet), context=context, generation=generation, challenge=challenge)
        reply, sigs = self._owner_signature('authority_signup', params,
                                            lambda r: message_hash(context, statement(r)),
                                            expect_pubkey, expect_hash_pubkey, slots, listed=n > 1)
        return SignupResult(reply['all_keys'], m, reply['the_key_set'], self._everyday(reply), sigs)

    def move(self, context: str, old_key_set: bytes, generation: int, sequence: int, wallet: int = 0, slots=None, old_slots=(),
             key_set_info=None, old_keys=None) -> MoveResult:
        """Move the account that has `old_key_set` to the keys of all the seeds here: the device derives them and the everyday key as for a
        sign-up, composes the move statement (docs/PROTOCOL.md section 5) and signs it with `slots` (as many as its
        threshold, the first ones by default) for the new keys and with `old_slots` for the keys the account has now:
        none when those are not on this device.  One approval covers both.  The statement is rebuilt here from the
        keys the device reports.  `old_keys` are the (curve key, hash-based key) the recognizer holds for each of
        `old_slots`: a KeyMismatch gives the positions in `old_slots` of those that are not the device's, and then
        nothing was signed.  `key_set_info` as for signup."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(old_key_set, bytes) and len(old_key_set) == 32):
            raise MessageError('invalid key set')
        if not (isinstance(generation, int) and 0 <= generation <= P.GENERATION_MAX):
            raise MessageError('invalid generation')
        if not (isinstance(sequence, int) and 0 <= sequence <= P.DEVICE_SEQUENCE_MAX):
            raise MessageError('invalid sequence')
        n, m = (key_set_info or self.key_set_info())[:2]
        slots = signing_slots(tuple(range(1, m + 1)) if slots is None else slots)
        olds = signing_slots(old_slots) if old_slots else ()
        if old_keys is not None and len(old_keys) != len(olds):
            raise MessageError('expected a key pair for each old slot')
        if screen.pages(screen.MOVE, wallet=wallet, generation=generation, context=context, sequence=sequence,
                        hash32=bytes(32), slots=n, threshold=m, signers=slots, old=olds) is None:
            raise MessageError('the device cannot show this request')
        # a slot in both signs once (main/process/authority_rpc.c)
        signers = slots + tuple(s for s in olds if s not in slots)
        want = dict(zip(olds, old_keys or ()))
        curves, hashes = ([want.get(s, (None, None))[i] for s in signers] for i in (0, 1))
        params = dict(self._base(wallet), context=context, old_key_set=old_key_set, generation=generation, sequence=sequence,
                      slots=list(slots), old_slots=list(olds))
        try:
            reply, sigs = self._owner_signature(
                'authority_move', params,
                lambda r: message_hash(context, P.move_statement(old_key_set, *self._account_keys(r, n, m, True), generation,
                                                                  sequence)),
                curves, hashes, signers, listed=True, named=True)
        except KeyMismatch as e:
            raise KeyMismatch('key', [olds.index(signers[i]) for i in e.signers]) from None
        by = dict(zip(signers, sigs))
        return MoveResult(reply['all_keys'], m, reply['the_key_set'], self._everyday(reply),
                          [by[s] for s in slots], [by[s] for s in olds])

    def contact(self, context: str, address: str, sequence: int, wallet: int = 0, expect_pubkey: bytes = None,
                expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Set the contact address (P.NO_CONTACT removes it): shown on the device as an address and a number,
        and signed as `contact <address> sequence <n>`."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(sequence, int) and 0 <= sequence <= P.DEVICE_SEQUENCE_MAX):
            raise MessageError('invalid sequence')
        statement = P.contact_statement(address, sequence)
        mh = message_hash(context, statement)
        shown = None if address == P.NO_CONTACT else address
        if screen.pages(screen.CONTACT, wallet=wallet, context=context, address=shown, sequence=sequence,
                        hash32=mh, **self._shown(slots, old)) is None:
            raise MessageError('the device cannot show this request')
        params = dict(self._base(wallet), context=context, address=address, sequence=sequence)
        return self._out(self._owner_signature('authority_contact', params, lambda r: mh, expect_pubkey,
                                               expect_hash_pubkey, slots, old=old)[1])

    def ways(self, context: str, none: bool, sequence: int, wallet: int = 0, expect_pubkey: bytes = None,
             expect_hash_pubkey: bytes = None, slots=ONE_SEED, old=()):
        """Allow no other way into an account than its owner keys, or allow them again: signed as
        `other ways in none sequence <n>` or `... allowed ...`."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(sequence, int) and 0 <= sequence <= P.DEVICE_SEQUENCE_MAX):
            raise MessageError('invalid sequence')
        mh = message_hash(context, P.ways_statement(P.WAYS[0] if none else P.WAYS[1], sequence))
        if screen.pages(screen.WAYS, wallet=wallet, context=context, none=none, sequence=sequence, hash32=mh,
                        **self._shown(slots, old)) is None:
            raise MessageError('the device cannot show this request')
        params = dict(self._base(wallet), context=context, none=bool(none), sequence=sequence)
        return self._out(self._owner_signature('authority_ways', params, lambda r: mh, expect_pubkey,
                                               expect_hash_pubkey, slots, old=old)[1])

    def swap(self, context: str, slot: int, curve: bytes, hash_pk: bytes, sequence: int, wallet: int = 0,
             expect_pubkey=None, expect_hash_pubkey=None, slots=ONE_SEED, old=()):
        """Tell a recognizer that the seed now in `slot` has replaced the one it knows: the device composes
        `swap slot <i> curve <c> hash <h> sequence <n>` from the keys of the seed it holds in the slot and
        signs it with `slots` (m slots, `old` of them with their old seed).  `curve` and `hash_pk` are the keys
        the caller expects for the slot's current seed (get_owner_keys): the statement is rebuilt here from them
        and must hash to what the device signed.
        Returns the OwnerSignature (or list) of the signers."""
        if not context_valid(context):
            raise MessageError('invalid context')
        if not (isinstance(sequence, int) and 0 <= sequence <= P.DEVICE_SEQUENCE_MAX):
            raise MessageError('invalid sequence')
        n, m = self.key_set_info()[:2]
        statement = P.swap_statement(slot, curve, hash_pk, sequence)
        mh = message_hash(context, statement)
        if screen.pages(screen.SWAP, wallet=wallet, context=context, sequence=sequence, hash32=mh, slots=n,
                        threshold=m, slot=slot, signers=slots, old=old) is None:
            raise MessageError('the device cannot show this request')

        def expect_id(reply):
            sk = reply.get('slot_keys') if isinstance(reply, dict) else None
            if sk != [[curve, hash_pk]]:
                raise DeviceError(0, 'the device\'s keys for the slot are not the ones expected')
            return mh

        params = dict(self._base(wallet), context=context, slot=slot, sequence=sequence)
        reply, sigs = self._owner_signature('authority_swap', params, expect_id, expect_pubkey,
                                            expect_hash_pubkey, slots, old=old)
        return self._out(sigs)
