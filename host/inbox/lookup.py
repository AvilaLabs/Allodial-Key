"""Asking the DNS for text, from the server: the resolvers of this machine, over UDP, and over TCP when an answer
does not fit (RFC 1035).  Used for the keys senders sign with (dkim.py).

An answer counts only if it comes from the address that was asked, with the question's own random number and the
question itself.  Everything ends by the time the caller gives, whatever the resolvers do.
"""

import os
import socket
import struct
import time

from .watch import DnsError, _name, query

TXT, CNAME = 16, 5
TRY = 2.0                       # seconds for one resolver to answer
ROUNDS = 2
CNAMES_MAX = 8


def resolvers(path: str = '/etc/resolv.conf') -> list:
    """[(address, port)], this machine's own if the file names none"""
    out = []
    try:
        with open(path) as f:
            for text in f:
                words = text.split()
                if len(words) > 1 and words[0] == 'nameserver':
                    out.append((words[1], 53))
    except (OSError, ValueError):
        pass
    return out[:3] or [('127.0.0.1', 53)]


def _records(msg: bytes, asked: bytes):
    """[(owner, type, start, end)] of the answers in a reply to `asked`"""
    flags, _, count = struct.unpack('>3H', msg[2:8])
    if flags & 15 not in (0, 3):
        raise DnsError(f'the resolver failed (code {flags & 15})')
    out, i = [], len(asked)
    for _ in range(count):
        owner, i = _name(msg, i)
        kind, klass, _, size = struct.unpack('>2HIH', msg[i:i + 10])
        i += 10
        if i + size > len(msg):
            raise DnsError('answer cut short')
        if klass == 1:
            out.append((owner, kind, i, i + size))
        i += size
    return out


def _text(data: bytes) -> str:
    """The strings of one TXT record, joined as they are"""
    out, i = b'', 0
    while i < len(data):
        n = data[i]
        if i + 1 + n > len(data):
            raise DnsError('answer cut short')
        out += data[i + 1:i + 1 + n]
        i += 1 + n
    return out.decode('latin-1')


def _follow(msg: bytes, asked: bytes, name: str):
    """(the TXT records at the end of the name's CNAMEs, the name they ended at)"""
    try:
        records, aliases = _records(msg, asked), {}
        for owner, kind, i, _ in records:
            if kind == CNAME:
                aliases[owner] = _name(msg, i)[0]
        for _ in range(CNAMES_MAX):
            if name not in aliases:
                return [_text(msg[i:j]) for owner, kind, i, j in records if (owner, kind) == (name, TXT)], name
            name = aliases[name]
        raise DnsError('too many names for one')
    except (IndexError, struct.error):
        raise DnsError('answer cut short')


class Resolver:
    def __init__(self, servers=None):
        self.servers = servers          # [(address, port)], or None to read resolv.conf each time

    def txt(self, name: str, until: float) -> list:
        """The TXT records of a name, each as one string; none if there are none.  DnsError or OSError if no
        resolver answered by `until` (time.monotonic())."""
        name = name.lower()
        for _ in range(CNAMES_MAX):
            found, end = self._ask(name, until)
            if found or end == name:
                return found
            name = end                  # the resolver told only where to look
        raise DnsError('too many names for one')

    def _ask(self, name: str, until: float):
        why = DnsError('no time left')
        for _ in range(ROUNDS):
            for server in self.servers or resolvers():
                end = min(until, time.monotonic() + TRY)
                if end <= time.monotonic():
                    raise why
                q = os.urandom(2) + query(name, TXT)[2:]
                try:
                    msg = self._udp(server, q, end)
                    if msg[2] & 2:      # cut short: ask again where there is room
                        msg = self._tcp(server, q, min(until, time.monotonic() + TRY))
                    return _follow(msg, q, name)
                except (OSError, ValueError) as e:
                    why = e
        raise why

    @staticmethod
    def _open(server, kind, end: float):
        family, kind, proto, _, address = socket.getaddrinfo(*server, type=kind, flags=socket.AI_NUMERICHOST)[0]
        sock = socket.socket(family, kind, proto)
        try:
            _wait(sock, end)
            sock.connect(address)       # for UDP: then only its answers are given to us
            return sock
        except BaseException:
            sock.close()
            raise

    def _udp(self, server, q: bytes, end: float) -> bytes:
        with self._open(server, socket.SOCK_DGRAM, end) as sock:
            sock.send(q)
            while True:
                _wait(sock, end)
                msg = sock.recv(65535)
                if _answers(msg, q):    # anything else may be a forger's guess: the real one may still come
                    return msg

    def _tcp(self, server, q: bytes, end: float) -> bytes:
        with self._open(server, socket.SOCK_STREAM, end) as sock:
            sock.sendall(struct.pack('>H', len(q)) + q)
            data = b''
            while len(data) < 2 or len(data) < 2 + int.from_bytes(data[:2], 'big'):
                _wait(sock, end)
                part = sock.recv(65537 - len(data))
                if not part:
                    raise DnsError('answer cut short')
                data += part
            msg = data[2:2 + int.from_bytes(data[:2], 'big')]
            if not _answers(msg, q) or msg[2] & 2:
                raise DnsError('an answer to something else')
            return msg


def _answers(msg: bytes, q: bytes) -> bool:
    return len(msg) >= len(q) and msg[:2] == q[:2] and msg[2] & 0xf8 == 0x80 and msg[4:6] == q[4:6] \
        and msg[12:len(q)].lower() == q[12:].lower()


def _wait(sock, end: float):
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError('no answer in time')
    sock.settimeout(left)
