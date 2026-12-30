"""The door mail comes in by: an SMTP receiver for one domain, and nothing else.

It accepts mail for the addresses the holder has opened, hands each message to `deliver` and says 250 only
once that has returned.  It never sends or relays anything, offers no login, and keeps no record of who
connected: the address a message came from goes into the message's own trace line, which is sealed with it.
"""

import collections
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import threading
import time
from email.utils import formatdate

from authority.waits import send, wait

LINE_MAX = 4096                 # a command line; RFC 5321 asks for 512
RECIPIENTS_MAX = 100
IDLE = 300                      # seconds between commands (RFC 5321 section 4.5.3.2)
IDLE_FIRST = 60                 # the same, from one that has named nobody here yet
QUIET = 5                       # after so long with nothing to show for it a connection may lose its place to a new one
BIG = 256 << 10                 # messages above this are finished one at a time: it takes several times their size
DAY = 86400
STEP = 16 << 10
HEAD_MAX = 256 << 10           # what `prepare` gets to see
SESSION_MAX = 1800
ERRORS_MAX = 20
_PATH = re.compile(r'<(?:@[^:>]*:)?([^<>\s]*)>((?:\s+\S+)*)\s*')


class TryLater(Exception):
    """This message cannot be taken now; the sender will try again."""


class _Close(Exception):
    pass


class Budget:
    """Memory shared by the messages being received.  One network gets half of it at most."""

    def __init__(self, total: int):
        self.left, self.share, self.used, self.lock = total, total // 2, {}, threading.Lock()

    def full(self, who: str, n: int) -> bool:
        return self.used.get(who, 0) + n > self.share

    def take(self, who: str, n: int) -> bool:
        with self.lock:
            if n > self.left or self.full(who, n):
                return False
            self.left -= n
            self.used[who] = self.used.get(who, 0) + n
            return True

    def give(self, who: str, n: int):
        with self.lock:
            self.left += n
            self.used[who] = self.used.get(who, 0) - n
            if self.used[who] <= 0:
                del self.used[who]


def network(peer: str, bits: int = 64) -> str:
    """Whose connections are counted together: one IPv4 address, or the /64 that one IPv6 customer gets.  Some get a /48."""
    try:
        ip = ipaddress.ip_address(peer.partition('%')[0])
    except ValueError:
        return peer
    return peer if ip.version == 4 else str(ipaddress.IPv6Address(int(ip) >> 128 - bits << 128 - bits))


class Allowance:
    """What one network may leave here in a day, so that one stranger alone cannot fill the inbox.  Kept in memory
    only, and under a hash with a key that is gone when the program ends."""

    def __init__(self, size: int, count: int, now=time.time):
        self.size, self.count, self.now = size, count, now
        self.key, self.lock, self.day, self.used = os.urandom(16), threading.Lock(), None, {}

    def _who(self, peer: str) -> bytes:
        """Holds the lock."""
        if self.day != self.now() // DAY:
            self.day, self.used = self.now() // DAY, {}
        try:
            ip = ipaddress.ip_address(peer)
            net = ip.packed[:3 if ip.version == 4 else 6]
        except ValueError:
            net = peer.encode()
        return hashlib.blake2b(net, key=self.key, digest_size=16).digest()

    def spent(self, peer: str) -> bool:
        with self.lock:
            size, count = self.used.get(self._who(peer), (0, 0))
            return size >= self.size or count >= self.count

    def waste(self, peer: str, n: int):
        """What was sent here and is not kept counts as well."""
        with self.lock:
            who = self._who(peer)
            size, count = self.used.get(who, (0, 0))
            self.used[who] = size + n, count + 1

    def take(self, peer: str, n: int) -> bool:
        with self.lock:
            who = self._who(peer)
            size, count = self.used.get(who, (0, 0))
            if size + n > self.size or count >= self.count:
                return False
            self.used[who] = size + n, count + 1
            return True


class Session:
    def __init__(self, server, sock, peer: str):
        self.server, self.sock, self.peer = server, sock, peer
        self.buf = b''
        self.tls = False
        self.network = network(peer)
        self.taken = 0          # of the server's memory
        self.began = self.came = self.pace = 0      # the message now coming: since when, how much, and how fast
        self.helo = None
        self.errors = 0
        self.end = time.monotonic() + SESSION_MAX
        self.useful, self.named = time.monotonic(), False       # when it last got somewhere; it has named somebody here
        self.brought = False    # part of a message, now or before
        self.whole = self.ended = False         # its message is all here, and only has to be kept; it was given up
        self.big = False        # it is the one that may finish a big message now
        self.reset()

    def reset(self):
        self.sender, self.recipients = None, []

    # -- bytes -------------------------------------------------------------------

    def _more(self):
        left = self.end - time.monotonic()
        if left <= 0 or self.ended:
            raise _Close
        data = wait(self.sock, lambda: self.sock.recv(65536), min(IDLE if self.named else IDLE_FIRST, left))
        if not data:
            raise _Close
        return data

    def line(self) -> bytes:
        """The next command, without its line end."""
        while b'\n' not in self.buf:
            if len(self.buf) > LINE_MAX:
                self.reply(500, 'line too long')
                raise _Close
            self.buf += self._more()
        raw, _, self.buf = self.buf.partition(b'\n')
        return raw.rstrip(b'\r')

    def reply(self, code: int, *lines: str):
        out = ''.join(f'{code}{"-" if i < len(lines) - 1 else " "}{t}\r\n' for i, t in enumerate(lines))
        send(self.sock, out.encode('ascii', 'replace'), IDLE)

    # -- the conversation ----------------------------------------------------------

    def run(self):
        self.reply(220, f'{self.server.domain} ESMTP')
        while True:
            raw = self.line()
            verb, _, arg = raw.decode('utf-8', 'replace').partition(' ')
            handler = getattr(self, 'do_' + verb.lower(), None) if verb.isascii() and verb.isalpha() else None
            if handler is None:
                self.refuse(500, 'command not known')
            else:
                handler(arg.strip())
            if self.errors > ERRORS_MAX:
                self.reply(421, 'too many errors')
                raise _Close

    def refuse(self, code: int, text: str):
        self.errors += 1
        self.reply(code, text)

    def do_helo(self, arg):
        if not arg:
            return self.refuse(501, 'say who is calling')
        self.reset()
        self.helo = arg
        self.reply(250, self.server.domain)

    def do_ehlo(self, arg):
        if not arg:
            return self.refuse(501, 'say who is calling')
        self.reset()
        self.helo = arg
        self.reply(250, self.server.domain, *(['STARTTLS'] if self.server.tls and not self.tls else []),
                   f'SIZE {self.server.size_max}', '8BITMIME', 'PIPELINING', 'SMTPUTF8')

    def do_starttls(self, arg):
        if self.tls or not self.server.tls:
            return self.refuse(503, 'not available')
        if self.buf:
            # sent ahead in the clear, where anyone on the way could have added it
            self.refuse(503, 'nothing may follow STARTTLS')
            raise _Close
        context = self.server.tls()
        self.reply(220, 'go ahead')
        # taken over first, so that it can be ended from outside while the other side takes its time
        self.sock = context.wrap_socket(self.sock, server_side=True, do_handshake_on_connect=False)
        if self.ended:
            raise _Close
        wait(self.sock, self.sock.do_handshake, 30)
        self.tls, self.helo = True, None
        self.reset()

    def do_mail(self, arg):
        if self.helo is None:
            return self.refuse(503, 'say hello first')
        if self.sender is not None:
            return self.refuse(503, 'one sender at a time')
        m = _PATH.fullmatch(arg[5:].lstrip()) if arg[:5].upper() == 'FROM:' else None
        if m is None:
            return self.refuse(501, 'MAIL FROM:<address>')
        for word in m[2].split():
            key, _, value = word.partition('=')
            if key.upper() == 'SIZE' and value.isascii() and value.isdigit():
                if int(value) > self.server.size_max:
                    return self.refuse(552, 'message too big')
            elif key.upper() not in ('BODY', 'SMTPUTF8') or value.upper() == 'BINARYMIME':
                return self.refuse(555, 'parameter not known')
        self.sender = m[1]
        self.reply(250, 'ok')

    def do_rcpt(self, arg):
        if self.sender is None:
            return self.refuse(503, 'MAIL first')
        m = _PATH.fullmatch(arg[3:].lstrip()) if arg[:3].upper() == 'TO:' else None
        if m is None:
            return self.refuse(501, 'RCPT TO:<address>')
        if m[2].strip():
            return self.refuse(555, 'parameter not known')
        if len(self.recipients) >= RECIPIENTS_MAX:
            return self.reply(452, 'too many recipients')
        local, _, domain = m[1].rpartition('@')
        if m[1].lower() == 'postmaster':                # allowed with no domain (RFC 5321 section 4.5.1)
            local, domain = m[1], self.server.domain
        if domain.lower() != self.server.domain:
            return self.refuse(550, 'not a domain served here')
        try:
            if not self.server.accepts(local):
                return self.refuse(550, 'no such address')
        except TryLater:
            return self.reply(450, 'not ready, try later')
        if not self.named:              # naming somebody again and again is no progress
            self.useful, self.named = time.monotonic(), True
        self.recipients.append(local)
        self.reply(250, 'ok')

    def do_data(self, arg):
        if not self.recipients:
            return self.refuse(503, 'RCPT first')
        if self.server.allowance.spent(self.peer):
            self.reset()
            return self.reply(452, 'enough for today')
        self.reply(354, 'end with a line holding one dot')
        self.began, self.came, self.pace, wasted = time.monotonic(), 0, 0, True
        try:
            body, prepared = self._read_message()
            if body is None:
                wasted = prepared
                return
            wasted = False
            sender, recipients = self.sender, self.recipients
            self.reset()
            if not self.server.allowance.take(self.peer, len(body)):
                return self.reply(452, 'enough for today')
            try:
                self.server.deliver(sender, recipients, self._trace(sender, recipients) + body, prepared)
            except Exception:       # whatever went wrong, the message is not safely kept: ask for it again
                return self.reply(451, 'not kept, try again')
            self.useful, self.brought = time.monotonic(), True
            self.reply(250, 'kept')
        finally:
            self.whole = False
            if self.big:
                self.big = False
                self.server.big.release()
            self._give()        # also when the sender hangs up half way
            if wasted:
                self.server.allowance.waste(self.peer, self.came)

    def _give(self):
        self.server.budget.give(self.network, self.taken)
        self.taken = 0

    def speed(self) -> float:
        """Bytes a second of the message now coming, as of late: having been fast once keeps no memory"""
        now = time.monotonic()
        return 0 if now - self.useful > QUIET else self.pace or self.came / max(now - self.began, 0.1)

    def _read_message(self):
        """(the message with dots unstuffed, what `prepare` made of its head), or if it was refused and answered (None,
        whether that was the sender's fault).  It ends at CR LF . CR LF and at nothing else, so a sender's odd line ends
        cannot pass a second message off as real."""
        data, self.buf = bytearray(b'\r\n' + self.buf), b''
        over, why = False, None
        look = step = 0
        while True:
            end = data.find(b'\r\n.\r\n', look)
            if end >= 0:
                self.buf = bytes(data[end + 5:])
                break
            look = max(0, len(data) - 4)
            if not over:
                if len(data) > self.server.size_max + 2:
                    over, why = True, (552, 'message too big')
                elif len(data) - 2 > self.taken:
                    if self.server.memory(self, 1 << 20):
                        self.taken += 1 << 20
                    else:
                        over, why = True, (452, 'busy, try later')
            if over:                    # read to the end without keeping it
                del data[:look]
                look = 0
                self._give()
                if self.came > 2 * self.server.size_max:
                    raise _Close
            more = self._more()
            data += more
            self.came += len(more)
            step += len(more)
            if step >= STEP and not over:       # a byte now and then does not keep its place
                now = time.monotonic()
                self.brought = True
                self.pace = step / max(now - max(self.useful, self.began), 0.1)
                step, self.useful = 0, now
        if not over and end > self.server.size_max:
            over, why = True, (552, 'message too big')
        if over:
            self.reset()
            self.reply(*why)
            return None, why[0] == 552
        with self.server.lock:      # from here on nobody ends it: the sender would hear nothing, and send it again
            if self.ended:
                raise _Close
            self.whole = True
        prepared = self.server.prepare(bytes(data[2:HEAD_MAX]))      # may wait for others, so before its turn
        if end > BIG:
            self.server.big.acquire()
            self.big = True
        del data[end + 2:]
        return bytes(data).replace(b'\r\n.', b'\r\n')[2:], prepared

    def _trace(self, sender: str, recipients) -> bytes:
        """What a mail server must add (RFC 5321 section 4.4).  It is sealed with the message."""
        def clean(s):
            return re.sub(r'[^\x21-\x7e]', '?', s)[:255]
        d = self.server.domain
        to = ', '.join(f'<{clean(r)}@{d}>' for r in recipients)
        return (f'Return-Path: <{clean(sender)}>\r\n'
                f'Delivered-To: {to}\r\n'
                f'Received: from {clean(self.helo)} ([{"IPv6:" if ":" in self.peer else ""}{self.peer}])\r\n'
                f'\tby {d} with {"ESMTPS" if self.tls else "ESMTP"}; {formatdate()}\r\n').encode()

    def do_rset(self, arg):
        self.reset()
        self.reply(250, 'ok')

    def do_noop(self, arg):
        self.reply(250, 'ok')

    def do_vrfy(self, arg):
        self.reply(252, 'send it and see')

    def do_quit(self, arg):
        self.reply(221, 'bye')
        raise _Close


class SmtpServer:
    """accepts(local part) -> bool, or raises TryLater; prepare(the message's first bytes) -> whatever deliver should
    get; deliver(sender, [local parts], message bytes, that) keeps the message or raises; tls() gives an ssl.SSLContext, or tls is None for a server without a certificate."""

    def __init__(self, domain: str, accepts, deliver, address=('127.0.0.1', 0), tls=None,
                 size_max: int = 25 << 20, memory: int = 100 << 20, connections: int = 50, per_peer: int = 10,
                 daily: Allowance = None, prepare=lambda head: None):
        self.domain, self.accepts, self.deliver, self.tls = domain.lower(), accepts, deliver, tls
        self.prepare = prepare
        self.size_max, self.budget = size_max, Budget(memory)
        self.connections, self.per_peer = connections, per_peer
        self.allowance = daily or Allowance(250 << 20, 2000)
        self.peers, self.lock = {}, threading.Lock()        # who is connected now; kept nowhere else
        self.sessions, self.big = set(), threading.Lock()
        family = socket.AF_INET6 if ':' in address[0] else socket.AF_INET
        self.sock = socket.create_server(address, family=family, backlog=64,
                                         dualstack_ipv6=address[0] == '::' and socket.has_dualstack_ipv6())
        self.address = self.sock.getsockname()
        self.closing = False

    def serve_forever(self):
        while not self.closing:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                if self.closing:
                    return
                time.sleep(0.1)         # out of file descriptors, say
                continue
            peer = addr[0].removeprefix('::ffff:')
            who = network(peer)
            with self.lock:
                room = self.peers.get(who, 0) < self.per_peer and (
                    sum(self.peers.values()) < self.connections or self._make_room())
                if room:
                    self.peers[who] = self.peers.get(who, 0) + 1
            if not room:
                try:
                    conn.settimeout(1)
                    conn.sendall(b'421 busy, try later\r\n')
                except OSError:
                    pass
                conn.close()
                continue
            try:
                threading.Thread(target=self._one, args=(conn, peer), daemon=True).start()
            except RuntimeError:            # no more threads: this one is lost, and not the whole door
                conn.close()
                self._gone(peer)

    def memory(self, session, n: int) -> bool:
        """More memory for its message.  If there is none left, the message that comes the slowest is given up for it."""
        until = time.monotonic() + 2
        while not self.budget.take(session.network, n):
            if self.budget.full(session.network, n) or time.monotonic() > until:
                return False
            with self.lock:
                if not any(s.ended and s.taken for s in self.sessions):     # else one was given up, and gives its own back soon
                    if self.budget.take(session.network, n):                # or just did
                        return True
                    slow = [s for s in self.sessions if s is not session and s.taken and not s.whole
                            and time.monotonic() - s.began > QUIET and s.speed() < session.speed()]
                    if not slow:
                        return False
                    self._end(min(slow, key=lambda s: s.speed()))
            time.sleep(0.05)
        return True

    @staticmethod
    def _end(session):
        session.ended = True
        try:
            session.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _make_room(self) -> bool:
        """End the connection that has gone longest without getting anywhere.  If all of them just did, one that brought
        nothing yet, of the network that has the most of those.  Holds the lock."""
        if len(self.sessions) > self.connections + 20:      # those that were ended are not all gone yet
            return False
        found = [s for s in self.sessions if not s.whole and not s.ended]
        idle = [s for s in found if time.monotonic() - s.useful > QUIET]
        if not idle:
            found = [(network(s.peer, 48), s) for s in found if not s.brought]
            lines = collections.Counter(n for n, _ in found)
            idle = [s for n, s in found if lines[n] == max(lines.values()) > 1]
        if not idle:
            return False
        self._end(min(idle, key=lambda s: s.useful))
        return True

    def _gone(self, peer: str):
        peer = network(peer)
        with self.lock:
            self.peers[peer] -= 1
            if not self.peers[peer]:
                del self.peers[peer]

    def _one(self, conn, peer: str):
        session = Session(self, conn, peer)
        with self.lock:
            self.sessions.add(session)
        try:
            session.run()
        except (_Close, OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try:
                session.sock.close()
            except OSError:
                pass
            with self.lock:
                self.sessions.discard(session)
            self._gone(peer)

    def close(self):
        self.closing = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
