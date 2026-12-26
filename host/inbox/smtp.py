"""The door mail comes in by: an SMTP receiver for one domain, and nothing else.

It accepts mail for the addresses the holder has opened, hands each message to `deliver` and says 250 only
once that has returned.  It never sends or relays anything, offers no login, and keeps no record of who
connected: the address a message came from goes into the message's own trace line, which is sealed with it.
"""

import re
import socket
import ssl
import threading
import time
from email.utils import formatdate

LINE_MAX = 4096                 # a command line; RFC 5321 asks for 512
RECIPIENTS_MAX = 100
IDLE = 300                      # seconds between commands (RFC 5321 section 4.5.3.2)
SESSION_MAX = 1800
ERRORS_MAX = 20
_PATH = re.compile(r'<(?:@[^:>]*:)?([^<>\s]*)>((?:\s+\S+)*)\s*')


class TryLater(Exception):
    """This message cannot be taken now; the sender will try again."""


class _Close(Exception):
    pass


class Budget:
    """Memory shared by the messages being received."""

    def __init__(self, total: int):
        self.left, self.lock = total, threading.Lock()

    def take(self, n: int) -> bool:
        with self.lock:
            if n > self.left:
                return False
            self.left -= n
            return True

    def give(self, n: int):
        with self.lock:
            self.left += n


class Session:
    def __init__(self, server, sock, peer: str):
        self.server, self.sock, self.peer = server, sock, peer
        self.buf = b''
        self.tls = False
        self.taken = 0          # of the server's memory
        self.helo = None
        self.errors = 0
        self.end = time.monotonic() + SESSION_MAX
        self.reset()

    def reset(self):
        self.sender, self.recipients = None, []

    # -- bytes -------------------------------------------------------------------

    def _more(self):
        left = self.end - time.monotonic()
        if left <= 0:
            raise _Close
        self.sock.settimeout(min(IDLE, left))
        data = self.sock.recv(65536)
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
        self.sock.sendall(out.encode('ascii', 'replace'))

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
        self.sock.settimeout(30)
        self.sock = context.wrap_socket(self.sock, server_side=True)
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
        self.recipients.append(local)
        self.reply(250, 'ok')

    def do_data(self, arg):
        if not self.recipients:
            return self.refuse(503, 'RCPT first')
        self.reply(354, 'end with a line holding one dot')
        try:
            body = self._read_message()
            if body is None:
                return
            sender, recipients = self.sender, self.recipients
            self.reset()
            try:
                self.server.deliver(sender, recipients, self._trace(sender, recipients) + body)
            except Exception:       # whatever went wrong, the message is not safely kept: ask for it again
                return self.reply(451, 'not kept, try again')
            self.reply(250, 'kept')
        finally:
            self.server.budget.give(self.taken)       # also when the sender hangs up half way
            self.taken = 0

    def _read_message(self):
        """The message with dots unstuffed, or None if it was refused and answered.  It ends at CR LF . CR LF
        and at nothing else, so a sender's odd line ends cannot pass a second message off as real."""
        data, self.buf = bytearray(b'\r\n' + self.buf), b''
        over, why = False, None
        look = 0
        while True:
            end = data.find(b'\r\n.\r\n', look)
            if end >= 0:
                self.buf = bytes(data[end + 5:])
                break
            look = max(0, len(data) - 4)
            if not over:
                if len(data) > self.server.size_max + 2:
                    over, why = True, (552, 'message too big')
                elif len(data) > self.taken:
                    if self.server.budget.take(1 << 20):
                        self.taken += 1 << 20
                    else:
                        over, why = True, (452, 'busy, try later')
            if over:                    # read to the end without keeping it
                del data[:look]
                look = 0
            data += self._more()
        if not over and end > self.server.size_max:
            over, why = True, (552, 'message too big')
        if over:
            self.reset()
            self.reply(*why)
            return None
        return bytes(data[:end + 2]).replace(b'\r\n.', b'\r\n')[2:]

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
    """accepts(local part) -> bool, or raises TryLater; deliver(sender, [local parts], message bytes) keeps the
    message or raises; tls() gives an ssl.SSLContext, or tls is None for a server without a certificate."""

    def __init__(self, domain: str, accepts, deliver, address=('127.0.0.1', 0), tls=None,
                 size_max: int = 25 << 20, memory: int = 100 << 20, connections: int = 50, per_peer: int = 10):
        self.domain, self.accepts, self.deliver, self.tls = domain.lower(), accepts, deliver, tls
        self.size_max, self.budget = size_max, Budget(memory)
        self.connections, self.per_peer = connections, per_peer
        self.peers, self.lock = {}, threading.Lock()        # who is connected now; kept nowhere else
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
            with self.lock:
                room = sum(self.peers.values()) < self.connections and self.peers.get(peer, 0) < self.per_peer
                if room:
                    self.peers[peer] = self.peers.get(peer, 0) + 1
            if not room:
                try:
                    conn.settimeout(1)
                    conn.sendall(b'421 busy, try later\r\n')
                except OSError:
                    pass
                conn.close()
                continue
            threading.Thread(target=self._one, args=(conn, peer), daemon=True).start()

    def _one(self, conn, peer: str):
        session = Session(self, conn, peer)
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
                self.peers[peer] -= 1
                if not self.peers[peer]:
                    del self.peers[peer]

    def close(self):
        self.closing = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
