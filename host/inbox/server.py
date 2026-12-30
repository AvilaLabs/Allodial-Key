"""The inbox's server: takes mail for one domain and one holder, and keeps it sealed to their key.

  python3 -m inbox.server init  --dir DIR --domain mail.example
  python3 -m inbox.server serve --dir DIR [--smtp 127.0.0.1:2525] [--http 127.0.0.1:8025]
                                [--cert FULLCHAIN.pem --cert-key KEY.pem]

`init` prints a claim code: whoever signs up with it first is the holder, for good.  `serve` runs two doors.
The SMTP one takes mail from anyone.  The HTTP one is the recognizer protocol (docs/PROTOCOL.md) plus the
requests in docs/INBOX.md section 5; it belongs behind a TLS front or a Tor onion service, and by itself
listens on this machine only.  Experimental: see docs/INBOX.md for what it does and does not protect.
"""

import argparse
import hashlib
import hmac
import http.client
import io
import json
import os
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

from authority import protocol as P
from authority import transport
from authority.browser import Server
from authority.recognizer import Recognizer, Refuse
from authority.system import sync_folder
from authority.waits import wait

from . import dkim, rules, seal
from .lookup import Resolver
from .smtp import Allowance, SmtpServer, TryLater
from .store import Full, MailStore
from .upkeep import Upkeep

SESSION_TTL = 900
SESSIONS_MAX = 100
BODY_MAX = 1200 << 10           # a move with the hash-based signatures of 15 seeds, twice
CHUNK = 1 << 16
HTTP_THREADS = 32
STRAYS = 5 << 20                # bytes a day for the addresses that nobody asked for
REQUEST_TIME = 30               # seconds in which a whole request must arrive
HEAD_MAX = 16 << 10
KEYS_WAIT = 5                   # seconds a message may wait for its sender's key to be looked up
ALWAYS_TAKEN = ('postmaster', 'abuse')      # a mail domain must have the first (RFC 5321 section 4.5.1)


def write_json(path: str, data):
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    sync_folder(os.path.dirname(path) or '.')


class Inbox(Recognizer):
    """A recognizer with one account, its holder's, and the mail that waits for it."""

    def __init__(self, path: str, quota: int = 2 << 30, now=time.time, resolver=None):
        self.path, self.resolver = path, resolver or Resolver()
        self.upkeep = None      # an upkeep.Upkeep, when there is one to ask
        with open(os.path.join(path, 'inbox.json')) as f:
            self.config = json.load(f)
        super().__init__(self.config['domain'], os.path.join(path, 'accounts.json'), now=now)
        self.store = MailStore(os.path.join(path, 'mail'), quota, now)
        self.strays = Allowance(STRAYS, 100, now)
        self.sessions = {}      # sha256 of the token -> (time made, generation); never written down

    @staticmethod
    def init(path: str, domain: str) -> str:
        """Make an empty inbox and return its claim code."""
        if not rules.DOMAIN_RE.fullmatch(domain):
            raise ValueError('a domain is lower case letters, digits, dots and hyphens, 64 at most')
        os.makedirs(path, mode=0o700, exist_ok=True)
        file = os.path.join(path, 'inbox.json')
        if os.path.exists(file):
            raise ValueError(f'there is already an inbox in {path}')
        code = os.urandom(16).hex()
        write_json(file, {'domain': domain, 'claim': hashlib.sha256(code.encode()).hexdigest(),
                          'addresses': {}, 'sequence': 0, 'approvals': {}})
        return code

    def _save_config(self, **change):
        config = {**self.config, **change}
        write_json(os.path.join(self.path, 'inbox.json'), config)
        self.config = config

    @property
    def holder(self):
        """The one account's record, or None before the inbox is claimed."""
        return next(iter(self.accounts.values()), None)

    # -- the recognizer, for one holder ----------------------------------------------

    def _signup(self, body):
        if self.accounts:
            raise Refuse('this inbox has its holder')
        code = body.get('claim')
        if not isinstance(code, str) or not hmac.compare_digest(
                hashlib.sha256(code.encode()).hexdigest(), self.config['claim'] or ''):
            raise Refuse('wrong claim code')
        return super()._signup(body)

    def _signin(self, body):
        return super()._signin(body) | self._session()

    def _signin_chain(self, body):
        return super()._signin_chain(body) | self._session()

    def _session(self) -> dict:
        token, t = os.urandom(32).hex(), self.now()
        self.sessions = {k: v for k, v in self.sessions.items() if t - v[0] <= SESSION_TTL}
        while len(self.sessions) >= SESSIONS_MAX:
            del self.sessions[next(iter(self.sessions))]
        self.sessions[hashlib.sha256(token.encode()).digest()] = (t, self.holder['generation'])
        return {'session': token}

    def _signed_in(self, body):
        token = body.get('session')
        s = self.sessions.get(hashlib.sha256(token.encode()).digest()) if isinstance(token, str) else None
        # a session ends with the everyday key it was made with
        if s is None or self.now() - s[0] > SESSION_TTL or s[1] != self.holder['generation']:
            raise Refuse('sign in first')

    # -- the holder's requests (docs/INBOX.md section 5) -------------------------------

    def request(self, name: str, body):
        """The reply as a dict, or a sealed message as bytes."""
        fn = {'list': self._list, 'get': self._get, 'delete': self._delete, 'restore': self._restore,
              'address': self._address, 'release': self._release, 'discard': self._discard, 'copy': self._copy}.get(name)
        return self._run(name, fn, body) if fn else {'ok': False, 'error': 'unknown request'}

    def _mail(self, body, *states) -> str:
        mid = body.get('id')
        state = self.store.state(mid)
        if state is None:
            raise Refuse('no such message')
        if state not in states:
            raise Refuse(f'the message is {state}')
        return mid

    def _list(self, body):
        self._signed_in(body)
        self.store.purge()
        return {'ok': True, 'messages': self.store.list(), 'addresses': self.config['addresses'],
                'sequence': self.config['sequence'], 'used': self.store.used(), 'quota': self.store.quota,
                'upkeep': self.upkeep.seen() if self.upkeep else None}

    def _copy(self, body):
        """What another server would need to take this one's place and the mail does not give: the addresses, and the
        owner's last signed word on each, which that server can check for itself."""
        self._signed_in(body)
        return {'ok': True, 'addresses': self.config['addresses'], 'sequence': self.config['sequence'],
                'approvals': self.config.get('approvals', {})}

    def _get(self, body):
        self._signed_in(body)
        return self.store.read(self._mail(body, 'open', 'deleted'))

    def _delete(self, body):
        self._signed_in(body)
        self.store.move(self._mail(body, 'open'), 'deleted')
        return {'ok': True}

    def _restore(self, body):
        self._signed_in(body)
        self.store.move(self._mail(body, 'deleted'), 'open')
        return {'ok': True}

    def _address(self, body):
        """Open, hold or close an address.  Signed by the owner; a sequence number stops a replay."""
        _, acct = self._account(body)
        name, policy = body.get('name'), body.get('policy')
        sequence = P.int_field(body.get('sequence'), 1, P.DEVICE_SEQUENCE_MAX, 'sequence')
        if not self.config['sequence'] < sequence <= self.config['sequence'] + P.COUNTER_STEP:
            raise Refuse(f'the sequence must be above {self.config["sequence"]}, by at most {P.COUNTER_STEP}')
        sigs = self._owner_message(acct, body, rules.address_statement(name, policy, sequence))
        addresses = {k: v for k, v in self.config['addresses'].items() if k != name}
        if policy != rules.OFF or name in ALWAYS_TAKEN:
            addresses[name] = policy
        approval = {'policy': policy, 'sequence': sequence,
                    'sigs': [{'slot': n, 'sig': s.hex(), 'hash_sig': h.hex()} for n, s, h in sigs]}
        self._save_config(addresses=addresses, sequence=sequence,
                          approvals={**self.config.get('approvals', {}), name: approval})
        return {'ok': True}

    def _release(self, body):
        """Let the everyday key read held messages.  Signed by the owner, for exactly these."""
        _, acct = self._account(body)
        ids = body.get('ids')
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            raise Refuse('no messages named')
        mids = [self._mail({'id': i}, 'held') for i in ids]
        statement = rules.release_statement([(m, self.store.sender(m)) for m in mids])
        self._owner_message(acct, body, statement)
        for m in mids:
            self.store.move(m, 'open')
        return {'ok': True}

    def _discard(self, body):
        """Erase held messages, for good: these, or every one up to one of them.  Signed by the owner."""
        _, acct = self._account(body)
        last = body.get('last')
        if last is None:
            ids = body.get('ids')
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                raise Refuse('no messages named')
            mids = [self._mail({'id': i}, 'held') for i in ids]
            statement = rules.discard_statement([(m, self.store.sender(m)) for m in mids])
        else:
            self._mail({'id': last}, 'held')
            mids = [m['id'] for m in self.store.list() if m['state'] == 'held' and m['id'] <= last]
            statement = rules.discard_all_statement(len(mids), last)
        self._owner_message(acct, body, statement)
        for m in mids:
            self.store.erase(m)
        return {'ok': True}

    # -- mail arriving -------------------------------------------------------------------

    def _policy(self, local: str) -> str:
        name = rules.address_name(local)
        return self.config['addresses'].get(name, rules.OPEN if name in ALWAYS_TAKEN else rules.OFF)

    def _stray(self, local: str) -> bool:
        """An address that takes mail only because every domain must have it.  The whole world knows it, so it gets
        little room until the owner says something about it."""
        name = rules.address_name(local)
        return name in ALWAYS_TAKEN and name not in self.config['addresses']

    def accepts(self, local: str) -> bool:
        with self.lock:
            if self.holder is None:
                raise TryLater('no holder yet')         # nobody to seal it to
            if self._policy(local) != rules.OFF:
                return True
            if not self.config['sequence']:
                raise TryLater('no address yet')        # a new server in an old one's place, say: nothing is turned away
            return False

    def keys(self, message: bytes) -> dict:
        """The DNS records with the keys that could prove who sent it (dkim.py), looked up now because senders
        replace them.  The first part of the message is enough.  It ends in time and never fails: mail matters more than its signature."""
        until, out = time.monotonic() + KEYS_WAIT, {}
        try:
            for name in dkim.lookups(message):
                try:
                    out[name] = dkim.pick(self.resolver.txt(name, until))
                except (OSError, ValueError):
                    out[name] = None
        except Exception:
            pass
        return out

    def deliver(self, sender: str, recipients, message: bytes, keys: dict = None):
        """Seal a message and keep it.  Sent to several addresses, it is held if any of them is, or was when the
        sender was let in and has been closed since."""
        message = dkim.stamp(self.now(), self.keys(message) if keys is None else keys) + message
        if all(self._stray(r) for r in recipients) and not self.strays.take('', len(message)):
            raise Full('enough for today')
        with self.lock:                 # after the wait above, so that a key replaced meanwhile gets nothing
            holder = self.holder
            held = any(self._policy(r) != rules.OPEN for r in recipients)
        sealed = seal.seal(seal.mail_pubkey(bytes.fromhex(holder['everyday'])), holder['generation'], message)
        proven = dkim.check(message)[0] if held else ''
        self.store.add(sealed, (proven or sender.rpartition('@')[2]) if held else None, bool(proven))


class _Until(io.RawIOBase):
    """What a socket gives until a moment, however slowly it comes."""

    def __init__(self, sock, until: float):
        self.sock, self.until = sock, until

    def readable(self):
        return True

    def readinto(self, into):
        left = self.until - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return wait(self.sock, lambda: self.sock.recv_into(into), left)


class _Head:
    """The lines of a request's head, up to HEAD_MAX bytes of them.  The library's own limit is 6 MB."""

    def __init__(self, file):
        self.file, self.left = file, HEAD_MAX

    def readline(self, n: int = -1):
        line = self.file.readline(self.left + 1 if n < 0 else min(n, self.left + 1))
        self.left -= len(line)
        if self.left < 0:
            raise http.client.HTTPException('too long')
        return line


class _Handler(BaseHTTPRequestHandler):
    inbox = None
    timeout = 30
    server_version, sys_version = 'inbox', ''

    def _reply(self, status: int, data):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/octet-stream' if isinstance(data, bytes) else 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        for i in range(0, len(raw), CHUNK):     # `timeout` is for each: a big message may take minutes through Tor
            self.wfile.write(raw[i:i + CHUNK])

    def do_GET(self):
        self._arrived()
        if self.path == P.PATH + 'info':
            self._reply(200, self.inbox.info())
        else:
            self._reply(404, {'ok': False, 'error': 'unknown request'})

    def do_POST(self):
        length = self.headers.get('Content-Length', '')
        if not (length.isascii() and length.isdigit() and len(length) < 9 and int(length) <= BODY_MAX):
            self.close_connection = True
            return self._reply(400, {'ok': False, 'error': 'bad length'})
        raw = self.rfile.read(int(length))
        self._arrived()
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            body = None
        if self.path.startswith(P.PATH):
            r = self.inbox.handle(self.path[len(P.PATH):], body)
        elif self.path.startswith(rules.PATH):
            r = self.inbox.request(self.path[len(rules.PATH):], body)
        else:
            return self._reply(404, {'ok': False, 'error': 'unknown request'})
        self._reply(200 if isinstance(r, bytes) or r.get('ok') else 400, r)

    def setup(self):
        super().setup()
        self.rfile = io.BufferedReader(_Until(self.connection, time.monotonic() + REQUEST_TIME))

    def _arrived(self):
        """The whole request is here, so this connection keeps its place until it is answered."""
        self.server.arrived(self.connection)
        self.connection.settimeout(self.timeout)

    def parse_request(self):
        file, self.rfile = self.rfile, _Head(self.rfile)
        try:
            return super().parse_request()
        finally:
            self.rfile = file

    def handle(self):
        try:
            super().handle()
        except OSError:
            pass

    def log_message(self, *a):          # who connects is nobody's business
        pass


class _Server(Server):
    """HTTP_THREADS connections at a time.  When there are more, the one whose request has been on its way for the
    longest is ended: the holder's arrives at once, and nobody can keep them out by sending slowly."""

    def __init__(self, *a):
        self.lock, self.waiting, self.count = threading.Lock(), {}, 0
        super().__init__(*a)

    def arrived(self, sock):
        with self.lock:
            self.waiting.pop(sock, None)

    def linger(self, request):
        """Only while it can still be ended for another one."""
        with self.lock:
            if request not in self.waiting:
                return
        super().linger(request)

    def process_request(self, request, address):
        with self.lock:
            if self.count >= HTTP_THREADS and self.waiting:
                old = next(iter(self.waiting))
                del self.waiting[old]
                try:
                    old.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            elif self.count >= HTTP_THREADS:
                return self.shutdown_request(request)
            if self.count >= 2 * HTTP_THREADS:      # those that were ended are not all gone yet
                return self.shutdown_request(request)
            self.count += 1
            self.waiting[request] = True
        try:
            super().process_request(request, address)
        except RuntimeError:            # no more threads
            self._over(request)
            self.shutdown_request(request)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self._over(request)

    def _over(self, request):
        with self.lock:
            self.waiting.pop(request, None)
            self.count -= 1

    def handle_error(self, request, address):       # the library writes down who it was
        pass


def http_server(inbox: Inbox, address=('127.0.0.1', 0)) -> Server:
    return _Server(address, type('Handler', (_Handler,), {'inbox': inbox}))


class Certificate:
    """The TLS context for STARTTLS, read again when the files change (certificates are renewed often)."""

    def __init__(self, cert: str, key: str):
        self.files, self.stamp, self.context, self.lock = (cert, key), None, None, threading.Lock()
        self()

    def __call__(self) -> ssl.SSLContext:
        with self.lock:
            stamp = [os.stat(f).st_mtime_ns for f in self.files]
            if stamp != self.stamp:
                c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                c.load_cert_chain(*self.files)
                self.context, self.stamp = c, stamp
            return self.context


def _address(text: str):
    host, _, port = text.rpartition(':')
    return host.strip('[]') or '127.0.0.1', int(port)


def main(argv=None):
    p = argparse.ArgumentParser(prog='inbox.server', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('init')
    s.add_argument('--dir', required=True)
    s.add_argument('--domain', required=True, help='the part after the @; also the context the keys are for')
    s = sub.add_parser('serve')
    s.add_argument('--dir', required=True)
    s.add_argument('--smtp', type=_address, default=('127.0.0.1', 2525), help='real mail comes to port 25')
    s.add_argument('--http', type=_address, default=('127.0.0.1', 8025))
    s.add_argument('--cert')
    s.add_argument('--cert-key')
    s.add_argument('--quota-mb', type=int, default=2048)
    a = p.parse_args(argv)
    try:
        if a.cmd == 'init':
            print(f'claim code (used once): {Inbox.init(a.dir, a.domain)}')
            return 0
        if bool(a.cert) != bool(a.cert_key):
            raise ValueError('--cert and --cert-key go together')
        inbox = Inbox(a.dir, a.quota_mb << 20)
        tls = Certificate(a.cert, a.cert_key) if a.cert else None
        smtp = SmtpServer(inbox.context, inbox.accepts, inbox.deliver, a.smtp, tls, prepare=inbox.keys)
        http = http_server(inbox, a.http)
    except (ValueError, OSError, KeyError) as e:
        raise SystemExit(f'refused: {e}')
    print(f'{inbox.context}: mail on {smtp.address[0]}:{smtp.address[1]}{"" if tls else " (no TLS)"}, holder on '
          f'http://{http.server_address[0]}:{http.server_address[1]}', file=sys.stderr, flush=True)
    inbox.upkeep = Upkeep(inbox.context, os.path.join(a.dir, 'upkeep.json'), transport.opener(), a.cert)
    threading.Thread(target=inbox.upkeep.run, daemon=True).start()

    def mail():
        try:
            smtp.serve_forever()
        finally:
            if not smtp.closing:        # half an inbox is worse than none: the system starts it again
                os._exit(1)
    threading.Thread(target=mail, daemon=True).start()
    try:
        http.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        smtp.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
