"""The inbox in a browser, on the holder's own computer.  Experimental: docs/INBOX.md section 6.

  python3 -m inbox.app [the options of inbox.client] [--port 47111] [--no-browser]

Like the terminal client, it opens messages here and shows them; the server never can.  It serves one page to
this computer only, and prints a link with a key in it: without that link neither another user of this
computer nor a web page that guesses the port gets anything but the empty page.  The page loads nothing from anywhere else.  A
message is shown as plain text, or with its own layout in a frame where no script runs and nothing is
fetched, so opening one tells its sender nothing.  Owner actions wait for the device as always.
"""

import argparse
import hashlib
import hmac
import json
import os
import random
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

from authority import cli
from authority.browser import OwnServer, open_browser
from authority.device import DeviceError
from authority.holder import HolderError
from authority.secret_store import SecretStoreError

from . import mail, rules, upkeep, watch
from .client import Account, InboxError, fetch, when

PORT = 47111
FETCH_EVERY = 300                       # seconds, more or less: a beat of its own would tell this program from others
FETCH_PRIVATE = 1800                    # the same through a proxy
DOMAIN_EVERY = 4 * 3600
TICKETS_MAX = 100
BODY_MAX = 65536
UI = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ui')
FILES = {'/': ('index.html', 'text/html; charset=utf-8'), '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
         '/style.css': ('style.css', 'text/css; charset=utf-8'), '/inter.woff2': ('inter.woff2', 'font/woff2')}
PAGE_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
            "connect-src 'self'; frame-src 'self'; "
            "form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
# the message's own layout: an origin of its own, no scripts, no forms, and not one request to anywhere
MESSAGE_CSP = ("sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; "
               "frame-ancestors 'self'; base-uri 'none'")
ERRORS = (InboxError, HolderError, DeviceError, SecretStoreError, ValueError, OSError)


class App:
    """What the page asks for.  Reading is under one lock; an owner action, which may wait minutes for the
    device, has a holder of its own and a lock of its own, so that reading goes on meanwhile."""

    def __init__(self, make_account, software: bool):
        self.make_account, self.software = make_account, software
        self.account = make_account()
        self.asking = None          # the connection an owner action is using
        self.lock, self.owner_lock = threading.RLock(), threading.Lock()
        self.server = {'messages': [], 'addresses': {}, 'used': 0, 'quota': 0}
        self.error, self.fetched = None, None
        self.watching = {'state': 'unset', 'changes': []}
        self.private = bool(self.account.settings['proxy'])
        self.tickets = {}           # address of one page or attachment -> what it is, until it is fetched
        self.marks_file = os.path.join(self.account.local.path, 'marks.json')
        try:
            with open(self.marks_file) as f:
                marks = json.load(f)
            self.read, self.trash = set(marks['read']), set(marks['trash'])
        except (OSError, ValueError, KeyError, TypeError):
            self.read, self.trash = set(), set()

    def _mark(self):
        here = set(self.account.local.ids())
        self.read &= here
        self.trash &= here
        self.account.local._write(self.marks_file, json.dumps(
            {'read': sorted(self.read), 'trash': sorted(self.trash)}).encode())

    def _look(self):
        """What the server has now; signs in again if the session ran out."""
        conn = self.account.conn
        try:
            self.server = conn.look()
        except InboxError:
            conn.session = None
            self.server = conn.look()

    # -- requests ----------------------------------------------------------------------

    def state(self, body=None) -> dict:
        with self.lock:
            there = {m['id']: m['state'] for m in self.server['messages']}
            here = set(self.account.local.ids())
            return {
                'domain': self.account.domain, 'software': self.software, 'error': self.error, 'fetched': self.fetched,
                'private': self.private,
                'showing': getattr(self.asking, 'showing', None),       # on the device now
                'watch': self.watching, 'addresses': self.server['addresses'],
                'used': self.server['used'], 'quota': self.server['quota'],
                'warnings': upkeep.warnings(self.server.get('upkeep'), time.time()),
                'notes': upkeep.notes(self.server.get('upkeep')) if self.fetched else [],
                'messages': [dict(s, id=mid, when=when(mid), unread=mid not in self.read, trash=mid in self.trash,
                                  server=there.get(mid) == 'open')
                             for mid, s in reversed(self.account.local.index().items())],
                'held': [dict(m, when=when(m['id'])) for m in reversed(self.server['messages']) if m['state'] == 'held'],
                # deleted with this key, and not by this page: perhaps by somebody who did not want them seen
                'gone': [dict(m, when=when(m['id'])) for m in reversed(self.server['messages'])
                         if m['state'] == 'deleted' and m['id'] not in here]}

    def fetch(self, body=None) -> dict:
        with self.lock:
            try:
                self._look()
                fetch(self.account.conn, self.account.local)
                there = {m['id'] for m in self.server['messages']}
                for mid in [m for m in self.trash if m not in there]:       # its week is over
                    self.account.local.forget(mid)
                self._mark()
                self.error, self.fetched = None, time.time()
            except ERRORS as e:
                self.account.conn.session = None
                self.error = str(e)
        return self.state()

    def open(self, body) -> dict:
        with self.lock:
            raw = self.account.local.read(body['id'])
            self.read.add(body['id'])
            self._mark()
        return {'headers': mail.headers(raw), 'text': mail.body(raw), 'page': not self.private and bool(mail.page(raw)),
                'attachments': [{'name': n, 'size': len(d)} for n, _, d in mail.attachments(raw)]}

    def ticket(self, body) -> dict:
        """An address that gives one page or attachment, once."""
        kind, mid, n = body['kind'], body['id'], body.get('n', 0)
        if kind not in ('page', 'attachment') or not isinstance(n, int) or n < 0:
            raise ValueError('no such part')
        if kind == 'page' and self.private:     # no browser promises that a page makes no connection of its own
            raise InboxError('the layout is not shown with an inbox that is reached through a proxy')
        with self.lock:
            self.account.local.read(mid)
            while len(self.tickets) >= TICKETS_MAX:
                self.tickets.pop(next(iter(self.tickets)), None)
            code = os.urandom(16).hex()
            self.tickets[code] = kind, mid, n
        return {'path': f'/{kind}?{code}'}

    def delete(self, body) -> dict:
        mid = body['id']
        with self.lock:
            self.account.local.read(mid)        # there is one
            self._look()
            if any(m['id'] == mid and m['state'] == 'open' for m in self.server['messages']):
                self.account.conn.call('delete', id=mid)
                self._look()
            if any(m['id'] == mid for m in self.server['messages']):
                self.trash.add(mid)
            else:
                self.account.local.forget(mid)
            self._mark()
        return self.state()

    def restore(self, body) -> dict:
        mid = body['id']
        with self.lock:
            self._look()
            deleted = any(m['id'] == mid and m['state'] == 'deleted' for m in self.server['messages'])
            if not deleted:
                self.account.local.read(mid)        # there is one
            else:
                self.account.conn.call('restore', id=mid)
            self.trash.discard(mid)
        return self.fetch()

    def _as_owner(self, action):
        if not self.owner_lock.acquire(blocking=False):
            raise InboxError('the device is busy with another request')
        try:
            account = self.make_account()
            try:
                self.asking = account.conn
                action(account.conn)
            finally:
                self.asking = None
                account.close()
        finally:
            self.owner_lock.release()
        return self.fetch()

    def release(self, body) -> dict:
        return self._as_owner(lambda conn: conn.release(body['ids']))

    def discard(self, body) -> dict:
        """All that is held, up to the last one that the page shows."""
        return self._as_owner(lambda conn: conn.discard(last=body['last']))

    def address(self, body) -> dict:
        name = body['name']
        if body['policy'] == rules.OFF and name not in self.server['addresses']:
            raise InboxError('no such address')
        return self._as_owner(lambda conn: conn.set_address(name, body['policy']))

    def watch(self, body=None) -> dict:
        """Check where the domain points, or with 'accept' keep what it says now."""
        account = self.account
        if body and body.get('accept') is True:
            account.accept_domain()
        kept = account.settings.get('domain')
        if kept:
            changes, failures = watch.check(account.conn.opener, account.domain, kept)
            self.watching = {'state': 'changed' if changes else 'unasked' if failures else 'same',
                             'changes': changes or failures, 'records': kept, 'checked': time.time()}
        return self.state()

    REQUESTS = ('state', 'fetch', 'open', 'delete', 'restore', 'release', 'discard', 'address', 'watch', 'ticket')

    def request(self, name: str, body) -> tuple:
        """(http status, reply)"""
        if name not in self.REQUESTS or not isinstance(body, dict):
            return 404, {'error': 'unknown request'}
        try:
            return 200, getattr(self, name)(body)
        except (KeyError, TypeError, AttributeError):
            return 400, {'error': 'malformed request'}
        except ERRORS as e:
            return 400, {'error': str(e)}

    def background(self):
        look = 0
        while True:
            try:
                self.fetch()
            except Exception as e:      # whatever it is, the next message may be fine
                self.error = str(e) or type(e).__name__
            if time.monotonic() >= look:
                try:
                    self.watch()
                except Exception as e:
                    self.watching = {'state': 'unasked', 'changes': [str(e)]}
                look = time.monotonic() + DOMAIN_EVERY * random.uniform(0.5, 1.5)
            time.sleep((FETCH_PRIVATE if self.private else FETCH_EVERY) * random.uniform(0.5, 1.5))


class _Handler(BaseHTTPRequestHandler):
    app = key = None
    timeout = 60
    server_version, sys_version = 'inbox', ''

    def _send(self, status: int, data: bytes, kind: str, csp: str = "default-src 'none'; frame-ancestors 'none'",
              extra=()):
        self.send_response(status)
        for k, v in (('Content-Type', kind), ('Content-Length', str(len(data))), ('Content-Security-Policy', csp),
                     ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'),
                     ('Cross-Origin-Resource-Policy', 'same-origin'), ('Cross-Origin-Opener-Policy', 'same-origin'),
                     ('X-DNS-Prefetch-Control', 'off'), ('Cache-Control', 'no-store'), *extra):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, data):
        self._send(status, json.dumps(data).encode(), 'application/json')

    def _here(self) -> bool:
        """Asked of this address by name, so that a site whose name was pointed at this computer gets nothing."""
        return self.headers.get('Host') == f'127.0.0.1:{self.server.server_address[1]}'

    def _known(self) -> bool:
        """The page sends the key it got in its link.  A cookie would go to every port of this computer."""
        return hmac.compare_digest(self.headers.get('X-Key', '').encode(), self.key.encode())

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if not self._here():
            return self._json(403, {'error': 'wrong host'})
        if url.path in FILES:
            name, kind = FILES[url.path]
            with open(os.path.join(UI, name), 'rb') as f:
                return self._send(200, f.read(), kind, PAGE_CSP)
        # a frame and a download cannot send the key, so each has an address that works once
        kind, mid, n = self.app.tickets.pop(url.query, (None, None, None))
        try:
            if kind is None or url.path != '/' + kind:
                return self._json(404, {'error': 'unknown request'})
            with self.app.lock:
                raw = self.app.account.local.read(mid)
            if kind == 'page':
                return self._send(200, mail.page(raw).encode('utf-8', 'replace'), 'text/html; charset=utf-8', MESSAGE_CSP)
            name, _, data = mail.attachments(raw)[n]
            self._send(200, data, 'application/octet-stream', extra=[
                ('Content-Disposition', "attachment; filename*=UTF-8''" + urllib.parse.quote(name, safe=''))])
        except (*ERRORS, IndexError) as e:
            self._json(404, {'error': str(e)})

    def do_POST(self):
        origin = f'http://127.0.0.1:{self.server.server_address[1]}'
        if not self._here() or self.headers.get('Origin') != origin or not self._known() \
                or self.headers.get_content_type() != 'application/json':
            self.close_connection = True
            return self._json(403, {'error': 'not from this page'})
        n = self.headers.get('Content-Length', '')
        if not (n.isascii() and n.isdigit() and int(n) <= BODY_MAX):
            self.close_connection = True
            return self._json(400, {'error': 'bad length'})
        try:
            body = json.loads(self.rfile.read(int(n)))
        except (ValueError, RecursionError):
            body = None
        self._json(*self.app.request(self.path.removeprefix('/api/'), body))

    def log_message(self, *a):
        pass


def make_server(app: App, port: int = 0):
    """(server, the link to open)"""
    key = hashlib.sha256(os.urandom(32)).hexdigest()
    srv = OwnServer(('127.0.0.1', port), type('Handler', (_Handler,), {'app': app, 'key': key}))
    return srv, f'http://127.0.0.1:{srv.server_address[1]}/#key={key}'


def parser():
    p = argparse.ArgumentParser(prog='inbox.app', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.holder_options(p)
    p.add_argument('--inbox', metavar='DOMAIN', help='which inbox, if there are several here')
    p.add_argument('--port', type=int, default=PORT)
    p.add_argument('--no-browser', action='store_true', help='only print the link')
    return p


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        app = App(lambda: Account(a, cli.Home(a.home), a.inbox), bool(a.software_seed))
        srv, link = make_server(app, a.port)
    except ERRORS as e:
        raise SystemExit(f'refused: {e}')
    print(f'{app.account.domain}: {link}', flush=True)
    threading.Thread(target=app.background, daemon=True).start()
    if not a.no_browser:
        open_browser(link, a.home, 'inbox-open.html')
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
