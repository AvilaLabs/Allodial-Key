"""The reference web site: sign up, sign in and a contact address with keys alone.

  python3 -m authority.web --context 127.0.0.1:8080 [--port 8080] [--app-url http://127.0.0.1:47110] [--store FILE]

Wraps a Recognizer.  Pages: / (a link "Sign in with your key"), /account (the
account, everyday generation, contact address, sign-out).  The link is a
plain GET to the holder app (authority.app) with the site's context, a fresh
challenge from Recognizer.info() and a return URL on this origin; the app
answers with a POST of the protocol body to /authority/v0/return/<action>.

The holder's program also replaces keys here, with no browser: GET info, POST
replace, POST swap, POST move and POST ways of docs/PROTOCOL.md section 8, each carrying the owner's
own signatures, and POST find, which needs none.

With --passwords people can have an account with a password here first and add their key to it later
(authority/older.py).  That is for trying it and for the tests.

The site's context is its host as the browser sees it, so it must be the
host[:port] of the address people use.  The return address is the one the
protocol names, https://<context>/authority/v0/return/<action> (http only for
a loopback context), with nothing after the action.  A session is a random
HttpOnly, SameSite=Lax cookie naming a row in a server-side table, which holds
the account id (public) and the everyday generation the sign-in was made with:
each request checks it against the record, and a session from an older
generation (the everyday key was replaced since) is ended.  A contact change
is bound to the browser that started it by its account and sequence number,
because the return POST comes from another origin and may carry no cookie.

Cookies.  Served over https, the cookies are named `__Host-sid` and
`__Host-pre` and set with `Secure; Path=/` and no Domain, so a browser
refuses them from any other origin or path, and another origin on the same
registrable domain cannot plant one (the browser rejects a `__Host-` cookie
set without Secure, or with a Domain).  Over loopback http, for local demos
only, the plain names `sid` and `pre` are used, without Secure: a browser
does not accept `__Host-` cookies on http.

An authorize link is always shown on a page and never redirected to: the browser
extension reads it there, and Tor Browser could not follow it.

On a phone.  The Android app cannot be reached at a local address, so the page
has a second link for it, allodialkey://authorize with the same query.  The app
answers by opening the return address in the browser, with the body behind a "#".
A browser keeps that part to itself, so no server on the way limits its length or
writes it into a log.  The page there has a script that takes it out of the
address and posts it as a form, and from there on it is an answer like any other.

Login CSRF.  Every page that carries an authorize link sets a "pre" cookie
(random, HttpOnly, SameSite=Lax, 10 minutes) and binds the challenge it
issued (and, for a contact change, its key) to it.  The return POST, which
may come from another site, acts on nothing: it parks the body under a
single-use token and answers 303 to GET /complete?token=..., a top-level
same-site request that carries the Lax cookie.  /complete proceeds only if
the body's challenge (or state) was issued to this browser's pre cookie, so
an answer someone else obtained cannot be pushed into another person's
browser.
"""

import argparse
import html
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

from . import protocol as P
from .app import ACTIONS, PORT, RETURN_PATH, page, scheme_for, security_headers
from .browser import Server
from .recognizer import Recognizer

SESSION_TTL = 3600
STATE_TTL = 300
PRE_TTL = 600
TOKEN_TTL = 300
TABLE_MAX = 10000
BODY_MAX = 1 << 16
SIGNUP_BODY_MAX = 640 << 10  # the hash-based signatures of up to 15 seeds, in a form
PARKED_MAX = 1 << 26         # bytes of all answers that wait for their browser
OWNER_BODY_MAX = 1200 << 10  # the hash-based signatures of up to 15 seeds, twice for a move
COOKIE = 'sid'
PRE_COOKIE = 'pre'
RETURN_PREFIX = RETURN_PATH
PHONE_ACTIONS = 'signin', 'signup'
RETURN_SCRIPT = RETURN_PATH[:-1] + '.js'
PHONE_APP = 'allodialkey:/'       # and /authorize, as for the app on a computer


# The page that the phone's app opens, and its script.  The answer leaves the address before anything else happens.  The
# browser may have written the whole address into its history by then, which no page can undo: an answer found there is
# of no use, because its challenge is good once, for five minutes, and only in the browser that asked.
BACK_PAGE = f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><meta name="color-scheme" content="light dark">
<title>Your key</title><script src="{RETURN_SCRIPT}" defer></script></head><body>
<p id="now"></p><form method="post"><input type="hidden" name="body"></form>
<noscript><p>This page needs JavaScript to take the answer of your key. Allow it for this site, then
<a href="/">start again</a>.</p></noscript></body></html>
'''.encode()
BACK_SCRIPT = b'''"use strict";
function take() {
  const answer = new URLSearchParams(location.hash.slice(1)).get("body");
  history.replaceState(null, "", location.pathname);
  const now = document.getElementById("now"), form = document.forms[0];
  if (answer) {
    now.textContent = "One moment\\u2026";
    form.elements.body.value = answer;
    form.submit();
  } else {
    now.textContent = "There is no answer of your key here. ";
    const link = document.createElement("a");
    link.href = "/";
    link.textContent = "Start again";
    now.append(link);
  }
}
take();
addEventListener("hashchange", take);       // the app answers again and the browser takes this very tab
'''


def short(hexkey: str) -> str:
    return f'{hexkey[:8]}...{hexkey[-8:]}'


class Site:
    def __init__(self, recognizer: Recognizer, base: str, app_url: str, now=time.time):
        self.rec, self.base, self.app_url, self.now = recognizer, base.rstrip('/'), app_url.rstrip('/'), now
        # https: __Host- cookies, Secure; loopback http (local demos): plain names
        self.secure = self.base.startswith('https://')
        self.cookie = ('__Host-' if self.secure else '') + COOKIE
        self.pre_cookie = ('__Host-' if self.secure else '') + PRE_COOKIE
        self.sessions = {}      # sid -> {account, generation, expires}
        self.states = {}        # account:sequence -> {account, address, sequence, expires}
        self.pre = {}           # pre id -> {expires}
        self.bound = {}         # challenge or state -> {pre, expires}
        self.tokens = {}        # token -> {action, body, state, expires}
        self.lock = threading.Lock()

    def _put(self, table: dict, key: str, value: dict):
        t = self.now()
        for k in [k for k, v in table.items() if v['expires'] < t]:
            del table[k]
        while len(table) >= TABLE_MAX:
            del table[next(iter(table))]
        table[key] = value

    def generation_of(self, account):
        """The everyday generation in the record for this account, or None."""
        with self.rec.lock:
            acct = self.rec.accounts.get(account)
            return acct['generation'] if acct else None

    def new_session(self, account: str, generation: int = None) -> str:
        """`generation` is the one the sign-in was verified under (read before verifying, so a replacement
        in between ends the session); the record's current one if not given."""
        if generation is None:
            generation = self.generation_of(account)
        sid = os.urandom(32).hex()
        with self.lock:
            self._put(self.sessions, sid, {'account': account, 'generation': generation,
                                           'expires': self.now() + SESSION_TTL})
        return sid

    def session(self, sid):
        """The account of a live session; None, and the session ended, if its everyday generation is
        older than the record's (the key it signed in with has been replaced)."""
        with self.lock:
            s = self.sessions.get(sid)
            if not (s and s['expires'] >= self.now()):
                return None
            account, generation = s['account'], s['generation']
        current = self.generation_of(account)
        if current is None or generation is None or generation < current:
            self.end_session(sid)
            return None
        return account

    def end_session(self, sid):
        with self.lock:
            self.sessions.pop(sid, None)

    @staticmethod
    def state_key(account, sequence) -> str:
        return f'{account}:{sequence}'

    def new_state(self, account: str, address: str, sequence: int) -> str:
        """The pending contact change for this account and sequence (the return address carries nothing else)."""
        state = self.state_key(account, sequence)
        with self.lock:
            self._put(self.states, state, {'account': account, 'address': address, 'sequence': sequence,
                                           'expires': self.now() + STATE_TTL})
        return state

    def take_state(self, state):
        with self.lock:
            s = self.states.pop(state, None)
        return s if s and s['expires'] >= self.now() else None

    def pre_valid(self, pre) -> bool:
        with self.lock:
            p = self.pre.get(pre)
            return bool(p and p['expires'] >= self.now())

    def new_pre(self) -> str:
        pre = os.urandom(32).hex()
        with self.lock:
            self._put(self.pre, pre, {'expires': self.now() + PRE_TTL})
        return pre

    def bind(self, key: str, pre: str):
        with self.lock:
            self._put(self.bound, key, {'pre': pre, 'expires': self.now() + PRE_TTL})

    def take_bound(self, key, pre) -> bool:
        """True once, if `key` was issued to the browser holding `pre`."""
        with self.lock:
            b = self.bound.get(key) if isinstance(key, str) else None
            if not (b and pre and b['pre'] == pre):
                return False        # another browser's attempt does not spend it
            del self.bound[key]
            return b['expires'] >= self.now()

    def park(self, action: str, body: dict, state, size: int = 0) -> str:
        token = os.urandom(16).hex()
        with self.lock:
            self._put(self.tokens, token, {'action': action, 'body': body, 'state': state, 'size': size,
                                           'expires': self.now() + TOKEN_TTL})
            waiting = sum(t['size'] for t in self.tokens.values())
            while waiting > PARKED_MAX:
                largest = max(self.tokens, key=lambda k: self.tokens[k]['size'])     # the oldest of them
                waiting -= self.tokens.pop(largest)['size']
        return token

    def take_token(self, token):
        with self.lock:
            t = self.tokens.pop(token, None)
        return t if t and t['expires'] >= self.now() else None

    def authorize_url(self, action: str, pre: str, extra: dict = None, issued=None) -> str:
        """The link to the holder app for `action`, with a fresh challenge issued to the browser holding `pre`.  `issued` is
        told which one, before anybody has it."""
        ret = self.base + RETURN_PREFIX + action
        challenge = self.rec.info()['challenge']
        self.bind(challenge, pre)
        if issued:
            issued(challenge)
        q = {'context': self.rec.context, 'challenge': challenge, 'action': action, 'return': ret}
        q.update(extra or {})
        return f'{self.app_url}/authorize?' + urllib.parse.urlencode(q)

    def links(self, action: str, pre: str, text: str, issued=None) -> str:
        """The link for the app on this computer, and the same one for the app on a phone"""
        link = self.authorize_url(action, pre, issued=issued)
        phone = PHONE_APP + link[len(self.app_url):]
        return (f'<p><a href="{html.escape(link, quote=True)}">{text} with your key</a></p>'
                f'<p><a href="{html.escape(phone, quote=True)}">{text} with the app on this phone</a></p>')


class _Handler(BaseHTTPRequestHandler):
    site = None

    def log_message(self, *a):
        pass

    def _csp(self):
        return security_headers()

    def _send(self, status: int, body: bytes = b'', headers: dict = None, content_type='text/html; charset=utf-8'):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        for k, v in {**self._csp(), **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str, headers: dict = None):
        self._send(303, b'', {'Location': location, **(headers or {})})

    def _sid(self):
        return self._cookie_value(self.site.cookie)

    def _attrs(self) -> str:
        """Path=/ always and no Domain; Secure over https (what a __Host- cookie requires)."""
        return 'Path=/; HttpOnly; SameSite=Lax' + ('; Secure' if self.site.secure else '')

    def _cookie(self, sid: str, expire: bool = False) -> dict:
        return {'Set-Cookie': f'{self.site.cookie}={sid}; {self._attrs()}' + ('; Max-Age=0' if expire else '')}

    def _account(self):
        return self.site.session(self._sid())

    def _cookie_value(self, name: str):
        for part in self.headers.get('Cookie', '').split(';'):
            k, _, v = part.strip().partition('=')
            if k == name:
                return v
        return None

    def _pre(self):
        """(pre id, headers to send): the browser's pre-auth cookie, made if missing."""
        pre = self._cookie_value(self.site.pre_cookie)
        if self.site.pre_valid(pre):
            return pre, {}
        pre = self.site.new_pre()
        return pre, {'Set-Cookie': f'{self.site.pre_cookie}={pre}; {self._attrs()}; Max-Age={PRE_TTL}'}

    def _message(self, status: int, title: str, text: str, links: str = '', headers: dict = None):
        e = html.escape
        self._send(status, page(title, f'<h1>{e(title)}</h1><p>{e(text)}</p>{links}<p><a href="/">Home</a></p>'),
                   headers)

    # -- GET ------------------------------------------------------------------

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        site, e = self.site, html.escape
        if path == P.PATH + 'info':
            return self._json(site.rec.info())
        if path == '/':
            if self._account():
                return self._redirect('/account')
            pre, h = self._pre()
            return self._send(200, page(site.rec.context, f'<h1>{e(site.rec.context)}</h1>'
                                                          f'{site.links("signin", pre, "Sign in")}'), h)
        if path in [RETURN_PREFIX + a for a in PHONE_ACTIONS]:      # the phone's app can only open an address
            return self._send(200, BACK_PAGE, security_headers("script-src 'self'; form-action 'self'"))
        if path == RETURN_SCRIPT:
            return self._send(200, BACK_SCRIPT, content_type='text/javascript; charset=utf-8')
        if path == '/account':
            account = self._account()
            acct = site.rec.accounts.get(account) if account else None
            if acct is None:
                return self._redirect('/')
            return self._send(200, page('Account', (
                f'<h1>Your account</h1><p>Account <code>{short(account)}</code></p>'
                f'<p>Everyday key generation {acct["generation"]}</p>'
                f'<p>Contact address: {e(acct["contact"] or "none")}</p>'
                + (f'<p>Other ways in: {acct.get("ways", "allowed")}</p>' if site.rec.trial_days else '') +
                f'<form method="post" action="/contact"><label>Contact address '
                f'<input name="address" value="{e(acct["contact"] or "", quote=True)}"></label> '
                f'<button>Set contact address</button></form>'
                f'<form method="post" action="/signout"><button>Sign out</button></form>')))
        if path == '/complete':
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            return self._complete(site.take_token((q.get('token') or [None])[0]))
        self._message(404, 'Not found', 'There is nothing here.')

    # -- POST -----------------------------------------------------------------

    def _json(self, reply: dict):
        self._send(200 if reply.get('ok', True) else 400, json.dumps(reply).encode(), content_type='application/json')

    def _owner(self, name: str):
        n = self.headers.get('Content-Length', '')
        if not (n.isascii() and n.isdigit() and int(n) <= OWNER_BODY_MAX):
            return self._json({'ok': False, 'error': 'bad length'})
        self._json(self.site.rec.handle(name, P.read_body(self.rfile.read(int(n)))))

    def _form(self, most: int = BODY_MAX):
        try:
            n = int(self.headers.get('Content-Length', ''))
        except ValueError:
            n = -1
        if not 0 <= n <= most:
            return None
        q = urllib.parse.parse_qs(self.rfile.read(n).decode('utf-8', 'replace'), keep_blank_values=True)
        return {k: v[0] for k, v in q.items()}

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path in [P.PATH + r for r in ('replace', 'swap', 'move', 'ways', 'find')]:
            return self._owner(u.path[len(P.PATH):])
        form = self._form(SIGNUP_BODY_MAX if u.path in (RETURN_PREFIX + 'signup', RETURN_PREFIX + 'contact') else BODY_MAX)
        if form is None:
            return self._message(400, 'Refused', 'bad request')
        if u.path == '/signout':
            self.site.end_session(self._sid())
            return self._redirect('/', self._cookie('', expire=True))
        if u.path == '/contact':
            return self._start_contact(form)
        if u.path.startswith(RETURN_PREFIX) and u.path[len(RETURN_PREFIX):] in ACTIONS:
            return self._return(u.path[len(RETURN_PREFIX):], form)
        self._message(404, 'Not found', 'There is nothing here.')

    def _start_contact(self, form: dict):
        site = self.site
        account = self._account()
        acct = site.rec.accounts.get(account) if account else None
        if acct is None:
            return self._redirect('/')
        address = form.get('address', '').strip() or P.NO_CONTACT
        if not P.address_valid(address):
            return self._message(400, 'Refused', 'a contact address is one word, with no spaces')
        sequence = acct['sequence'] + 1
        state = site.new_state(account, address, sequence)
        pre, h = self._pre()
        site.bind(state, pre)
        link = html.escape(site.authorize_url('contact', pre, {'address': address, 'sequence': str(sequence)}), quote=True)
        what = 'forgets your address' if address == P.NO_CONTACT else f'uses the address {address}'
        self._message(200, 'Contact address', f'Your key has to approve that this site {what}.',
                      f'<p><a href="{link}">Approve it with your key</a></p>', h)

    def _return(self, action: str, form: dict):
        """Park the answer; act only when the same browser comes back to /complete."""
        text = form.get('body', '')
        body = P.read_body(text)
        if not isinstance(body, dict):
            return self._message(400, 'Refused', 'no answer from your key')
        self._redirect('/complete?token=' + self.site.park(action, body, None, len(text)))

    def _signed_up(self, body: dict) -> dict:
        return self.site.rec.signup(body)

    def _complete(self, parked):
        site = self.site
        if parked is None:
            return self._message(400, 'Refused', 'this answer is unknown, used or too old')
        action, body = parked['action'], parked['body']
        pre = self._cookie_value(site.pre_cookie)
        key = site.state_key(body.get('account'), body.get('sequence')) if action == 'contact' else body.get('challenge')
        if not site.take_bound(key, pre):
            return self._message(400, 'Refused', 'this answer was not asked for by this browser')
        if action == 'contact':
            st = site.take_state(key)
            if (st is None or body.get('account') != st['account'] or body.get('address') != st['address']
                    or body.get('sequence') != st['sequence']):
                return self._message(400, 'Refused', 'this answer is not for a request this site made')
            r = site.rec.contact(body)
            if not r['ok']:
                return self._message(400, 'Refused', r['error'])
            return self._redirect('/account')
        r = self._signed_up(body) if action == 'signup' else site.rec.signin(body)
        if not r['ok']:
            links, h = '', {}
            if r['error'] == 'unknown account' and action == 'signin':
                pre, h = self._pre()
                links = site.links('signup', pre, 'Create an account')
            return self._message(400, 'Refused', r['error'], links, h)
        account = r['account']
        sid = site.new_session(account, r['generation'] if action == 'signin' else site.generation_of(account))
        self._redirect('/account', self._cookie(sid))


def make_site_server(app_url: str = f'http://127.0.0.1:{PORT}', port: int = 0, context: str = None,
                     store: str = None, now=time.time, trial_days: int = None, handler=_Handler):
    """(server, site).  The context defaults to 127.0.0.1:<the port bound>."""
    handler = type('Handler', (handler,), {})
    srv = Server(('127.0.0.1', port), handler)
    context = context or f'127.0.0.1:{srv.server_address[1]}'
    site = Site(Recognizer(context, store, now, trial_days), f'{scheme_for(context)}://{context}', app_url, now)
    handler.site = site
    return srv, site


def main(argv=None):
    p = argparse.ArgumentParser(prog='authority.web', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--context', required=True, help='this site as the browser sees it: host or host:port')
    p.add_argument('--port', type=int, default=8080)
    p.add_argument('--app-url', default=f'http://127.0.0.1:{PORT}')
    p.add_argument('--store')
    p.add_argument('--trial', type=int, metavar='DAYS', help='let people allow no other way in; an added key is on trial that long (30 at least)')
    p.add_argument('--passwords', action='store_true', help='also have accounts with a password, for trying how a key is added')
    a = p.parse_args(argv)
    try:
        if a.passwords:
            from .older import make_older_server
            srv, site = make_older_server(a.app_url, a.port, a.context, a.trial or P.WAYS_TRIAL_MIN)
        else:
            srv, site = make_site_server(a.app_url, a.port, a.context, a.store, trial_days=a.trial)
    except (ValueError, OSError) as e:
        raise SystemExit(f'refused: {e}')
    print(f'{a.context} on http://127.0.0.1:{srv.server_address[1]}/', file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
