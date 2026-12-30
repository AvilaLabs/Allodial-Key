"""Accounts that had a password before they had a key: what a site with passwords has to do (docs/PROTOCOL.md section 9).

  python3 -m authority.web --context 127.0.0.1:8080 --passwords

This is here to try it out and for the tests, so all of it is in memory only and gone when the program ends.  A real site needs
more around its passwords than this has, a limit on how often somebody may guess for one thing.  What it shows is the order of
the questions, and every place where a site has to ask only_keys before it lets anybody in.
"""

import hashlib
import hmac
import html
import os
import secrets
import sys
import threading
import time

from . import protocol as P
from .app import PORT, page
from .web import PRE_TTL, SESSION_TTL, _Handler, make_site_server

PROOF_TTL = 300         # seconds that a password counts, once it was asked for again
CODE_TTL = 600
WRONG = 'wrong name or password'
ONLY_KEYS = 'only the key opens this account, and nobody here can change that'


class No(Exception):
    pass


class People:
    """The accounts with a password.  `tell(address, text)` sends a notice."""

    def __init__(self, rec, now=time.time, tell=None):
        self.rec, self.now = rec, now
        self.tell = tell or (lambda address, text: print(f'to {address}: {text}', file=sys.stderr))
        self.people = {}        # name -> {salt, hash, address, account: hex or None}
        self.adding = {}        # challenge -> (name, until when)
        self.codes = {}         # name -> (code, until when)
        self.sessions = {}      # sid -> (name, until when)
        self.lock = threading.RLock()
        rec.notice = self._ways_changed

    @staticmethod
    def _hash(password: str, salt: bytes) -> bytes:
        return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)

    def _set(self, person: dict, password: str):
        if not 8 <= len(password) <= 200:
            raise No('a password has 8 to 200 characters')
        person['salt'] = os.urandom(16)
        person['hash'] = self._hash(password, person['salt'])

    def create(self, name: str, password: str, address: str):
        if not (name.isascii() and name.isalnum() and len(name) <= 40):
            raise No('a name has up to 40 letters and digits')
        if not P.address_valid(address):
            raise No('an address is one word, with no spaces')
        person = {'address': address, 'account': None}
        self._set(person, password)
        with self.lock:
            if name in self.people:
                raise No('that name is taken')
            self.people[name] = person

    def closed(self, name: str) -> bool:
        account = self.people[name]['account']
        return account is not None and self.rec.only_keys(account)

    def _proved(self, name: str, password: str) -> dict:
        """The person, if this is the password now.  Whoever doesn't know it learns nothing about the account."""
        person = self.people.get(name)
        given = self._hash(password[:200], person['salt'] if person else bytes(16))
        if not hmac.compare_digest(given, person['hash'] if person else bytes(64)):
            raise No(WRONG)
        if self.closed(name):
            raise No(ONLY_KEYS)
        return person

    def sign_in(self, name: str, password: str) -> str:
        with self.lock:
            self._proved(name, password)
            sid = os.urandom(32).hex()
            self.sessions[sid] = name, self.now() + SESSION_TTL
            return sid

    def who(self, sid):
        with self.lock:
            name, until = self.sessions.get(sid, (None, 0))
            return name if until >= self.now() and not self.closed(name) else None

    def end_session(self, sid):
        with self.lock:
            self.sessions.pop(sid, None)

    # -- a password that was forgotten

    def forgot(self, name: str):
        """Nothing is said about whether there is such an account."""
        with self.lock:
            person = self.people.get(name)
            if person is None or self.closed(name):
                return
            code = f'{secrets.randbelow(10**8):08}'
            self.codes[name] = code, self.now() + CODE_TTL
        self.tell(person['address'], f'Your code for a new password is {code}.')

    def reset(self, name: str, code: str, password: str):
        with self.lock:
            sent, until = self.codes.pop(name, ('', 0))         # one guess
            if not sent or until < self.now() or not hmac.compare_digest(sent.encode(), code.encode()):
                raise No('wrong code, or too old')
            if self.closed(name):
                raise No(ONLY_KEYS)
            self._set(self.people[name], password)
            self.sessions = {s: v for s, v in self.sessions.items() if v[0] != name}

    # -- a key for an account

    def prove(self, name: str, password: str) -> None:
        """Before a key is added: the password once more, right then.  Being signed in is not enough."""
        with self.lock:
            if self._proved(name, password)['account'] is not None:
                raise No('this account has a key already, and only its seeds can change that')

    def begin(self, name: str, challenge: str):
        """This challenge is for adding a key to that account, and for nothing else."""
        with self.lock:
            self.adding = {c: v for c, v in self.adding.items() if v[1] >= self.now()}
            self.adding[challenge] = name, self.now() + PROOF_TTL

    def is_adding(self, challenge) -> bool:
        return isinstance(challenge, str) and challenge in self.adding

    def add(self, body: dict) -> dict:
        with self.lock:
            name, until = self.adding.pop(body['challenge'])
            person = self.people[name]
            if until < self.now():
                return {'ok': False, 'error': 'too long since you gave your password'}
            if person['account'] is not None:
                return {'ok': False, 'error': 'this account has a key already, and only its seeds can change that'}
            r = self.rec.signup(body, had_another_way=True)
            if not r['ok']:
                return r
            person['account'] = r['account']
        self.tell(person['address'], f'A key was added to your account {name}. If that was not you, sign in with your password '
                  f'within {self.rec.trial_days} days, take the key off and change your password.')
        return r

    def take_off(self, name: str, password: str):
        with self.lock:
            person = self._proved(name, password)
            if person['account'] is None:
                raise No('this account has no key')
            r = self.rec.take_off(person['account'])       # its sessions end with the record
            if not r['ok']:
                raise No('the key is not on trial any more, so only its seeds can change this account')
            person['account'] = None
        self.tell(person['address'], f'The key was taken off your account {name}.')

    def _ways_changed(self, account: str, ways: str):
        with self.lock:
            name = next((n for n, p in self.people.items() if p['account'] == account), None)
            if name is None:
                return
            if ways == 'none':
                self.sessions = {s: v for s, v in self.sessions.items() if v[0] != name}
                self.codes.pop(name, None)
        contact = (self.rec.accounts.get(account) or {}).get('contact')
        for address in dict.fromkeys(a for a in (self.people[name]['address'], contact) if a):
            self.tell(address, f'Your account {name} now ' + ('opens with your key only. Nobody here can give it back to you.'
                                                              if ways == 'none' else 'has other ways in again.'))


def field(label: str, name: str, kind: str = 'text') -> str:
    return f'<p><label>{label} <input name="{name}" type="{kind}" required></label></p>'


def form(action: str, inside: str, button: str) -> str:
    return f'<form method="post" action="{action}">{inside}<button>{button}</button></form>'


class _OlderHandler(_Handler):
    """The pages for them, all below /password."""

    def _own_sid(self):
        return self._cookie_value(self.site.cookie + 'p')

    def _own_cookie(self, sid: str, expire: bool = False) -> dict:
        return {'Set-Cookie': f'{self.site.cookie}p={sid}; {self._attrs()}' + ('; Max-Age=0' if expire else '')}

    def do_GET(self):
        if self.path == '/password':
            return self._send(200, page('With a password', (
                '<h1>With a password</h1>' + form('/password/in', field('Name', 'name') + field('Password', 'password', 'password'), 'Sign in')
                + '<h2>A new account</h2>' + form('/password/new', field('Name', 'name') + field('Password', 'password', 'password')
                                                  + field('Address', 'address'), 'Create it')
                + '<h2>Forgot it?</h2>' + form('/password/forgot', field('Name', 'name'), 'Send a code')
                + form('/password/reset', field('Name', 'name') + field('Code', 'code') + field('New password', 'password', 'password'),
                       'Set it'))))
        if self.path == '/password/account':
            people = self.site.people
            name = people.who(self._own_sid())
            if name is None:
                return self._redirect('/password')
            again = field('Your password once more', 'password', 'password')
            if people.people[name]['account'] is None:
                what = ('<p>If somebody else may know your password, change it before you add your key. During the first '
                        f'{self.site.rec.trial_days} days whoever has it can take the key off again.</p>'
                        + form('/password/add', again, 'Add my key'))
            else:
                what = '<p>This account has a key.</p>' + form('/password/off', again, 'Take the key off')
            return self._send(200, page('Account', f'<h1>{html.escape(name)}</h1>{what}'
                                                   + form('/password/out', '', 'Sign out')))
        return super().do_GET()

    def do_POST(self):
        if not self.path.startswith('/password/'):
            return super().do_POST()
        f, people = self._form(), self.site.people
        what = getattr(self, '_do_' + self.path[len('/password/'):], None)
        if f is None or what is None:
            return self._message(400, 'Refused', 'bad request')
        try:
            what(people, {k: f.get(k, '') for k in ('name', 'password', 'address', 'code')})
        except No as e:
            self._message(400, 'Refused', str(e))

    def _me(self, people) -> str:
        name = people.who(self._own_sid())
        if name is None:
            raise No('sign in first')
        return name

    def _do_new(self, people, f):
        people.create(f['name'], f['password'], f['address'])
        self._do_in(people, f)

    def _do_in(self, people, f):
        self._redirect('/password/account', self._own_cookie(people.sign_in(f['name'], f['password'])))

    def _do_out(self, people, f):
        people.end_session(self._own_sid())
        self._redirect('/password', self._own_cookie('', expire=True))

    def _do_forgot(self, people, f):
        people.forgot(f['name'])
        self._message(200, 'Sent', 'If there is such an account and a password opens it, its address has a code now.')

    def _do_reset(self, people, f):
        people.reset(f['name'], f['code'], f['password'])
        self._redirect('/password')

    def _do_add(self, people, f):
        name = self._me(people)
        people.prove(name, f['password'])
        pre, h = self._pre()
        links = self.site.links('signup', pre, 'Add it', lambda challenge: people.begin(name, challenge))
        self._message(200, 'Add your key', f'It opens the account {name} from then on, beside your password. You have five minutes.', links, h)

    def _do_off(self, people, f):
        people.take_off(self._me(people), f['password'])
        self._redirect('/password/account')

    def _signed_up(self, body: dict) -> dict:
        people = self.site.people
        return people.add(body) if people.is_adding(body.get('challenge')) else super()._signed_up(body)


def make_older_server(app_url: str = f'http://127.0.0.1:{PORT}', port: int = 0, context: str = None,
                      trial_days: int = P.WAYS_TRIAL_MIN, now=time.time, tell=None):
    """(server, site), as make_site_server gives them, and site.people"""
    srv, site = make_site_server(app_url, port, context, None, now, trial_days, _OlderHandler)
    site.people = People(site.rec, now, tell)
    return srv, site


assert PROOF_TTL <= PRE_TTL and PROOF_TTL <= P.CHALLENGE_TTL
