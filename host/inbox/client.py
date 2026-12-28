"""The holder's side of the inbox: fetch mail, open it here, and manage it.  Experimental: docs/INBOX.md.

  python3 -m inbox.client [--home DIR] [--store keyring|files] [--device ...] [--inbox DOMAIN] <command> ...

The key and its options are authority.cli's; set the device and this computer up there first (`everyday 0`).
What is kept in --home stays sealed: a message is opened only to be shown.

  claim DOMAIN CODE --url URL [--proxy tor]   become the holder of a new inbox (device)
  address NAME open|held|off                  take mail to NAME@DOMAIN and let this computer read it, or take
                                              it and wait for the device, or refuse it (device)
  status                                      addresses, what waits, and room left
  fetch [--remove]                            get new mail (--remove: and delete it from the server)
  list                                        what is here and what is held on the server
  show ID                                     read a message (the start of the id is enough)
  save ID DIR                                 write the message and its attachments to DIR, unsealed
  release ID ...                              let this computer read held messages (device), and fetch them
  discard ID ... | all                        erase held messages on the server without reading them (device)
  delete ID / restore ID                      on the server; a deleted message can be restored for 7 days
  domain [--accept]                           check where the domain points against what was kept; --accept keeps
                                              what it says now
  run [--every SECONDS]                       fetch and check the domain, again and again
  replace GENERATION                          a new everyday key, when a computer was lost (device)
  copies                                      the copies of the server's settings kept here, made by fetch
  restore-server [CODE] [--url URL] [--copy N]
                                              after a server was lost: claim a new one with its CODE (device) and
                                              give it the addresses of a copy.  Without CODE: go on where it stopped

The same in a browser: python3 -m inbox.app
With --proxy tor (or socks5://HOST:PORT) everything goes through it, from then on.
"""

import argparse
import contextlib
import http.client
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request

from authority import cli
from authority import protocol as P
from authority import transport
from authority.device import DeviceError
from authority.holder import HolderError
from authority.secp import xonly_pubkey
from authority.secret_store import SecretStoreError, make_store
from authority.server import Client
from authority.system import replace

from . import mail, rules, seal, upkeep, watch
from .store import ID_RE

COPIES_KEPT = 10
ANSWER_MAX, ANSWER_TIME = 64 << 20, 1800      # a server that never ends its answer does not fill the memory here
NAME_MAX = 200                  # bytes; most disks take 255
COPY_RE = re.compile(r'server-([0-9]{7})-([0-9a-f]{12})\.sealed')      # its sequence, when it was made


class InboxError(Exception):
    pass


def refusal(why) -> str:
    """The server's words, which are shown to the holder: one short line, and nothing in it but text"""
    return f'the inbox refused: {mail.line(why)[:200]}'


class Connection:
    """Requests to one inbox, signed in when they need to be."""

    def __init__(self, holder, domain: str, url: str, proxy=None):
        proxy = transport.parse_proxy(proxy)
        transport.check_url(url, proxy)
        self.holder, self.domain, self.url = holder, domain, url.rstrip('/')
        self.opener = transport.opener(proxy)
        self.recognizer = Client(self.url, self.opener)
        self.session = None
        self.seen = {}          # the last reply to `list`

    def info(self) -> dict:
        with transport.whole():
            return self.recognizer.info()

    def owner(self, name: str, body: dict):
        """A recognizer request (docs/PROTOCOL.md section 8) that must succeed."""
        with transport.whole():
            reply = self.recognizer.post(name, body)
        if not reply.get('ok'):
            raise InboxError(refusal(reply.get('error')))
        return reply

    def sign_in(self):
        self.session = self.owner('signin', self.holder.signin(self.info(), self.domain))['session']

    def call(self, name: str, /, signed_in: bool = True, **body):
        """An inbox request (docs/INBOX.md section 5): its reply as a dict, or a sealed message as bytes."""
        if signed_in and self.session is None:
            self.sign_in()
        if signed_in:
            body['session'] = self.session
        req = urllib.request.Request(self.url + rules.PATH + name, json.dumps(body).encode(),
                                     {'Content-Type': 'application/json'})
        try:
            with transport.whole(), self.opener.open(req, timeout=120) as r:
                raw = transport.body(r, ANSWER_MAX, ANSWER_TIME)
                return raw if r.headers.get_content_type() == 'application/octet-stream' else json.loads(raw)
        except urllib.error.HTTPError as e:
            try:
                why = json.loads(transport.body(e, 1 << 16, ANSWER_TIME)).get('error')
            except (OSError, http.client.HTTPException, ValueError, AttributeError):
                why = f'http {e.code}'
            raise InboxError(refusal(why))

    def look(self) -> dict:
        """What the server has now"""
        self.seen = self.call('list')
        return self.seen

    # owner actions
    def claim(self, code: str):
        body = self.holder.signup(self.info(), self.domain)
        try:
            self.owner('signup', body | {'claim': code})
        except InboxError:
            self.holder.known.pop(self.domain, None)
            raise

    def _approve(self, statement: str) -> dict:
        """The owner's signatures; meanwhile `showing` is what the device shows."""
        info = self.info()
        self.showing = statement
        try:
            return self.holder.approve(info, self.domain, statement)
        finally:
            self.showing = None

    def set_address(self, name: str, policy: str, after: int = 0):
        """`after`: a sequence that is used up already, though this server may not know it"""
        now = self.look()['sequence']
        s = rules.address_statement(name, policy, min(max(now, after) + 1, now + P.COUNTER_STEP))
        self.call('address', signed_in=False, name=name, policy=policy, sequence=int(s.rpartition(' ')[2]),
                  **self._approve(s))

    def release(self, ids):
        held = {m['id']: m['from'] for m in self.look()['messages'] if m['state'] == 'held'}
        if not set(ids) <= set(held):
            raise InboxError('not held: ' + ', '.join(i for i in ids if i not in held))
        s = rules.release_statement([(i, held[i]) for i in ids])
        self.call('release', signed_in=False, ids=list(ids), **self._approve(s))

    def discard(self, ids=None, last: str = None):
        """Erase these held messages, or all that are there now, or all up to `last`: what came after that nobody has seen."""
        held = {m['id']: m['from'] for m in self.look()['messages'] if m['state'] == 'held'}
        if ids is None:
            held = {i: who for i, who in held.items() if last is None or i <= last}
            if not held:
                raise InboxError('nothing is held')
            what = {'last': max(held)}
            s = rules.discard_all_statement(len(held), max(held))
        else:
            if not set(ids) <= set(held):
                raise InboxError('not held: ' + ', '.join(i for i in ids if i not in held))
            what, s = {'ids': list(ids)}, rules.discard_statement([(i, held[i]) for i in ids])
        self.call('discard', signed_in=False, **what, **self._approve(s))

    def restore(self, copy: dict):
        """Give a new server the addresses of a copy.  The owner's old signatures on them are used where they still
        hold, which the server checks like any others; the device is asked for the rest.  The server's
        sequence ends no lower than the old server's, so no approval that was overtaken there counts here."""
        now, account = self.look(), self.holder.known[self.domain]['account']
        for name, a in sorted(copy['approvals'].items(), key=lambda x: x[1]['sequence']):
            if a['sequence'] > now['sequence']:
                try:
                    self.call('address', signed_in=False, account=account, name=name, **a)
                except InboxError:          # signed by a key that was replaced since, say
                    pass
        now = self.look()['addresses']
        for name in sorted({*now, *copy['addresses']}):
            if now.get(name) != copy['addresses'].get(name):
                self.set_address(name, copy['addresses'].get(name, rules.OFF), copy['sequence'])

    def replace(self, generation: int):
        self.owner('replace', self.holder.replace(self.info(), self.domain, generation))
        self.session = None


def _unread(why: str) -> dict:
    return {'from': '(damaged)', 'to': '', 'subject': '', 'date': '', 'proven': '', 'why': why}


def _closed(why: str) -> dict:
    """The same of a file that does not open.  It is tried again each time."""
    return dict(_unread(why), closed=True)


class LocalMail:
    """The messages on this computer, sealed as they came; an index of who wrote what and copies of the server's
    settings, sealed too."""

    def __init__(self, path: str, holder, domain: str):
        self.path, self.holder, self.domain = path, holder, domain
        self._keys, self.closed = {}, set()     # `closed`: messages whose files were found not to open
        os.makedirs(path, mode=0o700, exist_ok=True)

    def _key(self, generation: int):
        """(secret, public) mail key of a generation"""
        if generation not in self._keys:
            sk = seal.mail_seckey(self.holder.everyday_seckey(self.domain, generation))
            self._keys[generation] = sk, xonly_pubkey(sk)
        return self._keys[generation]

    def _generation(self) -> int:
        return self.holder.known[self.domain]['generation']

    def _file(self, mid: str) -> str:
        if not ID_RE.fullmatch(mid):
            raise InboxError('bad message id')
        return os.path.join(self.path, mid + '.sealed')

    def _write(self, path: str, data: bytes):
        fd = os.open(path + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        replace(path + '.tmp', path)

    def ids(self) -> list:
        return sorted(n[:16] for n in os.listdir(self.path) if ID_RE.fullmatch(n[:-7]) and n.endswith('.sealed'))

    def open(self, sealed: bytes) -> bytes:
        return seal.unseal(self._key(seal.generation_of(sealed))[0], sealed)

    def read(self, mid: str) -> bytes:
        try:
            with open(self._file(mid), 'rb') as f:
                return self.open(f.read())
        except FileNotFoundError:
            raise InboxError(f'{mid} is not on this computer: fetch it first')

    def _seal(self, data: bytes) -> bytes:
        g = self._generation()
        return seal.seal(self._key(g)[1], g, data)

    def keep(self, mid: str, sealed: bytes) -> bytes:
        """Open a message to see that it is whole, and keep it, under the present key if it came under an
        older one.  Returns it opened."""
        raw = self.open(sealed)
        self._write(self._file(mid), sealed if seal.generation_of(sealed) == self._generation() else self._seal(raw))
        self.closed.discard(mid)
        return raw

    def forget(self, mid: str):
        if os.path.exists(self._file(mid)):
            os.unlink(self._file(mid))

    def renew(self):
        """After a replacement: seal everything here to the new key, so that the old one opens nothing."""
        for mid in self.ids():
            with open(self._file(mid), 'rb') as f:
                sealed = f.read()
            try:
                if seal.generation_of(sealed) != self._generation():
                    self._write(self._file(mid), self._seal(self.open(sealed)))
            except seal.SealError:      # no reason to leave the others to the old key.  The server may have it still
                self.closed.add(mid)
        for name, copy in self.copies():
            self._write(os.path.join(self.path, name), self._seal(json.dumps(copy).encode()))
        self.index()

    def copies(self) -> list:
        """[(file name, {'addresses', 'sequence', 'approvals'})], the one to use first at the start: the highest
        sequence, since a server that lost its settings or a false one has a lower one, then the newest"""
        out = []
        for name in sorted(os.listdir(self.path), reverse=True):
            if COPY_RE.fullmatch(name):
                with open(os.path.join(self.path, name), 'rb') as f:
                    sealed = f.read()
                try:
                    out.append((name, json.loads(self.open(sealed))))
                except ValueError:      # damaged: no reason to lose the others
                    pass
        return out

    def keep_copy(self, copy: dict):
        """Keep the server's settings as they are now, and only the last few before that."""
        name = f'server-{copy["sequence"]:07d}-{int(time.time() * 1000):012x}.sealed'
        self._write(os.path.join(self.path, name), self._seal(json.dumps(copy).encode()))
        for old in sorted((n for n in os.listdir(self.path) if COPY_RE.fullmatch(n)), reverse=True)[COPIES_KEPT:]:
            os.unlink(os.path.join(self.path, old))

    def _summary(self, mid: str) -> dict:
        try:
            return mail.summary(self.read(mid))
        except seal.SealError as e:     # this file is damaged, and no reason to lose the others
            self.closed.add(mid)
            return _closed(mail.line(e))
        except ValueError as e:
            return _unread(mail.line(e))

    def index(self) -> dict:
        """id -> summary for every message here"""
        path, had = os.path.join(self.path, 'index'), {}
        try:
            with open(path, 'rb') as f:
                sealed = f.read()
            had = json.loads(self.open(sealed))
            fresh = seal.generation_of(sealed) == self._generation()
        except (FileNotFoundError, ValueError):     # missing or damaged: made again from the messages
            fresh = False
        now, reading = {}, os.path.join(self.path, 'reading')
        try:        # one that keeps ending the program, or never ends, is left alone the third time
            with open(reading, 'r') as f:
                tried = {mid: int(n) for mid, n in (line.split() for line in f)}
        except (OSError, ValueError):
            tried = {}
        for mid in self.ids():
            if 'proven' in had.get(mid, ()) and 'closed' not in had[mid]:       # an index from before senders were checked is made again too
                now[mid] = had[mid]
                continue
            if tried.get(mid, 0) >= 2:
                now[mid] = _unread('reading it did not end well')
                continue
            with open(reading, 'w') as f:
                f.writelines(f'{m} {n}\n' for m, n in {**tried, mid: tried.get(mid, 0) + 1}.items())
            now[mid] = self._summary(mid)
        if now != had or not fresh:
            self._write(path, self._seal(json.dumps(now).encode()))
        with contextlib.suppress(OSError):
            os.unlink(reading)
        return now


class Account:
    """One inbox set up on this computer: its settings, the holder, the connection and the mail here.  `a` has the
    options to open a holder with, unless there is one."""

    def __init__(self, a, home, domain: str = None, holder=None):
        names = [n[6:-5] for n in sorted(os.listdir(home.path) if os.path.isdir(home.path) else [])
                 if n.startswith('inbox-') and n.endswith('.json')]
        if domain is None and len(names) != 1:
            raise InboxError('which inbox? --inbox ' + ' or '.join(names) if names else 'no inbox here: claim one first')
        self.home, self.domain = home, domain or names[0]
        self.settings = home.load_optional(f'inbox-{self.domain}.json')
        if not self.settings:
            raise InboxError(f'{self.domain} is not set up here')
        self.holder, self.save = (holder, None) if holder else cli.open_holder(a, home, secrets(a))
        self.conn = Connection(self.holder, self.domain, self.settings['url'], self.settings['proxy'])
        self.local = LocalMail(os.path.join(home.path, f'mail-{self.domain}'), self.holder, self.domain)

    def keep_settings(self):
        self.home.save(f'inbox-{self.domain}.json', self.settings)

    def accept_domain(self) -> dict:
        self.settings['domain'] = watch.first_look(self.conn.opener, self.domain)
        self.keep_settings()
        return self.settings['domain']

    def close(self):
        getattr(self.holder, 'close', lambda: None)()


def secrets(a):
    """The store for this computer's secrets, opened when first asked for."""
    chosen = []

    def store():
        if not chosen:
            chosen.append(make_store(a.store, a.home))
        return chosen[0]
    return store


def fetch(conn: Connection, local: LocalMail, remove: bool = False) -> tuple:
    """(ids that are new here, held messages on the server)"""
    messages, new, have, closed = conn.look()['messages'], [], set(local.ids()) - local.closed, None
    for m in messages:
        if m['state'] != 'open':
            continue
        if m['id'] not in have:
            try:
                local.keep(m['id'], conn.call('get', id=m['id']))
            except (HolderError, seal.SealError) as e:      # its key is not here, or it is damaged: the others first
                closed = e
                continue
            new.append(m['id'])
        if remove:
            conn.call('delete', id=m['id'])     # only once it is safely here
    copy_settings(conn, local)
    if closed:
        raise closed
    return new, [m for m in messages if m['state'] == 'held']


def copy_settings(conn: Connection, local: LocalMail):
    """Keep what a new server would need and the mail does not give, when it is not here yet."""
    def same(copy):
        return (copy['sequence'], copy['addresses']) == (conn.seen['sequence'], conn.seen['addresses'])
    if any(same(copy) for _, copy in local.copies()):
        return
    try:
        copy = conn.call('copy')
    except InboxError:              # an older server: its addresses at least
        copy = dict(conn.seen, approvals={})
    local.keep_copy(checked_copy(copy))


def checked_copy(d: dict) -> dict:
    """What a server said its settings are, if they are fit to be kept and given to another"""
    try:
        approvals = {}
        for name, a in d['approvals'].items():
            rules.address_statement(name, a['policy'], a['sequence'])
            approvals[name] = {k: a[k] for k in ('policy', 'sequence', 'sigs')}
        for name, policy in d['addresses'].items():
            rules.address_statement(name, policy, 1)
        return {'addresses': dict(d['addresses']), 'approvals': approvals,
                'sequence': P.int_field(d['sequence'], 0, P.DEVICE_SEQUENCE_MAX, 'sequence')}
    except (KeyError, TypeError, AttributeError, ValueError):
        raise InboxError('the server gave its settings in a form that can not be kept')


# -- command line --------------------------------------------------------------------

def pick(prefix: str, ids) -> str:
    """The one id that starts with, or since ids begin with the time, ends with these characters."""
    found = [i for i in ids if i.startswith(prefix) or i.endswith(prefix)]
    if len(found) != 1:
        raise InboxError(f'{len(found) or "no"} messages match {prefix}')
    return found[0]


def when(mid: str) -> str:
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(int(mid[:12], 16) / 1000))


def save_files(raw: bytes, mid: str, folder: str) -> list:
    os.makedirs(folder, mode=0o700, exist_ok=True)
    out = []
    for name, data in [(f'{mid}.eml', raw)] + [(n, d) for n, _, d in mail.attachments(raw)]:
        name = os.path.basename(name.replace('\\', '/')).lstrip('.')
        name = name.encode('utf-8', 'ignore')[-NAME_MAX:].decode('utf-8', 'ignore') or 'attachment'
        if sys.platform == 'win32':     # what no file there may be called, and what is the name of a device
            name = re.sub(r'[\x00-\x1f<>:"|?*]|[. ]$', '_', name)
            name = re.sub(r'(?i)^(con|prn|aux|nul|com.|lpt.)(?=\.|$)', r'\1_', name)
        stem, ext = os.path.splitext(name)
        for i in range(1000):       # never over a file that is there already
            path = os.path.join(folder, name if i == 0 else f'{stem}-{i}{ext}')
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                continue
        else:
            raise InboxError(f'too many files called {name}')
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        out.append(path)
    return out


def show_warnings(conn):
    for _, text in upkeep.warnings(conn.seen.get('upkeep'), time.time()):
        print(f'RENEW  {mail.line(text)}')


def origin(s: dict) -> str:
    """Whether the sender is proven, short.  Of a long name the end is kept, which says whose it is."""
    d = s['proven']
    return f'really from {d if len(d) <= 24 else "…" + d[-23:]}' if d else 'not proven'


def show_copy(copy: dict):
    for name, policy in sorted(copy['addresses'].items()):
        print(f'  {mail.line(name)}  {mail.line(policy)}')


def check_domain(conn, settings) -> bool:
    kept = settings.get('domain')
    if not kept:
        print('domain: nothing kept to compare with; look at it and keep it with: domain --accept')
        return False
    changes, failures = watch.check(conn.opener, conn.domain, kept)
    for c in changes:
        print(f'DOMAIN CHANGED  {mail.line(c)}')
    for f in failures:
        print(f'domain: could not ask {mail.line(f)}')
    if changes:
        print('If this was not you, someone else may be getting your mail.  Check the account the domain is held at.')
    elif len(failures) < len(watch.RESOLVERS):
        print('domain: points where it did')
    return not changes and not failures


def claim(a, home):
    if home.load_optional(f'inbox-{a.domain}.json'):
        raise InboxError(f'{a.domain} is already set up here')
    holder, save = cli.open_holder(a, home, secrets(a))
    try:
        Connection(holder, a.domain, a.url, a.proxy).claim(a.code)
        save()
        home.save(f'inbox-{a.domain}.json', {'url': a.url, 'proxy': a.proxy})
    finally:
        getattr(holder, 'close', lambda: None)()
    print(f'{a.domain} is yours.  Open an address next: address NAME open|held')


def restore_server(account, a):
    """Make a new, empty server the one for this inbox, from a copy kept here."""
    holder, local, domain = account.holder, account.local, account.domain
    copies = local.copies()
    if not 1 <= a.copy <= len(copies):
        raise InboxError('no copy of the server\'s settings is kept here' if not copies else 'no such copy: see copies')
    copy = copies[a.copy - 1][1]
    print('These addresses will be set:')
    show_copy(copy)
    url, proxy = a.url or account.settings['url'], a.proxy or account.settings['proxy']
    conn = Connection(holder, domain, url, proxy)
    if a.code:
        holder.everyday_seckey(domain, holder.known[domain]['generation'])      # in hand, to open what is here
        old = {g: list(b) for g, b in holder.kept.items()}
        conn.claim(a.code)
        account.save()
        holder.kept = old | holder.kept
        local.renew()
    account.settings.update(url=url, proxy=proxy)
    account.keep_settings()
    conn.restore(copy)
    print(f'{domain} is on the new server.  If its address on the internet changed: domain --accept')


def run(a, home) -> int:
    if not a.software_seed and a.cmd in ('claim', 'address', 'release', 'discard', 'replace', 'restore-server'):
        print('Approve on the device each page it shows.')
    if a.cmd == 'claim':
        claim(a, home)
        return 0
    account = Account(a, home, a.inbox)
    try:
        domain, settings, holder = account.domain, account.settings, account.holder
        conn, local = account.conn, account.local

        def show_list(only=None):
            for mid, s in local.index().items():
                if only is None or mid in only:
                    print(f'{mid}  {s["date"] or when(mid):16}  {origin(s):36}  {s["from"][:40]:40}  '
                          f'{s["subject"][:60]}')

        def show_held(held):
            for m in held:
                print(f'{m["id"]}  {when(m["id"])}  held, from {mail.line(m["from"])}: release {m["id"]}')
        if a.cmd == 'address':
            conn.set_address(a.name_, a.policy)
            print(f'{a.name_}@{domain} is {a.policy}')
        elif a.cmd == 'status':
            r = conn.look()
            for name, policy in sorted(r['addresses'].items()):
                print(f'{mail.line(name)}@{domain}  {mail.line(policy)}')
            count = {s: sum(m['state'] == s for m in r['messages']) for s in ('open', 'held', 'deleted')}
            print(f'on the server: {count["open"]} open, {count["held"]} held, {count["deleted"]} deleted; '
                  f'{r["used"] >> 20} of {r["quota"] >> 20} MB used')
            print(f'on this computer: {len(local.ids())}')
            for text in upkeep.notes(r.get('upkeep')):
                print(mail.line(text))
            show_warnings(conn)
        elif a.cmd == 'fetch':
            new, held = fetch(conn, local, a.remove)
            show_list(set(new))
            show_held(held)
            print(f'{len(new)} new, {len(held)} held')
            show_warnings(conn)
        elif a.cmd == 'list':
            show_list()
            there = conn.look()['messages']
            show_held([m for m in there if m['state'] == 'held'])
            here = set(local.ids())
            for m in there:
                if m['state'] == 'deleted' and m['id'] not in here:
                    print(f'{m["id"]}  {when(m["id"])}  deleted, {m["size"]} bytes: restore {m["id"]}')
            show_warnings(conn)
        elif a.cmd == 'show':
            print(mail.text(local.read(pick(a.id, local.ids()))))
        elif a.cmd == 'save':
            mid = pick(a.id, local.ids())
            print('\n'.join(save_files(local.read(mid), mid, a.dir)))
        elif a.cmd == 'release':
            held = [m['id'] for m in conn.call('list')['messages'] if m['state'] == 'held']
            ids = [pick(i, held) for i in a.ids]
            conn.release(ids)
            for mid in ids:
                if mid not in local.ids():      # never over one that is here
                    local.keep(mid, conn.call('get', id=mid))
            show_list(set(ids))
        elif a.cmd == 'discard':
            if a.ids == ['all']:
                conn.discard()
            else:
                held = [m['id'] for m in conn.call('list')['messages'] if m['state'] == 'held']
                conn.discard([pick(i, held) for i in a.ids])
            print('discarded')
        elif a.cmd in ('delete', 'restore'):
            state = 'open' if a.cmd == 'delete' else 'deleted'
            mid = pick(a.id, [m['id'] for m in conn.call('list')['messages'] if m['state'] == state])
            conn.call(a.cmd, id=mid)
            if a.cmd == 'delete':
                local.forget(mid)
            print(f'{mid} {a.cmd}d')
        elif a.cmd == 'domain':
            if a.accept:
                for k, v in account.accept_domain().items():
                    print(f'{k}: {", ".join(v) or "nothing"}')
            else:
                return 0 if check_domain(conn, settings) else 1
        elif a.cmd == 'run':
            while True:
                print(time.strftime('%Y-%m-%d %H:%M'))
                try:
                    new, held = fetch(conn, local)
                    show_list(set(new))
                    show_held(held)
                    show_warnings(conn)
                    check_domain(conn, settings)
                except (InboxError, ValueError, OSError) as e:
                    conn.session = None         # it may have run out
                    print(f'not reached: {mail.line(e)}')
                sys.stdout.flush()
                time.sleep(max(60, a.every * random.uniform(0.5, 1.5)))     # no beat that tells this program from others
        elif a.cmd == 'replace':
            before = holder.known[domain]['generation']
            holder.everyday_seckey(domain, before)      # in hand, to open what is here under the old key
            old = {g: list(b) for g, b in holder.kept.items()}
            conn.replace(a.generation)
            account.save()
            holder.kept = old | holder.kept
            local.renew()
            print(f'the everyday key is now generation {a.generation}; the old one no longer signs in or opens '
                  'anything new')
        elif a.cmd == 'copies':
            for n, (name, copy) in enumerate(local.copies(), 1):
                made = time.localtime(int(COPY_RE.fullmatch(name)[2], 16) / 1000)
                print(f'copy {n}, {time.strftime("%Y-%m-%d %H:%M", made)}')
                show_copy(copy)
        elif a.cmd == 'restore-server':
            restore_server(account, a)
        return 0
    finally:
        account.close()


def main(argv=None):
    p = argparse.ArgumentParser(prog='inbox.client', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.holder_options(p)
    p.add_argument('--inbox', metavar='DOMAIN', help='which inbox, if there are several here')
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('claim')
    s.add_argument('domain')
    s.add_argument('code')
    s.add_argument('--url', required=True)
    s.add_argument('--proxy', help='"tor", or socks5://HOST:PORT')
    s = sub.add_parser('address')
    s.add_argument('name_', metavar='NAME')
    s.add_argument('policy', choices=rules.POLICIES)
    sub.add_parser('status')
    sub.add_parser('fetch').add_argument('--remove', action='store_true')
    sub.add_parser('list')
    sub.add_parser('show').add_argument('id')
    s = sub.add_parser('save')
    s.add_argument('id')
    s.add_argument('dir')
    sub.add_parser('release').add_argument('ids', nargs='+', metavar='ID')
    sub.add_parser('discard').add_argument('ids', nargs='+', metavar='ID')
    sub.add_parser('delete').add_argument('id')
    sub.add_parser('restore').add_argument('id')
    sub.add_parser('domain').add_argument('--accept', action='store_true')
    sub.add_parser('run').add_argument('--every', type=int, default=900)
    sub.add_parser('replace').add_argument('generation', type=int)
    sub.add_parser('copies')
    s = sub.add_parser('restore-server')
    s.add_argument('code', nargs='?')
    s.add_argument('--url', help='where the new server is, if not where the old one was')
    s.add_argument('--proxy', help='"tor", or socks5://HOST:PORT')
    s.add_argument('--copy', type=int, default=1, metavar='N', help='which of the copies that `copies` lists')
    a = p.parse_args(argv)
    try:
        return run(a, cli.Home(a.home))
    except (InboxError, HolderError, DeviceError, SecretStoreError, ValueError, OSError) as e:
        print(f'refused: {mail.line(e)}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    sys.exit(main())
