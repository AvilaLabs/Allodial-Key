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
  delete ID / restore ID                      on the server; a deleted message can be restored for 7 days
  domain [--accept]                           check where the domain points against what was kept; --accept keeps
                                              what it says now
  run [--every SECONDS]                       fetch and check the domain, again and again
  replace GENERATION                          a new everyday key, when a computer was lost (device)

The same in a browser: python3 -m inbox.app
With --proxy tor (or socks5://HOST:PORT) everything goes through it, from then on.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

from authority import cli
from authority.device import DeviceError
from authority.holder import HolderError
from authority.secp import xonly_pubkey
from authority.secret_store import SecretStoreError, make_store
from authority.server import Client

from . import mail, rules, seal, transport, watch
from .store import ID_RE


class InboxError(Exception):
    pass


class Connection:
    """Requests to one inbox, signed in when they need to be."""

    def __init__(self, holder, domain: str, url: str, proxy=None):
        proxy = transport.parse_proxy(proxy)
        transport.check_url(url, proxy)
        self.holder, self.domain, self.url = holder, domain, url.rstrip('/')
        self.opener = transport.opener(proxy)
        self.recognizer = Client(self.url, self.opener)
        self.session = None

    def info(self) -> dict:
        return self.recognizer.info()

    def owner(self, name: str, body: dict):
        """A recognizer request (docs/PROTOCOL.md section 8) that must succeed."""
        reply = self.recognizer.post(name, body)
        if not reply.get('ok'):
            raise InboxError(f'the inbox refused: {reply.get("error")}')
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
            with self.opener.open(req, timeout=120) as r:
                raw = r.read()
                return raw if r.headers.get_content_type() == 'application/octet-stream' else json.loads(raw)
        except urllib.error.HTTPError as e:
            try:
                why = json.load(e).get('error')
            except (ValueError, AttributeError):
                why = f'http {e.code}'
            raise InboxError(f'the inbox refused: {why}')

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

    def set_address(self, name: str, policy: str):
        s = rules.address_statement(name, policy, self.call('list')['sequence'] + 1)
        self.call('address', signed_in=False, name=name, policy=policy, sequence=int(s.rpartition(' ')[2]),
                  **self._approve(s))

    def release(self, ids):
        held = {m['id']: m['from'] for m in self.call('list')['messages'] if m['state'] == 'held'}
        if not set(ids) <= set(held):
            raise InboxError('not held: ' + ', '.join(i for i in ids if i not in held))
        s = rules.release_statement([(i, held[i]) for i in ids])
        self.call('release', signed_in=False, ids=list(ids), **self._approve(s))

    def replace(self, generation: int):
        self.owner('replace', self.holder.replace(self.info(), self.domain, generation))
        self.session = None


class LocalMail:
    """The messages on this computer, sealed as they came, and an index of who wrote what, sealed too."""

    def __init__(self, path: str, holder, domain: str):
        self.path, self.holder, self.domain = path, holder, domain
        self._keys = {}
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
        os.replace(path + '.tmp', path)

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
        return raw

    def forget(self, mid: str):
        if os.path.exists(self._file(mid)):
            os.unlink(self._file(mid))

    def renew(self):
        """After a replacement: seal everything here to the new key, so that the old one opens nothing."""
        for mid in self.ids():
            with open(self._file(mid), 'rb') as f:
                sealed = f.read()
            if seal.generation_of(sealed) != self._generation():
                self._write(self._file(mid), self._seal(self.open(sealed)))
        self.index()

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
        now = {mid: had[mid] if mid in had else mail.summary(self.read(mid)) for mid in self.ids()}
        if now != had or not fresh:
            self._write(path, self._seal(json.dumps(now).encode()))
        return now


class Account:
    """One inbox set up on this computer: its settings, the holder, the connection and the mail here."""

    def __init__(self, a, home, domain: str = None):
        names = [n[6:-5] for n in sorted(os.listdir(a.home) if os.path.isdir(a.home) else [])
                 if n.startswith('inbox-') and n.endswith('.json')]
        if domain is None and len(names) != 1:
            raise InboxError('which inbox? --inbox ' + ' or '.join(names) if names else 'no inbox here: claim one first')
        self.home, self.domain = home, domain or names[0]
        self.settings = home.load_optional(f'inbox-{self.domain}.json')
        if not self.settings:
            raise InboxError(f'{self.domain} is not set up here')
        self.holder, self.save = cli.open_holder(a, home, secrets(a))
        self.conn = Connection(self.holder, self.domain, self.settings['url'], self.settings['proxy'])
        self.local = LocalMail(os.path.join(a.home, f'mail-{self.domain}'), self.holder, self.domain)

    def keep_settings(self):
        self.home.save(f'inbox-{self.domain}.json', self.settings, secret=True)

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
    messages, new, have = conn.call('list')['messages'], [], set(local.ids())
    for m in messages:
        if m['state'] != 'open':
            continue
        if m['id'] not in have:
            local.keep(m['id'], conn.call('get', id=m['id']))
            new.append(m['id'])
        if remove:
            conn.call('delete', id=m['id'])     # only once it is safely here
    return new, [m for m in messages if m['state'] == 'held']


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
        name = os.path.basename(name.replace('\\', '/')).lstrip('.')[-100:] or 'attachment'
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


def check_domain(conn, settings) -> bool:
    kept = settings.get('domain')
    if not kept:
        print('domain: nothing kept to compare with; look at it and keep it with: domain --accept')
        return False
    changes, failures = watch.check(conn.opener, conn.domain, kept)
    for c in changes:
        print(f'DOMAIN CHANGED  {c}')
    for f in failures:
        print(f'domain: could not ask {f}')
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
        home.save(f'inbox-{a.domain}.json', {'url': a.url, 'proxy': a.proxy}, secret=True)
    finally:
        getattr(holder, 'close', lambda: None)()
    print(f'{a.domain} is yours.  Open an address next: address NAME open|held')


def run(a, home) -> int:
    if not a.software_seed and a.cmd in ('claim', 'address', 'release', 'replace'):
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
                    print(f'{mid}  {s["date"] or when(mid):16}  {s["from"][:40]:40}  {s["subject"][:60]}')

        def show_held(held):
            for m in held:
                print(f'{m["id"]}  {when(m["id"])}  held, says it is from {m["from"]}: release {m["id"]}')
        if a.cmd == 'address':
            conn.set_address(a.name_, a.policy)
            print(f'{a.name_}@{domain} is {a.policy}')
        elif a.cmd == 'status':
            r = conn.call('list')
            for name, policy in sorted(r['addresses'].items()):
                print(f'{name}@{domain}  {policy}')
            count = {s: sum(m['state'] == s for m in r['messages']) for s in ('open', 'held', 'deleted')}
            print(f'on the server: {count["open"]} open, {count["held"]} held, {count["deleted"]} deleted; '
                  f'{r["used"] >> 20} of {r["quota"] >> 20} MB used')
            print(f'on this computer: {len(local.ids())}')
        elif a.cmd == 'fetch':
            new, held = fetch(conn, local, a.remove)
            show_list(set(new))
            show_held(held)
            print(f'{len(new)} new, {len(held)} held')
        elif a.cmd == 'list':
            show_list()
            show_held([m for m in conn.call('list')['messages'] if m['state'] == 'held'])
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
                local.keep(mid, conn.call('get', id=mid))
            show_list(set(ids))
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
                    check_domain(conn, settings)
                except (InboxError, OSError) as e:
                    conn.session = None         # it may have run out
                    print(f'not reached: {e}')
                sys.stdout.flush()
                time.sleep(max(60, a.every))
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
    sub.add_parser('delete').add_argument('id')
    sub.add_parser('restore').add_argument('id')
    sub.add_parser('domain').add_argument('--accept', action='store_true')
    sub.add_parser('run').add_argument('--every', type=int, default=900)
    sub.add_parser('replace').add_argument('generation', type=int)
    a = p.parse_args(argv)
    try:
        return run(a, cli.Home(a.home))
    except (InboxError, HolderError, DeviceError, SecretStoreError, ValueError, OSError) as e:
        print(f'refused: {e}', file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    sys.exit(main())
