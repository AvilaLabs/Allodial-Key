"""An inbox in the app, without the window (docs/INBOX.md section 6).

The inbox is a program of its own (inbox/hosted.py), started here and stopped with the app.  This side has the device and
the keys.  It gives the program the everyday key for the inbox's domain, and nothing else that is secret; it makes the
owner's signatures for it, always under that domain; and it claims the inbox or gives it a new key, with the program
only carrying the messages."""

import json
import os
import re
import subprocess
import sys
import threading

from authority import cli
from authority.holder import HolderError, NotSure
from authority.message import context_valid
from authority.secret_store import get_everyday

from . import replace
from .setup import SetupError

IDENTITY = replace.IDENTITY
SETTINGS = 'inbox.json'
FOLDER = 'inbox'
DOMAIN = re.compile(r'([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+')
WAIT = 180              # seconds for a request that goes over the network, perhaps through Tor
HOST = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# no way to the keyring, and nothing else from the session: only what Python needs, and how times are written
ENVIRONMENT = ('PATH', 'LANG', 'LC_ALL', 'LC_TIME', 'TZ', 'SYSTEMROOT', 'TEMP', 'TMP')


def settings(home: str) -> dict:
    """{'domain', 'url', 'proxy'} of the inbox in the app, or {}."""
    d = cli.Home(home).load_optional(SETTINGS)
    if d and not (all(isinstance(d.get(k), str) for k in ('domain', 'url')) and d.get('proxy') in (None, 'tor')):
        raise cli.FileDamaged(os.path.join(home, SETTINGS))
    return d


def wanted(domain: str, url: str, tor: bool) -> dict:
    """Settings from what the person typed."""
    domain, url = domain.strip().lower().rstrip('.'), url.strip().rstrip('/')
    if not context_valid(domain) or not DOMAIN.fullmatch(domain):
        raise SetupError('Enter the inbox\'s domain, the part after the @, such as mail.example.')
    if url and '://' not in url:
        url = ('http://' if url.split('/')[0].split(':')[0].endswith('.onion') else 'https://') + url
    return {'domain': domain, 'url': url or f'https://{domain}', 'proxy': 'tor' if tor else None}


class Program:
    """The running inbox.  `info` and `post` go to its server, as authority.server.Client's do.  `told` is called, on a
    thread of its own, with what it says by itself: 'ask' (number, statement), 'news', 'missing', 'ended'."""

    def __init__(self, home: str, where: dict, told):
        self.domain, self._told = where['domain'], told
        self._waiting, self._number, self._lock = {}, 0, threading.Lock()
        folder = os.path.join(home, FOLDER)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        start = f'import sys; sys.path.insert(0, {HOST!r}); from inbox.hosted import main; main()'
        self._p = subprocess.Popen([sys.executable, '-I', '-c', start], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   env={k: os.environ[k] for k in ENVIRONMENT if k in os.environ}, cwd=folder,
                                   encoding='utf-8', creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        threading.Thread(target=self._listen, daemon=True).start()
        try:
            self.call('start', folder=folder, **where)
        except BaseException:
            self.close()
            raise

    def _listen(self):
        for line in self._p.stdout:
            m = json.loads(line)
            if 'id' in m:
                box = self._waiting.pop(m['id'], None)
                if box:
                    box[1] = m
                    box[0].set()
            else:
                self._told(self, m)
        with self._lock:
            left, self._waiting = self._waiting, None
        for box in left.values():
            box[0].set()
        self._told(self, {'ended': True})

    def _send(self, m: dict):
        try:
            self._p.stdin.write(json.dumps(m) + '\n')
            self._p.stdin.flush()
        except (OSError, ValueError):
            raise SetupError('The inbox has stopped.') from None

    def call(self, do: str, /, **what):
        box = [threading.Event(), None]
        with self._lock:
            if self._waiting is None:
                raise SetupError('The inbox has stopped.')
            self._number += 1
            number, self._waiting[self._number] = self._number, box
            self._send({'id': number, 'do': do} | what)
        if not box[0].wait(WAIT):
            raise SetupError(f'{self.domain} did not answer.')
        if box[1] is None:
            raise SetupError('The inbox has stopped.')
        if 'error' in box[1]:
            raise SetupError(f'{self.domain}: {box[1]["error"]}.')
        return box[1]['ok']

    def info(self) -> dict:
        return self.call('info')

    def post(self, name: str, body: dict) -> dict:
        return self.call('post', name=name, body=body)

    def answer(self, number: int, ok: dict = None, error: str = ''):
        with self._lock:
            self._send({'answer': number} | ({'error': error.rstrip('.')} if ok is None else {'ok': ok}))

    def yours(self, home: str, store, *earlier) -> str:
        """Give it the account as this computer has it now, and its keys; the link to its page."""
        holder, _ = _holder(None, home, store)
        record = holder.known[self.domain]
        keys = {}
        for g in {record['generation'], *earlier}:
            branches = next(iter(replace.keys(store, g)), None) or holder.kept.get(g)
            if not branches:
                raise SetupError(f'The inbox still has everyday key number {g + 1}, which this computer does not have.')
            holder.kept[g] = branches
            keys[g] = holder.everyday_key(self.domain, g).private.hex()
        return self.call('yours', record=record, keys=keys)

    def close(self):
        try:
            self._p.stdin.close()
        except OSError:
            pass
        try:
            self._p.wait(5)
        except subprocess.TimeoutExpired:
            self._p.kill()
            self._p.wait()


def _holder(dev, home: str, store):
    if not get_everyday(store, IDENTITY):
        raise SetupError('Put the everyday key on this computer first, on the Device page.')
    return replace._holder(dev, home, store)


def known(home: str, domain: str) -> bool:
    """Whether this computer has the account at this inbox already."""
    return any(c == domain for c, _, _ in replace.told(home))


def _taken(program, name: str, body: dict) -> dict:
    reply = program.post(name, body)
    if not reply.get('ok'):
        raise SetupError(f'{program.domain} refused: {reply.get("error", "no reason given")}.')
    return body


def take(dev, home: str, store, program: Program, code: str):
    """Become the holder of a new inbox with its claim code, or without one find the account at an inbox that is this
    person's already."""
    domain = program.domain
    with replace.STATE:
        holder, save = _holder(dev, home, store)
        try:
            info = program.info()
            if code.strip():
                reply = program.post('signup', holder.signup(info, domain) | {'claim': code.strip()})
                if not reply.get('ok'):
                    raise SetupError(f'{domain} refused: {reply.get("error", "no reason given")}.')
            else:
                try:
                    record = cli.find_account(holder, program, info, domain)
                except NotSure as e:        # an inbox has one account, which its code was needed for, so no stranger's
                    if len(e.whole) != 1:
                        raise
                    record = cli.find_account(holder, program, info, domain, e.whole[0])
                    if record['generation'] >= holder.generation:
                        raise SetupError('The inbox has an everyday key that your device does not make, from before a seed was replaced '
                                         'maybe. Replace the everyday key on the Device page, and then look for the inbox again.')
                    replace.applied(holder, domain, 'replace', _taken(program, 'replace', holder.replace(info, domain, holder.generation)))
                if record['generation'] not in holder.kept and record['generation'] <= holder.generation:
                    holder.kept[record['generation']] = dev.get_everyday_branches(record['generation'], IDENTITY)
        except HolderError as e:
            raise SetupError(f'{domain}: {e}.') from None
        if holder.known[domain]['generation'] > holder.generation:
            raise SetupError(f'The inbox has everyday key number {holder.known[domain]["generation"] + 1}, newer than the one here. '
                             'Get that one first, on the Device page under Replace it.')
        save()


def approve(dev, home: str, store, domain: str, statement: str) -> dict:
    """The owner's signatures on a text of the inbox's.  The device shows it, with the domain."""
    holder, _ = _holder(dev, home, store)
    try:
        return holder.approve({'context': domain}, domain, statement)
    except HolderError as e:
        raise SetupError(f'It could not be signed: {e}.') from None


def key_from_device(dev, home: str, store, program: Program, generation: int):
    """An everyday key from before, for mail that came under it; the program keeps it, sealed."""
    holder, _ = _holder(dev, home, store)
    program.call('yours', record=holder.known[program.domain], keys={
        generation: holder.everyday_key(program.domain, generation).private.hex()})
