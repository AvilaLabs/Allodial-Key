"""The inbox as a program of the desktop app's: the app starts it, and it ends with the app.  docs/INBOX.md section 6.

It talks to the app over its standard input and output, one JSON object a line, and gets from it what it needs and no
more: its folder, where the inbox is, and the everyday key for that one domain.  It has no way to the device.  What the
owner has to approve it sends to the app, which asks for it under the inbox's own name.

The app asks {id, do, ...} and gets {id, ok} or {id, error}:
  start    {folder, domain, url, proxy}
  info, post {name, body}             a request to the inbox's server, carried for the app: claiming it, a new key
  yours    {record, keys}             the account and its everyday keys by generation; the reply is the page's link
It asks {ask, statement} and gets {answer, ok} or {answer, error}.  By itself it says {news} after each look at the
server and {missing} for an everyday key that some mail needs."""

import itertools
import json
import os
import threading

from authority import secp
from authority.cli import Home
from authority.holder import Holder, HolderError
from authority.keys import EverydayKey

from . import app, seal
from .client import Account, Connection, InboxError

KEYS = 'keys.sealed'


class Hosted(Holder):
    """One account, whose owner is asked through the app."""

    def __init__(self, domain: str, approve, missing):
        super().__init__()
        self.domain, self.keys, self._approve, self._missing = domain, {}, approve, missing

    def _private(self, context, generation) -> bytes:
        if context != self.domain:
            raise HolderError(f'not the inbox at {self.domain}')
        g = self._gen(context) if generation is None else generation
        if g not in self.keys:
            self._missing(g)
            raise HolderError(f'some mail came under everyday key number {g + 1}, which this computer does not have. '
                              'The Allodial Key app can ask the device for it')
        return self.keys[g]

    def everyday_key(self, context, generation=None):
        return EverydayKey(self._private(context, generation))

    def everyday_seckey(self, context, generation=None):
        return self._private(context, generation)[:32]      # all that mail needs, and all there is of a key from an older app

    def approve(self, info, expect, message):
        self._check_context(info, expect)
        return self._approve(message)


class Page(app.App):
    """The page's program, which also tells the app how things stand."""

    def __init__(self, make_account, tell):
        super().__init__(make_account, False)
        self._tell = tell

    def fetch(self, body=None) -> dict:
        state = super().fetch(body)
        self._tell({'unread': sum(m['unread'] and not m['trash'] for m in state['messages']), 'held': len(state['held']),
                    'error': state['error'] or '', 'warnings': [w[1] for w in state['warnings']]})
        return state


class Program:
    def __init__(self, lines, out):
        self._lines, self._out, self._lock = lines, out, threading.Lock()
        self._asked, self._numbers = {}, itertools.count(1)
        self.holder = self.conn = self.page = self.link = None

    def say(self, what: dict):
        with self._lock:
            self._out.write(json.dumps(what) + '\n')
            self._out.flush()

    def ask(self, statement: str) -> dict:
        """The owner's signatures, however long that takes."""
        n, done = next(self._numbers), threading.Event()
        self._asked[n] = box = [done, None]
        self.say({'ask': n, 'statement': statement})
        done.wait()
        if 'error' in box[1]:
            raise InboxError(box[1]['error'])
        return box[1]['ok']

    def run(self):
        for line in self._lines:
            m = json.loads(line)
            if 'answer' in m:
                box = self._asked.pop(m['answer'])
                box[1] = m
                box[0].set()
            else:
                threading.Thread(target=self._do, args=(m,), daemon=True).start()
        # the app is gone.  Every file here is whole at any moment, so there is nothing to finish

    def _do(self, m: dict):
        try:
            r = {'ok': {'start': self.start, 'info': self.info, 'post': self.post, 'yours': self.yours}[m['do']](m)}
        except app.ERRORS as e:
            r = {'error': str(e) or type(e).__name__}
        except Exception as e:      # never an app that waits for ever
            r = {'error': f'{type(e).__name__}: {e}'}
        self.say(r | {'id': m['id']})

    def start(self, m):
        if not secp.native():
            raise InboxError('the signing library is missing')
        self.folder, self.where = m['folder'], {'url': m['url'], 'proxy': m['proxy']}
        self.holder = Hosted(m['domain'], self.ask, lambda g: self.say({'missing': g}))
        self.conn = Connection(self.holder, m['domain'], **self.where)

    def info(self, m):
        return self.conn.info()

    def post(self, m):
        return self.conn.recognizer.post(m['name'], m['body'])

    def yours(self, m):
        h, first = self.holder, self.page is None
        if first:
            home, name = Home(self.folder), f'inbox-{h.domain}.json'
            home.save(name, home.load_optional(name) | self.where)
            h.known[h.domain] = m['record']
            self._take(m['keys'])
            self.page = Page(lambda: Account(None, home, h.domain, h), lambda news: self.say({'news': news}))
            local = self.page.account.local
            h.keys = self._old_keys(local) | h.keys
        with self.page.lock:
            h.known[h.domain] = m['record']
            self._take(m['keys'])
            local, self.page.account.conn.session = self.page.account.local, None
            # under the newest key: the mail here, and the keys from before for mail that is still at the server
            local._write(os.path.join(local.path, KEYS), local._seal(json.dumps(
                {g: k.hex() for g, k in h.keys.items()}).encode()))
            local.renew()
        if first:
            server, self.link = app.make_server(self.page)
            for work in (server.serve_forever, self.page.background):
                threading.Thread(target=work, daemon=True).start()
        else:
            threading.Thread(target=self.page.fetch, daemon=True).start()
        return self.link

    def _take(self, keys: dict):
        self.holder.keys.update((int(g), bytes.fromhex(k)) for g, k in keys.items())

    @staticmethod
    def _old_keys(local) -> dict:
        try:
            with open(os.path.join(local.path, KEYS), 'rb') as f:
                return {int(g): bytes.fromhex(k) for g, k in json.loads(local.open(f.read())).items()}
        except (FileNotFoundError, seal.SealError, ValueError):
            return {}


def main():
    # what goes to the app goes only from here: anything else that prints, prints to the error output
    out = os.fdopen(os.dup(1), 'w', encoding='utf-8')
    os.dup2(2, 1)
    Program(open(0, encoding='utf-8'), out).run()
    os._exit(0)
