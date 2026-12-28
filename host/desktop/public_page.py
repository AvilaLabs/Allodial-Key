"""The page for public accounts in the window: protecting one, and what happened to them since."""

import functools
import json
import random
import time

from PySide6.QtCore import Property, QObject, Qt, QTimer, Signal, Slot

from authority import atproto, plc

from . import public, words
from .page import Worker, shown
from .setup import SetupError


class Accounts(QObject, Worker):
    changed = Signal()
    heard = Signal(str, float)
    finished = Signal(str, str)
    got = Signal(str)           # JSON: what came of something, for the window's own thread
    alarm = Signal()            # a record is not as its owner left it
    busy = Property(bool, lambda self: self._busy, notify=changed)
    phase = Property(str, lambda self: self._phase, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, home: str, store: str, key, way=None):
        super().__init__()
        self._start()
        self._home, self._key = home, key
        self._way = way or functools.partial(public.Way, home)
        self._step, self._found, self._stands, self._trouble = '', {}, {}, ''
        self._history = self._account = None    # of the account that is being protected
        self._asked = False         # the device is busy for this page
        self.got.connect(self._on_got, Qt.QueuedConnection)
        key.finished.connect(self._on_key, Qt.QueuedConnection)
        key.dropped.connect(self._on_key, Qt.QueuedConnection)
        self._clock = QTimer(self, interval=60_000, timeout=self._due)
        self._next = 0

    step = Property(str, lambda self: self._step, notify=changed)       # of protecting one: '', 'name', 'password', 'step', 'code'
    text = Property('QVariantList', lambda self: shown(words.ACCOUNTS[self._step].replace('{server}', self._found.get('server', ''))
                                                       .replace('{name}', self._found.get('name', ''))), notify=changed)
    offer = Property('QVariantList', lambda self: shown(words.ACCOUNTS_OFFER), constant=True)
    help = Property('QVariantList', lambda self: [{'ask': a, 'answer': b} for a, b in words.HELP['accounts']], constant=True)
    accounts = Property('QVariantList', lambda self: self._shown(), notify=changed)
    some = Property(bool, lambda self: bool(self._listed()), notify=changed)
    behind = Property(bool, lambda self: any(public.behind(self._home, a) for a in self._listed().values()), notify=changed)
    trouble = Property(str, lambda self: self._damaged() or self._trouble, notify=changed)
    damaged = Property(bool, lambda self: bool(self._damaged()), notify=changed)

    def _listed(self) -> dict:
        try:
            return public.load(self._home)
        except SetupError:
            return {}

    def _damaged(self) -> str:
        try:
            public.load(self._home)
            return ''
        except SetupError as e:
            return str(e)

    def _shown(self) -> list:
        out = []
        for did, a in self._listed().items():
            s = self._stands.get(did, {})
            state, until = s.get('state', ''), s.get('until')
            now = time.time()
            undo = bool(until) and until > now
            if state == public.CHANGED:
                text = ' '.join(words.CHANGES[c].replace('{server}', _host(s['server']) or 'none').replace('{name}', s['handle'] or 'missing') for c in s['changes'])
                text += ' ' + (words.CAN_UNDO.replace('{until}', _when(until)) if undo else words.CANNOT_UNDO)
            elif state in words.STANDS:
                text = words.STANDS[state]
            else:
                text = ''
            out.append({'did': did, 'name': a['handle'] or did, 'state': state, 'text': text, 'undo': 'yes' if undo else '',
                        'behind': 'yes' if public.behind(self._home, a) else '',
                        'late': 'yes' if now - a['checked'] > plc.WINDOW.total_seconds() / 2 else '',
                        'checked': _when(a['checked']), 'server': _host(s.get('server', ''))})
        return out

    # -- protecting one

    @Slot()
    def begin(self):
        if not self.working:
            self._forget_step('name')

    @Slot()
    def cancel(self):
        if not self.working:
            self._forget_step('')

    @Slot(str)
    def find(self, who: str):
        def work():
            h = public.find(self._way(), who)
            self._history = h
            self.got.emit(json.dumps({'found': {'did': h.did, 'name': plc.handle(h.now) or h.did, 'server': _host(plc.server(h.now) or '')}}))
        if self._step == 'name' and not self.working:
            self._key.clearError()
            self._work(work, 'find')

    @Slot(str, str)
    def signIn(self, password: str, code: str):
        """The password goes to the account's server from here, and is not kept."""
        def work():
            try:
                self._account = public.sign_in(self._way(), self._history, password, code)
            except atproto.NeedsCode:
                self.got.emit(json.dumps({'step': 'step'}))
            else:
                self.got.emit(json.dumps({'step': 'code'}))
        if self._step in ('password', 'step') and not self.working:
            self._work(work, 'signin')

    @Slot(str)
    def protect(self, code: str):
        def work():
            public.protect(self._home, self._way(), self._account, *self._found['key'], code)
            self._account = None        # signed out
            self.got.emit(json.dumps({'done': self._found['did']}))
        if self._step == 'code' and not self.working:
            self._work(work, 'protect')

    # -- what the device does

    working = Property(bool, lambda self: self._busy or self._key.working, notify=changed)

    def _ask(self, act):
        if self.working:
            return
        self._error, self._asked = '', True
        self._key.clearError()
        self._key.ask('public', act)
        if not self._key.working:       # it could not begin
            self._on_key('error', self._key.error)
        self.changed.emit()

    def _ask_key(self):
        did = self._found['did']

        def act(dev):
            left = public.take_over(dev, self._home, self._way(), did)
            self.got.emit(json.dumps({'key': left} if left else {'done': did}))
        self._ask(act)

    @Slot()
    def askKey(self):
        """Once more, if the device was not there the first time."""
        if self._step == 'key':
            self._ask_key()

    @Slot(str)
    def undo(self, did: str):
        def act(dev):
            public.undo(dev, self._home, self._way(), did)
            self.got.emit(json.dumps({'done': did}))
        if did in self._listed():
            self._ask(act)

    @Slot(str)
    def renew(self, did: str):
        """The device's key goes first again, or its new one takes the old one's place."""
        def act(dev):
            left = public.take_over(dev, self._home, self._way(), did, self._listed()[did]['key'])
            if left:
                raise SetupError('No key of this device is in the record any more. Remove the account from the app, and protect it anew.')
            self.got.emit(json.dumps({'done': did}))
        if did in self._listed():
            self._ask(act)

    # -- looking after them

    def start(self):
        """The app was opened."""
        self._clock.start()
        self.look()

    @Slot()
    def look(self):
        if self._listed():
            self._next = time.monotonic() + public.AGAIN        # unless it goes well
            self._work(self._look, 'look')

    def _look(self, only=None):
        way, wrong, names = self._way(), '', [only] if only else list(public.load(self._home))
        random.shuffle(names)
        for did in names:
            try:
                self.got.emit(json.dumps({'stands': public.look(self._home, way, did), 'did': did}))
            except SetupError as e:
                wrong = str(e)
        self.got.emit(json.dumps({'trouble': wrong}))

    def _due(self):
        if time.monotonic() >= self._next and not self.working and not self._step:
            self.look()

    @Slot(str)
    def accept(self, did: str):
        s = self._stands.get(did)
        if s and not self.working:
            public.accept(self._home, did, s['cid'], s['handle'])
            self._work(lambda: self._look(did), 'look')

    @Slot(str)
    def remove(self, did: str):
        if not self.working:
            public.forget(self._home, did)
            self._stands.pop(did, None)
            self.changed.emit()

    @Slot()
    def startOver(self):
        """The list cannot be read: away with it."""
        if self.damaged and not self.working:
            public.clear(self._home)
            self.changed.emit()

    def close(self):
        account, self._account = self._account, None
        if account:
            account.close()

    # -- underneath

    def _forget_step(self, step: str):
        self._step, self._found, self._error, self._history = step, {}, '', None
        self._key.clearError()
        if self._account:
            account, self._account = self._account, None
            self._work(account.close, 'signout')
        self.changed.emit()

    @Slot(str)
    def _on_got(self, text: str):
        m = json.loads(text)
        if 'found' in m:
            self._found, self._step = m['found'], 'key'
            QTimer.singleShot(0, self._ask_key)
        elif 'key' in m:
            self._found['key'], self._step = m['key'], 'password'
        elif 'step' in m:
            self._step = m['step']
        elif 'done' in m:
            self._step, self._found, self._history = '', {}, None
            QTimer.singleShot(0, functools.partial(self._again, m['done']))
        elif 'stands' in m:
            before = self._stands.get(m['did'], {})
            self._stands[m['did']] = m['stands']
            if m['stands']['state'] != public.SAME and before.get('cid') != m['stands']['cid']:
                self.alarm.emit()
        elif 'trouble' in m:
            self._trouble = m['trouble']
            if not m['trouble']:
                self._next = time.monotonic() + public.EVERY * random.uniform(0.8, 1.2)
        self.changed.emit()

    def _again(self, did: str):
        """See how it stands after something was done to it."""
        if not self._work(lambda: self._look(did), 'look'):
            QTimer.singleShot(300, functools.partial(self._again, did))

    @Slot(str, str)
    def _on_key(self, kind: str, text: str):
        if self._asked and not self._key.working:
            self._asked = False
            self._error = text if kind else ''
        self.changed.emit()

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy, self._phase = False, ''
        if kind:
            self._error = text
        self.changed.emit()


def _when(t: float) -> str:
    return time.strftime('%d %B, %H:%M', time.localtime(t)).lstrip('0')


def _host(url: str) -> str:
    return url.partition('://')[2].split('/')[0] or url
