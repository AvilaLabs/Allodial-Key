"""The inbox's page in the window: adding it, opening it, and what it needs the device for."""

import json
import os
import threading

from PySide6.QtCore import Property, QObject, Qt, Signal, Slot

from authority.browser import open_browser
from authority.cli import FileDamaged, Home
from authority.secret_store import make_store

from . import hot, inbox, replace, words
from .page import Worker, shown
from .setup import SetupError


class Inbox(QObject, Worker):
    changed = Signal()
    heard = Signal(str, float)
    finished = Signal(str, str)
    said = Signal(object, str)      # what the running inbox says by itself, and which one said it
    ready = Signal(str)             # its page's link
    busy = Property(bool, lambda self: self._busy, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, home: str, store: str, key, browser=open_browser):
        super().__init__()
        self._start()
        self._home, self._store_kind, self._key, self._browser = home, store, key, browser
        self._spoiled = False
        try:
            self._where = inbox.settings(home)
        except FileDamaged as e:
            self._spoiled = True
            self._where, self._error = {}, f'{e} Or add the inbox again.'
        self._program, self._link, self._news, self._missing = None, '', {}, None
        self._asked = None          # (number, statement) that waits for the device
        self._opening = False
        self._lock = threading.Lock()
        self.said.connect(self._on_said, Qt.QueuedConnection)
        self.ready.connect(self._on_ready, Qt.QueuedConnection)
        key.finished.connect(self._on_key, Qt.QueuedConnection)
        key.dropped.connect(self._on_key, Qt.QueuedConnection)
        key.inbox = self

    added = Property(bool, lambda self: bool(self._where), notify=changed)
    damaged = Property(bool, lambda self: not self._where and self._spoiled, notify=changed)      # there was one
    running = Property(bool, lambda self: self._link != '', notify=changed)
    domain = Property(str, lambda self: self._where.get('domain', ''), notify=changed)
    title = Property(str, lambda self: self._words(0), notify=changed)
    text = Property('QVariantList', lambda self: shown(self._words(1)), notify=changed)
    offer = Property('QVariantList', lambda self: shown(words.INBOX_OFFER), constant=True)
    torText = Property('QVariantList', lambda self: shown(words.INBOX_TOR), constant=True)
    help = Property('QVariantList', lambda self: [{'ask': a, 'answer': b} for a, b in words.HELP['inbox']], constant=True)
    news = Property(str, lambda self: self._told(), notify=changed)
    trouble = Property(str, lambda self: ' '.join([*self._news.get('warnings', []), self._news.get('error', '')]).strip(),
                       notify=changed)
    missing = Property(bool, lambda self: self._missing is not None, notify=changed)

    def _words(self, i: int) -> str:
        return words.INBOX['running' if self._link else 'starting' if self._busy else 'stopped' if self._where else 'none'][i] \
            .replace('{domain}', self._where.get('domain', ''))

    def _told(self) -> str:
        if not self._news:
            return ''
        unread, held = self._news['unread'], self._news['held']
        return ('No new mail' if not unread else f'{unread} not read yet') + (f', {held} waiting for the device' if held else '') + '.'

    # -- what the person does

    @Slot()
    def start(self):
        if self._where and not self._link:
            self._key.clearError()
            self._work(lambda: self._run(self._where), 'start')

    @Slot(str, str, str, bool)
    def add(self, domain: str, url: str, code: str, tor: bool):
        """`code` claims a new inbox; without one it is this person's already."""
        if self._where or self._busy:
            return
        self._key.clearError()
        try:
            where = inbox.wanted(domain, url, tor)
        except SetupError as e:
            self._error = str(e)
            self.changed.emit()
            return
        self._error = ''
        self.changed.emit()
        if inbox.known(self._home, where['domain']) and not code.strip():
            self._work(lambda: self._run(where), 'start')
        else:
            what = 'Create an account at' if code.strip() else 'Look for your account at'
            self._key.ask('inbox', lambda dev: self._run(where, dev, code), [(what, where['domain'])])

    @Slot()
    def open(self):
        if self._link:
            self._browser(self._link, os.path.join(self._home, inbox.FOLDER), 'inbox-open.html')
        else:
            self._opening = True
            self.start()

    @Slot()
    def stop(self):
        if not self._busy:
            self._key.clearError()
            self.close()
            self.changed.emit()

    @Slot()
    def remove(self):
        """Out of the app.  The mail on this computer, the account and the inbox itself stay."""
        if not self._busy:
            self.close()
            os.unlink(os.path.join(self._home, inbox.SETTINGS))
            self._where, self._spoiled = {}, False
            self.changed.emit()

    @Slot()
    def askMissing(self):
        g, program = self._missing, self._program
        if g is not None and program:
            self._key.ask('earlier', lambda dev: inbox.key_from_device(dev, self._home, self._store(), program, g),
                          hot.shows_everyday(g))

    def close(self):
        with self._lock:
            program, self._program = self._program, None
        self._link, self._news, self._missing, self._asked = '', {}, None, None
        if program:
            program.close()

    # -- for the device's page, which gives every place the new key

    def place(self, context: str):
        """What reaches the inbox, if that is what this place is, and what to do once it has the new key."""
        if context != self._where.get('domain'):
            return None, lambda: None
        program = self._program
        if not program:
            raise SetupError('Start the inbox first, on its page.')
        return program, lambda: program.yours(self._home, self._store())

    # -- underneath

    def _store(self):
        return make_store(self._store_kind, self._home)

    def _run(self, where: dict, dev=None, code: str = ''):
        """Start it, claim or find it if the device is here for that, and give it its key."""
        store = self._store()
        program = inbox.Program(self._home, where, lambda p, m: self.said.emit(p, json.dumps(m)))
        try:
            if dev:
                inbox.take(dev, self._home, store, program, code)
            # with the keys from before: it may have stopped between the new key and sealing its mail again
            link = program.yours(self._home, store, *replace.kept(store))
        except BaseException:
            program.close()
            raise
        Home(self._home).save(inbox.SETTINGS, where)
        with self._lock:
            old, self._program = self._program, program
        if old:
            old.close()
        self.ready.emit(json.dumps({'where': where, 'link': link}))

    @Slot(str)
    def _on_ready(self, text: str):
        m = json.loads(text)
        self._where, self._link = m['where'], m['link']
        self.changed.emit()
        if self._opening:
            self._opening = False
            self.open()

    @Slot(object, str)
    def _on_said(self, program, text: str):
        m = json.loads(text)
        if program is not self._program:
            return
        if 'news' in m:
            self._news = m['news']
        elif 'missing' in m:
            self._missing = m['missing']
        elif 'ended' in m:
            self.close()
            self._error = 'The inbox has stopped.'
        elif 'ask' in m:
            self._ask(program, m['ask'], m['statement'])
        self.changed.emit()

    def _ask(self, program, number: int, statement: str):
        if self._asked or self._key.working:
            return self._answer(program, number, error='The device is busy with something else in the Allodial Key app')

        def act(dev):
            ok = inbox.approve(dev, self._home, self._store(), program.domain, statement)
            self._asked = None
            self._answer(program, number, ok)
        self._asked = program, number
        self._key.ask('inbox', act, hot.shows_text(program.domain, statement))
        if not self._key.working:
            self._on_key('error', self._key.error)

    @Slot(str, str)
    def _on_key(self, kind: str, text: str):
        """The device's page is done with something.  If the inbox still waits for an answer, that did not go well."""
        if self._key.working:
            return
        if self._asked:
            (program, number), self._asked = self._asked, None
            self._answer(program, number, error=text or 'It was not approved')
        self.changed.emit()

    @staticmethod
    def _answer(program, number: int, ok: dict = None, error: str = ''):
        try:
            program.answer(number, ok, error)
        except SetupError:
            pass

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy, self._phase, self._error = False, '', text
        if kind:
            self._opening = False
        self.changed.emit()
