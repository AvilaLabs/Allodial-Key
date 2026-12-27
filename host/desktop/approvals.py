"""Signing in at a site: the site sends the browser here, the question appears in the app's window, and the browser
waits for the answer and carries it back (docs/PROTOCOL.md section 9).

Nothing is signed but what the person approves in the window.  The browser's page and the window show the same two
digits, so a question somebody else brought about does not pass for one's own.  A question goes away with its page."""

import os
import secrets
import select
import socket
import threading
import time
import types

from PySide6.QtCore import Property, QObject, Qt, QTimer, Signal, Slot

from authority import app as A
from authority import cli
from authority.holder import DeviceUnavailable, HolderError
from authority.protocol import NO_CONTACT, ProtocolError
from authority.secret_store import SecretStoreError, get_everyday, make_store

from . import replace, words
from .page import Worker, shown
from .setup import SetupError

IDENTITY = 0
QUESTIONS_MAX = 20
GONE = 4.0              # seconds after which a page that no longer waits is taken for closed
HOLD = 20.0             # how long one request of the browser's is held open
WAITING, SIGNED, DENIED = 'waiting', 'signed', 'denied'


class Question:
    def __init__(self, request: dict, now: float):
        self.id, self.request, self.code = os.urandom(32).hex(), request, f'{secrets.randbelow(100):02d}'
        self.state, self.body = WAITING, None
        self.asked, self.seen, self.watched = now, now, 0


class Desk:
    """The questions, between the browser's requests and the window.  `changed` is called when there is something new."""

    def __init__(self, changed, clock=time.monotonic):
        self.questions, self._changed, self._clock = {}, changed, clock
        self._news = threading.Condition()

    def ask(self, request: dict):
        """A new question, or None if there are too many."""
        with self._news:
            self._sweep()
            if len(self.questions) >= QUESTIONS_MAX:
                return None
            q = Question(request, self._clock())
            self.questions[q.id] = q
        self._changed()
        return q

    def _sweep(self):
        now = self._clock()
        for q in [q for q in self.questions.values() if not q.watched and now - q.seen > GONE]:
            del self.questions[q.id]

    def first(self):
        """The question to show: the oldest one whose page still waits."""
        with self._news:
            self._sweep()
            return next((q for q in self.questions.values() if q.state == WAITING), None)

    def answer(self, question_id: str, state: str, body: dict = None) -> bool:
        with self._news:
            q = self.questions.get(question_id)
            if not q or q.state != WAITING:
                return False
            q.state, q.body = state, body
            self._news.notify_all()
        return True

    def wait(self, question_id: str, gone, hold: float = HOLD):
        """Wait with the browser until the question is answered.  The question, which is over once its answer was
        given out here; None if there is none such.  `gone` says whether the browser has left."""
        with self._news:
            q = self.questions.get(question_id)
            if not q:
                return None
            until = self._clock() + hold
            q.watched += 1
            try:
                while q.state == WAITING and self._clock() < until and not gone():
                    self._news.wait(0.3)
            finally:
                q.watched, q.seen = q.watched - 1, self._clock()
            if gone() or q.state != WAITING:
                self.questions.pop(question_id, None)
        self._changed()
        return q


class Handler(A._Handler):
    def do_GET(self):
        path, _, question = self.path.partition('?')
        if path != '/wait':
            # an image or a frame in somebody's page asks nothing: only a page of its own does
            if self.headers.get('Sec-Fetch-Dest', 'document') != 'document' and path == '/authorize':
                return self._error(403, 'only a link asks for this')
            return super().do_GET()
        if self._refused():
            return None
        q = self.app.wait(question, self._gone)
        if q is None:
            return self._error(404, 'This question is over. Start again from the site.')
        if q.state == SIGNED:
            return self._answer(q.request, q.body)
        if q.state == DENIED:
            return self._send(200, A.page('Denied', '<h1>Denied</h1><p>Nothing was signed. This tab can be closed.</p>'))
        return self._waiting(q)

    def do_POST(self):
        self._error(404, 'not found')

    def _send(self, *a):
        try:
            super()._send(*a)
        except ConnectionError:     # the page was closed meanwhile
            self.close_connection = True

    def _ask(self, request: dict):
        q = self.app.ask(request)
        if q is None:
            return self._error(503, 'Too many questions are waiting in the app.')
        return self._waiting(q)

    def _waiting(self, q: Question):
        self._send(200, A.page('Waiting for Allodial Key', (
            '<h1>Continue in the Allodial Key app</h1>'
            f'<p>It shows the number</p><p><b>{q.code}</b></p>'
            '<p>This page goes on by itself after the answer there.</p>'),
            f'<meta http-equiv="refresh" content="0;url=/wait?{q.id}">'))

    def _gone(self) -> bool:
        try:
            return bool(select.select([self.connection], [], [], 0)[0]) and not self.connection.recv(1, socket.MSG_PEEK)
        except OSError:
            return True


class Approvals(QObject, Worker):
    changed = Signal()
    heard = Signal(str, float)
    finished = Signal(str, str)
    news = Signal()             # from the threads that serve the browser
    arrived = Signal()          # a question to show: the window comes forward
    device = Signal(str)        # which question needs the device
    busy = Property(bool, lambda self: self._busy, notify=changed)
    phase = Property(str, lambda self: self._phase, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, home: str, store: str, key, port: int = A.PORT):
        super().__init__()
        self._start()
        self._home, self._store_kind, self._key, self._q = home, store, key, None
        self._desk = Desk(self.news.emit)
        self.news.connect(self._on_news, Qt.QueuedConnection)
        self.device.connect(self._on_device, Qt.QueuedConnection)
        self._timer = QTimer(self, interval=1500, timeout=self._on_news)       # for a page that is no longer there
        key.changed.connect(self._on_news, Qt.QueuedConnection)
        try:
            self._server = A.make_app_server(self._desk, port, Handler)
            self._server.daemon_threads = True
            threading.Thread(target=self._server.serve_forever, daemon=True).start()
        except OSError:         # another copy of the app, or another program
            self._server = None

    def close(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    listening = Property(bool, lambda self: self._server is not None, constant=True)
    asking = Property(bool, lambda self: self._q is not None, notify=changed)
    question = Property(str, lambda self: self._q.id if self._q else '', notify=changed)
    code = Property(str, lambda self: self._q.code if self._q else '', notify=changed)
    title = Property(str, lambda self: self._words(0), notify=changed)
    text = Property('QVariantList', lambda self: shown(self._words(1)), notify=changed)

    def _words(self, i: int) -> str:
        if not self._q:
            return ''
        r = self._q.request
        action = 'forget' if r['action'] == 'contact' and r['address'] == NO_CONTACT else r['action']
        return words.APPROVE[action][i].replace('{site}', r['context']).replace('{address}', r.get('address') or '')

    @Slot(str)
    def deny(self, question_id: str):
        if not self._busy:
            self._desk.answer(question_id, DENIED)
            self._on_news()

    @Slot(str)
    def approve(self, question_id: str):
        """The question that was on the screen when the button was pressed, and no other."""
        q = self._q
        if q and q.id == question_id and not self._busy and not self._key.working:
            self._key.clearError()
            self._work(lambda: self._sign(q, None), 'sign')

    # -- underneath

    def _sign(self, q: Question, dev):
        """An everyday sign-in needs only this computer.  The rest is signed on the device: `dev`, once it is there."""
        def device():
            if dev is None:
                raise DeviceUnavailable('later')
            return dev
        store, r = make_store(self._store_kind, self._home), q.request
        if not get_everyday(store, IDENTITY):
            raise SetupError('Put the everyday key on this computer first, on the Device page.')
        with replace.STATE:
            a = types.SimpleNamespace(wallet=IDENTITY, software_seed=None, home=self._home, open_device=device)
            holder, save = cli.open_holder(a, cli.Home(self._home), lambda: store)
            info = {'context': r['context'], 'challenge': r['challenge'], 'cutoff': None}
            try:
                if r['action'] == 'signup':
                    body = holder.signup(info, r['context'])
                    holder.known[r['context']]['url'] = A.origin_of(r['return'])
                elif r['action'] == 'signin':
                    body = holder.signin(info, r['context'])
                else:
                    body = holder.set_contact(info, r['context'], r['address'], r['sequence'])
                save()
            except DeviceUnavailable:
                if dev is not None:
                    raise
                self.device.emit(q.id)
                return
            except (HolderError, ProtocolError, ValueError) as e:
                raise SetupError(f'It could not be signed: {e}.') from None
        self._desk.answer(q.id, SIGNED, body)

    @Slot(str)
    def _on_device(self, question_id: str):
        if self._q and self._q.id == question_id:
            q = self._q
            self._key.ask('site', lambda dev: self._sign(q, dev))
            self.changed.emit()

    @Slot()
    def _on_news(self):
        """Show the oldest question that still waits; the one being signed stays."""
        if self._busy or self._key.working:
            return
        q = self._desk.first()
        if (q and q.id) != (self._q and self._q.id):
            self._q, self._error = q, ''
            self._key.clearError()
            self.changed.emit()
            if q:
                self._timer.start()
                self.arrived.emit()
            else:
                self._timer.stop()

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy, self._phase, self._error = False, '', text
        self.changed.emit()
        self._on_news()
