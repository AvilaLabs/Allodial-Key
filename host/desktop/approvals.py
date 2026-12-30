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

from PySide6.QtCore import Property, QObject, Qt, QTimer, Signal, Slot

from authority import app as A
from authority import asking, encryption
from authority.holder import DeviceUnavailable
from authority.protocol import NO_CONTACT, ProtocolError
from authority.secret_store import SecretStoreError, make_store
from authority.sites import SitesError

from . import hot, listing, looking, signing, words
from .computers import Book
from .page import Worker, shown
from .setup import SetupError

QUESTIONS_MAX = 20
GONE = 4.0              # seconds after which a page that no longer waits is taken for closed
HOLD = 20.0             # how long one request of the browser's is held open
WAITING, SIGNED, DENIED = 'waiting', 'signed', 'denied'


class Question:
    def __init__(self, request: dict, now: float):
        self.id, self.request, self.code = os.urandom(32).hex(), request, f'{secrets.randbelow(100):02d}'
        self.state, self.body = WAITING, None
        self.asked, self.seen, self.watched = now, now, 0
        self.errand = request.get('errand', False)      # something to do on the passwords page, which is no question


class Desk:
    """The questions, between the browser's requests and the window.  `changed` is called when there is something new."""

    def __init__(self, changed, clock=time.monotonic, listed=None):
        self.questions, self._changed, self._clock = {}, changed, clock
        self.listed = listed        # what a request for the list of sites comes to, see Approvals._listed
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
        """The question to show: the oldest one whose page still waits.  An errand can take a while, so it holds up no question."""
        with self._news:
            self._sweep()
            return min((q for q in self.questions.values() if q.state == WAITING), key=lambda q: q.errand, default=None)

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
            if path == '/authorize' and asking.is_one(question):
                return self._refused() or self._list(question)
            return super().do_GET()
        if self._refused():
            return None
        q = self.app.wait(question, self._gone)
        if q is None:
            return self._error(404, 'This question is over. Start again from the site.')
        if q.state == SIGNED:
            return self._answer(q.request, q.body)
        if q.state == DENIED:
            return self._denied(q.request)
        return self._waiting(q)

    def do_POST(self):
        self._error(404, 'not found')

    def _send(self, *a):
        try:
            super()._send(*a)
        except ConnectionError:     # the page was closed meanwhile
            self.close_connection = True

    def _list(self, query: str):
        """The program that shows the list of sites asks for it.  Whoever is not that program is always told the same."""
        try:
            request, body = (None, None) if self.headers.get('Sec-Fetch-Site') == 'cross-site' else self.app.listed(query)
        except (ProtocolError, SetupError, SitesError, SecretStoreError, OSError) as e:
            return self._error(400, str(e))
        if request is None:
            return self._error(403, words.UNPROVED)
        return self._answer(request, body) if body else self._ask(request)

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
    looked = Signal(str, str)   # for which question a site was asked about an earlier key, and what came out
    busy = Property(bool, lambda self: self._busy, notify=changed)
    phase = Property(str, lambda self: self._phase, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, home: str, store: str, key, port: int = A.PORT):
        super().__init__()
        self._start()
        self._home, self._store_kind, self._key, self._q = home, store, key, None
        self._shows = listing.remembered(home)
        self._desk = Desk(self.news.emit, listed=self._listed)
        self.news.connect(self._on_news, Qt.QueuedConnection)
        self.device.connect(self._on_device, Qt.QueuedConnection)
        self.looked.connect(self._on_looked, Qt.QueuedConnection)
        self._look, self._found = False, ''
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

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    listening = Property(bool, lambda self: self._server is not None, constant=True)
    asking = Property(bool, lambda self: self._q is not None and not self._q.errand, notify=changed)
    errand = Property(str, lambda self: self._q.id if self._q and self._q.errand else '', notify=changed)
    errandText = Property(str, lambda self: words.ERRAND[self._q.request['do']] if self._q and self._q.errand else '', notify=changed)
    todo = Property('QVariantMap', lambda self: {k: self._q.request[k] or '' for k in ('do', 'entry', 'site', 'login')}
                    if self._q and self._q.errand else {}, notify=changed)
    question = Property(str, lambda self: self._q.id if self._q else '', notify=changed)
    code = Property(str, lambda self: self._q.code if self._q else '', notify=changed)
    title = Property(str, lambda self: self._words(0), notify=changed)
    text = Property('QVariantList', lambda self: shown(self._words(1)), notify=changed)

    mayLook = Property(bool, lambda self: self._look, notify=changed)
    lookText = Property(str, lambda self: words.LOOKED.get(self._found, words.LOOK if self._look else ''), notify=changed)
    lookNote = Property(str, lambda self: (words.LOOK_TOR if self._key.throughTor else words.LOOK_ADDRESS) if self._look else '', notify=changed)
    mayReplace = Property(bool, lambda self: self._found == looking.OLD, notify=changed)

    @Slot(str)
    def look(self, question_id: str):
        """Ask the site whether it has an earlier key.  Only this button does that."""
        self._ask_site(question_id, self._look, looking.look)

    @Slot(str)
    def replaceThere(self, question_id: str):
        self._ask_site(question_id, self.mayReplace, lambda *a: looking.tell(*a) or 'told')

    def _ask_site(self, question_id: str, may: bool, act):
        q = self._q
        if may and q and q.id == question_id and not self._busy and not self._key.working:
            self._key.ask('site', lambda dev: self.looked.emit(q.id, act(dev, self._home, self._store(), q.request)),
                          [(words.LOOK_SHOWS, q.request['context'])])
            self.changed.emit()

    @Slot(str, str)
    def _on_looked(self, question_id: str, found: str):
        if self._q and self._q.id == question_id:
            self._look, self._found = False, found
            self.changed.emit()

    def _words(self, i: int) -> str:
        if not self._q:
            return ''
        r = self._q.request
        site = r['context']
        if r['action'] == asking.ACTION:
            return words.APPROVE['list'][i]
        if r['action'] == asking.LOCK:
            return words.APPROVE['lock'][i].replace(words.DEVICE_TOO, words.PASSWORD_TOO if self._seed_here(r) else words.DEVICE_TOO) \
                .replace('{label}', r['label'])
        if encryption.is_program(site):
            return words.APPROVE['program'][i].replace('{program}', site.partition(':')[2])
        action = 'forget' if r['action'] == 'contact' and r['address'] == NO_CONTACT else r['action']
        text = words.APPROVE[action][i]
        if self._key.hot.owner:
            text = text.replace(words.DEVICE_TOO, words.PASSWORD_TOO)
        return text.replace('{site}', site).replace('{address}', r.get('address') or '')

    def _seed_here(self, request: dict) -> bool:
        """Whether the seed on this computer gives the key of a file: also once accounts have begun to move from it to a device,
        for a file that was locked before."""
        return self._key.hot.owner or bool(request.get('old')) and self._key.hot.moving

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

    @Slot(str)
    def goBack(self, question_id: str):
        """What was to be done on the passwords page is done, or not: the program gets the list as it is now."""
        q = self._q
        if q and q.id == question_id and q.errand and not self._busy:
            self._work(lambda: self._desk.answer(q.id, SIGNED, listing.answer(self._home, self._store(), q.request)), 'sign')

    @Property(bool, notify=changed)
    def shows(self) -> bool:
        """Whether the program may have the list without a question"""
        return self._shows

    showsText = Property(str, lambda self: words.SHOWS, constant=True)

    @Slot()
    def showNoMore(self):
        listing.allow(self._home, self._store(), False)
        self._shows = False
        self.changed.emit()

    # -- underneath

    def _store(self):
        return make_store(self._store_kind, self._home)

    def _listed(self, query: str) -> tuple:
        """From the thread that serves the browser: (the request, None if it is none; the answer, None if a person comes first)."""
        store = self._store()
        request = listing.asked(self._home, store, query)
        if request is None:
            return None, None
        if request['action'] == asking.LOCK or not listing.allowed(self._home, store):       # for a file a person comes first each time
            return request, None
        return request, self._begun(store, request)

    def _begun(self, store, request: dict):
        """The answer, or None if there is something to do on the passwords page first."""
        body = listing.answer(self._home, store, request)       # with it, what the program had comes into the list here
        request['errand'] = request['do'] == 'add' or request['do'] is not None and listing.has(self._home, store, request['entry'])
        if request['errand']:
            return None
        return body if request['do'] is None else listing.answer(self._home, store, request, gone=True)

    def _sign(self, q: Question, dev):
        """An everyday sign-in needs only this computer.  The rest is signed on the device: `dev`, once it is there."""
        if q.request['action'] == asking.ACTION:
            listing.allow(self._home, self._store(), True)
            self._shows = True
            body = self._begun(self._store(), q.request)
            if body:
                self._desk.answer(q.id, SIGNED, body)
            else:
                q.errand = True
            return
        try:
            body = signing.sign(self._home, self._store(), q.request, dev)
        except DeviceUnavailable:
            if dev is not None:
                raise
            self.device.emit(q.id)
            return
        self._desk.answer(q.id, SIGNED, body)

    @Slot(str)
    def _on_device(self, question_id: str):
        if self._q and self._q.id == question_id:
            q = self._q
            self._key.ask('site', lambda dev: self._sign(q, dev), hot.shows_request(q.request, Book(self._home).generation),
                          seed_here=q.request['action'] == asking.LOCK and self._seed_here(q.request))
            self.changed.emit()

    @Slot()
    def _on_news(self):
        """Show the oldest question that still waits; the one being signed stays."""
        if self._busy or self._key.working:
            return
        q = self._desk.first()
        if (q and q.id) != (self._q and self._q.id):
            self._q, self._error = q, ''
            self._look, self._found = bool(q) and looking.may_have_old(self._home, q.request), ''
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
