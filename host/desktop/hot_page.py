"""The seed on this computer, in the window: making it, asking for its password, and moving from it to a device (hot.py).

The words are in a property only while they are on the screen, and the password in none."""

import json
import os

from PySide6.QtCore import Property, QObject, Qt, QTimer, Signal, Slot

from authority.cli import FileDamaged
from authority.secret_store import SecretStoreError, make_store

from . import hot, phone, qr, replace, words
from .page import Worker, shown
from .setup import SetupError

WARN, WORDS, CONFIRM, ENTER, PASSWORD = 'warn', 'words', 'confirm', 'enter', 'password'


class Hot(QObject, Worker):
    changed = Signal()
    heard = Signal(str, float)
    finished = Signal(str, str)
    made = Signal()             # the seed is kept: on to the page
    opened = Signal(object)     # the right password: the seed, and nobody keeps it after what was asked is done
    coded = Signal(str)         # JSON: the pictures of a code for a phone, and what belongs to them
    busy = Property(bool, lambda self: self._busy, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, key, home: str, store: str):
        super().__init__()
        self._start()
        self._key, self._home, self._store_kind = key, home, store
        self._step, self._words, self._places = '', [], []
        self._asked, self._leaving = None, False
        self._now = {'state': hot.NONE, 'left': [], 'behind': [], 'passkeys': [], 'erasable': False, 'twin': False}
        try:
            self._now = self.look(self._store())
        except (SecretStoreError, FileDamaged, OSError):
            pass                # said when something is done
        self.opened.connect(self._on_opened, Qt.QueuedConnection)
        self._code = {}
        self._code_ends = QTimer(self, singleShot=True, interval=1000 * phone.SECONDS, timeout=self.closeCodes)
        self.coded.connect(self._on_coded, Qt.QueuedConnection)

    # -- how it stands

    def look(self, store, marks=None) -> dict:
        """For the page's JSON.  `marks`: those of a device that is here."""
        state, mark = hot.state(self._home, store)
        moved = state == hot.LEAVING or state == hot.NONE and os.path.exists(os.path.join(self._home, hot.MOVING))
        left, behind = hot.left(self._home) if moved else ([], [])
        return {'state': state, 'left': left, 'behind': behind, 'passkeys': self._passkeys(store, state),
                'erasable': hot.may_erase(self._home, store),
                'twin': bool(mark and marks and mark in marks)}

    def _passkeys(self, store, state: str) -> list:
        """Those that still need the seed here, in words, or one that says that the list cannot be opened."""
        found = hot.passkeys_left(self._home, store) if state == hot.LEAVING else []
        return ['The list of sites cannot be opened now'] if found is None else [
            e['site'] + (f' ({e["login"]})' if e['login'] else '') for e in found]

    def stands(self, now: dict):
        self._now = now
        if now['state'] not in (hot.HERE, hot.BEGUN):
            self._leaving = False
        self.changed.emit()

    def told(self):
        """Some accounts may have moved, or been left behind, while the seed stays."""
        if self.state == hot.LEAVING:
            left, behind = hot.left(self._home)
            store = self._store()
            self._now |= {'left': left, 'behind': behind, 'passkeys': self._passkeys(store, self.state),
                          'erasable': hot.may_erase(self._home, store)}
            self.changed.emit()

    @property
    def state(self) -> str:
        return self._now['state']

    @property
    def owner(self) -> bool:
        """Whether the seed here is what the owner signs with."""
        return self.state in (hot.HERE, hot.DAMAGED)

    here = Property(bool, lambda self: self.owner and not self._leaving, notify=changed)     # its page, not the device's
    leaving = Property(bool, lambda self: self._leaving or self.state == hot.BEGUN, notify=changed)
    begun = Property(bool, lambda self: self.state == hot.BEGUN, notify=changed)
    moving = Property(bool, lambda self: self.state == hot.LEAVING, notify=changed)
    left = Property('QVariantList', lambda self: self._now['left'], notify=changed)
    behind = Property('QVariantList', lambda self: self._now['behind'], notify=changed)
    passkeys = Property('QVariantList', lambda self: self._now['passkeys'], notify=changed)
    passkeysText = Property('QVariantList', lambda self: shown(words.HOT_PASSKEYS), constant=True)
    erasable = Property(bool, lambda self: self._now['erasable'], notify=changed)
    twin = Property(bool, lambda self: self._now['twin'], notify=changed)
    damaged = Property(bool, lambda self: self.state == hot.DAMAGED, notify=changed)

    warning = Property(str, lambda self: words.HOT_WARNING, constant=True)
    everydayText = Property('QVariantList', lambda self: shown(words.HOT_EVERYDAY), constant=True)
    replaceText = Property('QVariantList', lambda self: shown(words.HOT_REPLACE), constant=True)
    moveText = Property('QVariantList', lambda self: shown(words.HOT_MOVE), constant=True)
    movingText = Property('QVariantList', lambda self: shown(words.HOT_MOVING), constant=True)
    eraseText = Property('QVariantList', lambda self: shown(words.HOT_ERASE), constant=True)

    # -- making it, or bringing its words

    step = Property(str, lambda self: self._step, notify=changed)
    title = Property(str, lambda self: words.HOT[self._step][0] if self._step else '', notify=changed)
    text = Property('QVariantList', lambda self: shown(words.HOT[self._step][1]) if self._step else [], notify=changed)
    points = Property('QVariantList', lambda self: [shown(p) for p in words.HOT[self._step][2]] if self._step else [],
                      notify=changed)
    help = Property('QVariantList', lambda self: [{'ask': a, 'answer': b} for a, b in words.HELP['hot']], constant=True)
    words = Property('QVariantList', lambda self: self._words if self._step == WORDS else [], notify=changed)
    places = Property('QVariantList', lambda self: [p + 1 for p in self._places], notify=changed)
    again = Property(bool, lambda self: self.state != hot.NONE, notify=changed)      # for the seed that is here
    least = Property(int, lambda self: hot.PASSWORD_MIN, constant=True)

    def _go(self, step: str, error: str = ''):
        self._step, self._error = step, error
        if step not in (WORDS, CONFIRM, PASSWORD):
            self._words, self._places = [], []
        self.changed.emit()

    def _store(self):
        return make_store(self._store_kind, self._home)

    @Slot()
    def begin(self):
        if self._busy:
            return
        try:
            hot.check_free(self._home, self._store())
            self._go(WARN)
        except (SetupError, SecretStoreError, OSError) as e:
            self._go(WARN, str(e))

    @Slot()
    def close(self):
        if not self._busy:
            self._go('')

    @Slot()
    def newWords(self):
        if self._step in (WARN, CONFIRM) and not self._error or self._step == CONFIRM:
            self._words = self._words or hot.new_words()
            self._go(WORDS)

    @Slot()
    def enterWords(self):
        """Those of a seed there is already.  Of the one that is here, they give it a new password."""
        if not self._busy and (self.again or self._step == WARN and not self._error):
            self.refuse(False)
            self._go(ENTER)

    @Slot()
    def written(self):
        if self._step == WORDS:
            self._places = hot.some_places()
            self._go(CONFIRM)

    @Slot('QVariantList')
    def confirm(self, typed: list):
        if self._step != CONFIRM:
            return
        wrong = [str(p + 1) for p, t in zip(self._places, [*typed, '', '', '', '']) if str(t).strip().lower() != self._words[p]]
        if wrong:
            self._go(CONFIRM, 'Not the same as on the page before: word ' + ', '.join(wrong) + '.')
        else:
            self._go(PASSWORD)

    @Slot(str, bool)
    def entered(self, text: str, alone: bool):
        """`alone`: the person says that these words are in use nowhere else."""
        if self._step != ENTER:
            return
        try:
            typed = hot.typed_words(text)
            hot.check_free(self._home, self._store(), hot.K.bip39_seed(' '.join(typed)))
        except (SetupError, SecretStoreError, OSError) as e:
            self._go(ENTER, str(e))
            return
        if alone or self.again:
            self._words = typed
            self._go(PASSWORD)

    @Slot(str, str)
    def make(self, password: str, repeated: str):
        if self._step != PASSWORD or self._busy:
            return
        try:
            hot.strong(password)
            if password != repeated:
                raise SetupError('The two are not the same.')
        except SetupError as e:
            self._go(PASSWORD, str(e))
            return
        chosen = self._words

        def work():
            store = self._store()
            seed = hot.keep(self._home, store, chosen, password)
            if store.get('everyday', hot.NAME) is None:
                replace.move(seed, self._home, store)
        self._work(work, 'make')

    # -- its password

    asking = Property(bool, lambda self: self._asked is not None, notify=changed)
    shows = Property('QVariantList', lambda self: [{'head': h, 'value': v} for h, v in self._asked[1]] if self._asked else [],
                     notify=changed)

    def ask(self, shows: list, go):
        """Show what is to be signed and ask for the password.  With the right one `go` is called with the seed."""
        if not self._asked:
            self._asked, self._error = (go, shows), ''
            self.changed.emit()

    @Slot(str)
    def approve(self, password: str):
        if self._asked:
            self._work(lambda: self.opened.emit(hot.open_it(self._store(), password)), 'open')

    @Slot(object)
    def _on_opened(self, seed):
        if self._asked:         # not refused meanwhile
            (go, _), self._asked, self._error = self._asked, None, ''
            go(seed)
            self.changed.emit()

    @Slot()
    def refuse(self, say: bool = True):
        if self._asked:
            self._asked, self._error = None, ''
            self.changed.emit()
            self._key.drop('Not approved. Nothing was changed.' if say else '')

    # -- a phone, which has no device to get the key from (phone.py)

    phoneText = Property('QVariantList', lambda self: shown(words.HOT_PHONE), constant=True)
    phoneNext = Property('QVariantList', lambda self: shown(words.HOT_PHONE_NEXT), constant=True)
    phoneLast = Property('QVariantList', lambda self: shown(words.HOT_PHONE_LAST + ('' if self._code.get('fits', True) else words.HOT_PHONE_LONG)),
                         notify=changed)
    codes = Property('QVariantList', lambda self: self._code.get('codes', []), notify=changed)
    characters = Property(str, lambda self: '' if self._code.get('codes') else self._code.get('characters', ''), notify=changed)

    @Slot()
    def addPhone(self):
        def work(seed):
            typed = phone.characters()
            text, fits = phone.code(self._home, self._store(), typed)
            self.coded.emit(json.dumps({'codes': qr.pictures(text), 'characters': typed, 'fits': fits}))
        if self.state == hot.HERE and not self._code:
            self._key.ask('phone', work, hot.shows_phone(self._key.everydayNumber))

    @Slot(str)
    def _on_coded(self, text: str):
        self._code = json.loads(text)
        self._code_ends.start()
        self.changed.emit()

    @Slot()
    def closeCodes(self):
        """Only now are there the characters that open it, so that nobody can have both from one look at the screen."""
        self._code_ends.stop()
        self._code.pop('codes', None)
        self.changed.emit()

    @Slot()
    def closeCharacters(self):
        self._code = {}
        self.changed.emit()

    # -- moving to a device

    @Slot()
    def leave(self):
        """The device's page, with a device that is to have the accounts."""
        if self.state == hot.HERE and not self._key.working:
            self._turn(True)

    @Slot()
    def stay(self):
        if self._leaving and not self._key.working:
            self._turn(False)

    def _turn(self, leaving: bool):
        self._leaving, self._error = leaving, ''
        self._key.clearError()
        self.changed.emit()
        self._key.show()

    @Slot(str)
    def leaveBehind(self, context: str):
        if not self._key.working:
            hot.leave_behind(self._home, context)
            self.told()
            self._key.changed.emit()

    @Slot()
    def erase(self):
        if not self._key.working:
            self._work(lambda: hot.erase(self._home, self._store()), 'erase')

    # -- underneath

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        phase, self._busy, self._phase, self._error = self._phase, False, '', text
        if phase in ('make', 'erase') and not kind:
            self._go('')
            self._now = self.look(self._store())
            if phase == 'make':
                self._key.show()
                self.made.emit()
            else:
                self._key.changed.emit()
        self.changed.emit()
