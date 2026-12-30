"""Allowing no other way into an account than one's own keys, in the window (otherways.py).  It opens under the list of places."""

import datetime
import json

from PySide6.QtCore import Property, QObject, Qt, Signal, Slot

from authority import protocol as P

from . import hot, otherways, words
from .page import shown
from .setup import SetupError


def on_day(when: int) -> str:
    """The first whole day after that time, so that the date shown is never too early."""
    d = datetime.datetime.fromtimestamp(when).date() + datetime.timedelta(1)
    return f'{d:%B} {d.day}, {d.year}'


class OtherWays(QObject):
    changed = Signal()
    came = Signal(str, str)     # for which place, and JSON of how it stands there or whether the words are here

    def __init__(self, key, home: str, today=datetime.date.today):
        super().__init__()
        self._key, self._home, self._place, self._stands = key, home, '', {}
        self._papers, self._seen, self._error = otherways.Papers(today), False, ''
        self.came.connect(self._on_came, Qt.QueuedConnection)

    place = Property(str, lambda self: self._place, notify=changed)
    asked = Property(bool, lambda self: bool(self._stands), notify=changed)
    only = Property(bool, lambda self: self._stands.get('ways') == P.WAYS[0], notify=changed)
    early = Property(bool, lambda self: self._stands.get('ways') == P.WAYS[1] and self._stands['since'] > 0, notify=changed)
    needsWords = Property(bool, lambda self: self._stands.get('ways') == P.WAYS[1] and not self._stands['since'] and not self._seen, notify=changed)
    may = Property(bool, lambda self: self._stands.get('ways') == P.WAYS[1] and not self._stands['since'] and self._seen, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)
    note = Property(str, lambda self: words.WAYS_TOR if self._key.throughTor else words.WAYS_ADDRESS, notify=changed)
    about = Property('QVariantList', lambda self: shown(words.WAYS), constant=True)
    wordsText = Property(str, lambda self: words.WAYS_PAPER['here' if self._key.hot.here else 'device'], notify=changed)

    @Property(str, notify=changed)
    def stands(self) -> str:
        kind = 'none' if self.only else 'early' if self.early else 'allowed' if self._stands else ''
        return words.WAYS_STAND[kind].format(on_day(self._stands['since']) if self.early else '') if kind else ''

    @Slot(str)
    def open(self, context: str):
        if not self._key.working:
            self._place, self._stands, self._seen, self._error = context, {}, False, ''
            self._key.clearError()
            self.changed.emit()

    @Slot()
    def close(self):
        self.open('')

    @Slot()
    def ask(self):
        """Ask the site how it stands.  Only this button does that."""
        place = self._place
        if place and not self._key.working:
            self._error = ''
            self._key.away(lambda: self.came.emit(place, json.dumps(otherways.ask(self._home, place))), 'ways-ask')
            self.changed.emit()

    @Slot()
    def lookForWords(self):
        """The person says that they typed them on the device."""
        def act(dev):
            seen = self._papers.ask_device(dev)
            self.came.emit(place, json.dumps({'seen': seen}))
            if not seen:
                raise SetupError(words.WAYS_NOT_TYPED)
        place = self._place
        if self.needsWords and not self._key.hot.here:
            self._key.ask('ways', act)

    @Slot(str, result=bool)
    def typed(self, text: str) -> bool:
        """The words of the seed on this computer.  They are compared and not kept."""
        if not self.needsWords or not self._key.hot.here:
            return False
        try:
            self._papers.typed(text, hot.state(self._home, self._key.store())[1])
            self._seen, self._error = True, ''
        except SetupError as e:
            self._error = str(e)
        self.changed.emit()
        return self._seen

    @Slot(bool)
    def allow(self, others: bool):
        place = self._place

        def act(dev):
            self.came.emit(place, json.dumps(otherways.change(dev, self._home, self._key.store(), place, not others, self._papers)))
        if self.only if others else self.may:
            self._key.ask('ways', act, [(words.WAYS_SHOWS[others], place), ('Sequence', f'#{self._stands["sequence"] + 1}')])

    @Slot(str, str)
    def _on_came(self, place: str, text: str):
        if place == self._place:
            what = json.loads(text)
            if 'seen' in what:
                self._seen = what['seen']
            else:
                self._stands = what
            self.changed.emit()
