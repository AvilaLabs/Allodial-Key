"""The passwords page: the list of sites, and each one's password for a moment (docs/PASSWORDS.md).

The list is opened with the everyday key, which stays in this computer's keyring and is read anew for each thing done.
A device-only password, or one from an everyday key this computer no longer has, is asked of the device."""

import json
import os

from PySide6.QtCore import Property, QObject, Qt, QTimer, QUrl, Signal, Slot

from authority import passwords as W
from authority import sites as S
from authority.protocol import REPLACE_STEP
from authority.secret_store import everyday_record, get_everyday, make_store, put_everyday, record_branches

from . import carry, hot, replace, words
from .clipboard import SECONDS, Clipboard
from .page import Worker, local_path, shown

IDENTITY = 0


class NeedsKey(Exception):
    """An everyday key of an earlier generation, which only the device can give again.  `seeds`: how many of the device's
    it was made from, unless it is for the list in `raw`, which shows that itself."""
    def __init__(self, generation: int, seeds: int):
        super().__init__(generation)
        self.generation, self.seeds, self.raw = generation, seeds, b''


class Passwords(QObject, Worker):
    changed = Signal()
    heard = Signal(str, float)
    finished = Signal(str, str)
    seen = Signal(str)          # JSON: what the page shows
    made = Signal(str, str, str, str)       # a password: of which entry, now or before, copy or show, the text
    wanted = Signal(int, str)   # a generation only the device can give, and what to do then
    busy = Property(bool, lambda self: self._busy, notify=changed)
    phase = Property(str, lambda self: self._phase, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, home: str, store: str, key):
        super().__init__()
        self._start()
        self._home, self._store_kind, self._key = home, store, key
        self._state, self._list, self._chosen, self._note = 'looking', [], '', ''
        self._added, self._copied, self._revealed = '', ('', ''), ('', '', '')
        self._again, self._saved, self._came, self._unopened, self._seeds, self._wants = {}, False, -1, b'', 1, None
        self._carried = (carry.NEVER, 0)
        key.synced.connect(self._on_synced)
        self._clipboard = Clipboard(self, self._forgotten)
        self._hide = QTimer(self, singleShot=True, interval=SECONDS * 1000, timeout=self.hide)
        self.seen.connect(self._on_seen, Qt.QueuedConnection)
        self.made.connect(self._on_made, Qt.QueuedConnection)
        self.wanted.connect(self._on_wanted, Qt.QueuedConnection)

    title = Property(str, lambda self: words.PASSWORDS[self._state][0], notify=changed)
    text = Property('QVariantList', lambda self: shown(words.PASSWORDS[self._state][1]), notify=changed)
    help = Property('QVariantList', lambda self: [{'ask': a, 'answer': b} for a, b in words.HELP['passwords']],
                    constant=True)
    deviceText = Property('QVariantList', lambda self: shown(words.DEVICE_ONLY), constant=True)
    addedText = Property(str, lambda self: words.ADDED, constant=True)
    passkeyText = Property('QVariantList', lambda self: shown(words.PASSKEY), constant=True)
    oldPasskeyText = Property('QVariantList', lambda self: shown(words.PASSKEY_OLD), constant=True)
    changeText = Property('QVariantList', lambda self: shown(words.CHANGE), constant=True)
    state = Property(str, lambda self: self._state, notify=changed)
    note = Property(str, lambda self: self._note, notify=changed)
    sites = Property('QVariantList', lambda self: self._list, notify=changed)
    due = Property(int, lambda self: sum(e['due'] == 'old' for e in self._list), notify=changed)
    unfinished = Property(int, lambda self: sum(e['due'] != '' for e in self._list), notify=changed)
    chosen = Property(str, lambda self: self._chosen, notify=changed)
    added = Property(str, lambda self: self._added, notify=changed)      # the one that was added just now
    copied = Property(str, lambda self: ' '.join(self._copied), notify=changed)
    revealed = Property(str, lambda self: ' '.join(self._revealed[:2]), notify=changed)
    revealedText = Property(str, lambda self: self._revealed[2], notify=changed)
    seconds = Property(int, lambda self: SECONDS, constant=True)

    # -- what the person does

    @Slot()
    def look(self):
        self._do(lambda sites, generation, seeds: None, save=False)

    @Slot(str)
    def choose(self, entry_id: str):
        self._chosen, self._added = '' if entry_id == self._chosen else entry_id, ''
        self._note = self._error = ''
        self._key.clearError()
        self.hide()

    @Slot()
    def hide(self):
        self._hide.stop()
        self._revealed = ('', '', '')
        self.changed.emit()

    @Slot(str, str, bool)
    def add(self, typed: str, login: str, device_only: bool):
        def work(sites, generation, seeds):
            try:
                site = W.site_name(typed)
            except ValueError:
                raise S.SitesError('Give the site\'s address, such as shop.example.') from None
            return sites.add(site, generation, login, S.DEVICE if device_only else S.EVERYDAY, seeds=seeds)['id']
        self._do(work, choose=True)

    @Slot(str, str)
    def copy(self, entry_id: str, which: str = 'now'):
        self._make(entry_id, which, 'copy')

    @Slot(str, str)
    def show(self, entry_id: str, which: str = 'now'):
        if self._revealed[:2] == (entry_id, which):
            self.hide()
        else:
            self._make(entry_id, which, 'show')

    @Slot(str)
    def change(self, entry_id: str):
        self._do(lambda sites, generation, seeds: sites.change(entry_id, generation, seeds=seeds))

    @Slot(str, bool)
    def setDeviceOnly(self, entry_id: str, on: bool):
        self._do(lambda sites, generation, seeds: sites.change(entry_id, generation, S.DEVICE if on else S.EVERYDAY, seeds=seeds))

    @Slot(str, str)
    def setStyle(self, entry_id: str, style: str):
        self._do(lambda sites, generation, seeds: sites.change(entry_id, generation, style=style, seeds=seeds))

    @Slot(str)
    def done(self, entry_id: str):
        self._do(lambda sites, generation, seeds: sites.done(entry_id))

    @Slot(str)
    def undo(self, entry_id: str):
        self._do(lambda sites, generation, seeds: sites.undo(entry_id))

    @Slot(str)
    def remove(self, entry_id: str):
        self._do(lambda sites, generation, seeds: (sites.remove_passkey if entry_id in sites.passkeys else sites.remove)(entry_id))

    @Slot(QUrl)
    def saveCopy(self, file: QUrl):
        path = local_path(file)

        def work(sites, generation, seeds):
            raw = S.read(self._home)
            if raw is None:
                raise S.SitesError('There is no list to copy yet.')
            S.write(path, raw)
            return f'A copy is saved: {path}'
        if path:
            self._do(work, save=False, say=True)

    @Slot(QUrl)
    def openCopy(self, file: QUrl):
        path = local_path(file)
        if path:
            self._open_copy(path)

    carried = Property(str, lambda self: self._carried[0], notify=changed)
    carriedText = Property(str, lambda self: words.CARRIED[self._carried[0]].format(self._carried[1]), notify=changed)
    carriedNumber = Property(int, lambda self: self._carried[1], notify=changed)

    @Slot(int)
    def _on_synced(self, came: int):
        """The device and this computer compared their lists."""
        if self._busy:
            self._came = max(came, self._came)
            return
        self._carried = carry.state(self._home)
        if came:
            self._do(lambda sites, generation, seeds: _sites(came, 'came from the device'), save=False, say=True)
        self.changed.emit()

    # -- underneath

    def _open_copy(self, path: str):
        def work(sites, generation, seeds):
            with open(path, 'rb') as f:
                raw = f.read(S.SIZE_MAX + 1)
            store = make_store(self._store_kind, self._home)
            n = sites.merge(self._opened(raw, store), earlier=S.Sites.head(raw)['generation'] < generation)
            return 'Nothing in it was new.' if not n else _sites(n, 'added or brought up to date')
        self._do(work, say=True, again=lambda: self._open_copy(path))

    @staticmethod
    def _branches(store, generation: int, seeds: int = 1, gone=()):
        found = replace.earlier(store, generation, seeds)
        if found:
            return found
        if gone:
            raise S.SitesError('That password was made from a seed that has since been replaced, on a computer this one '
                               'has not heard from. Use the site\'s own way to reset it.')
        raise NeedsKey(generation, seeds)

    def _opened(self, raw: bytes, store) -> S.Sites:
        head = S.Sites.head(raw)
        if head['identity'] != IDENTITY:
            raise S.SitesError('That list belongs to another identity.')
        generation = head['generation']
        if generation > get_everyday(store, IDENTITY)['generation'] + REPLACE_STEP:     # no key gets so far ahead
            raise S.SitesError('That is not a list of sites, or it is damaged.')
        try:
            branches = self._branches(store, generation)
        except NeedsKey as e:
            e.raw = raw
            raise
        return S.fitted(branches, lambda b: S.Sites.open(raw, b, IDENTITY, generation))[1]

    def _do(self, act, save: bool = True, choose: bool = False, say: bool = False, again=None):
        """Open the list, do something with it, and keep it.  `act` gets the list, the everyday key's
        generation, and the number of seeds it is from."""
        def work():
            store = make_store(self._store_kind, self._home)
            record = get_everyday(store, IDENTITY)
            if not record:
                self.seen.emit(json.dumps({'state': 'nokey', 'sites': []}))
                return
            generation, branches = record['generation'], record_branches(record)
            with S.locked(self._home):
                raw = S.read(self._home)
                try:
                    sites = S.Sites() if raw is None else self._opened(raw, store)
                    out = act(sites, generation, len(branches))
                except NeedsKey as e:
                    self._unopened, self._seeds, self._wants = e.raw, e.seeds, (e.generation, name)
                    return
                if save or (raw is not None and S.Sites.head(raw)['generation'] != generation):
                    S.write(os.path.join(self._home, S.NAME), sites.seal(branches, IDENTITY, generation))
            if save:
                replace.prune(store, sites)
                self._saved = True
            self.seen.emit(json.dumps({'state': 'list', 'sites': _rows(sites, generation),
                                       **({'chosen': out} if choose else {}), **({'note': out} if say else {})}))
        if self._busy:
            return
        name = os.urandom(4).hex()
        self._again = {name: again or (lambda: self._do(act, save, choose, say))}
        self._note = ''
        self._key.clearError()
        self._work(work, 'list')

    def _make(self, entry_id: str, which: str, use: str):
        """Make a password, here or on the device."""
        def act(sites, generation, seeds):
            e = sites.entries[entry_id]
            how = e['before'] if which == 'before' else e['now']
            if how['kind'] == S.DEVICE:
                self.made.emit(entry_id, which, 'device ' + use, json.dumps([e['site'], how, sites.gone(how['generation'], how['seeds'])]))
                return
            branches = self._branches(make_store(self._store_kind, self._home), how['generation'], how['seeds'],
                                      sites.gone(how['generation'], how['seeds']))[:how['seeds']]
            self.made.emit(entry_id, which, use, W.write(W.everyday_key(branches, e['site'], how['number']), how['style']))
        self._do(act, save=False)

    @Slot(str, str, str, str)
    def _on_made(self, entry_id: str, which: str, use: str, text: str):
        if use.startswith('device '):
            site, how, gone = json.loads(text)

            def ask(dev):
                key = replace.password_key(dev, site, how, gone)
                self.made.emit(entry_id, which, use[7:], W.write(key, how['style']))
            self._key.ask('password', ask)
            return
        if use == 'copy':
            self._clipboard.copy(text)
            self._copied = (entry_id, which)
        else:
            self._revealed = (entry_id, which, text)
            self._hide.start()
        self.changed.emit()

    @Slot(int, str)
    def _on_wanted(self, generation: int, name: str):
        """Get an earlier everyday key from the device, keep it, and do again what needed it."""
        again, raw, seeds = self._again.get(name), self._unopened, self._seeds

        def opened(branches):
            return S.Sites.open(raw, branches, IDENTITY, generation)

        def ask(dev):
            store = make_store(self._store_kind, self._home)
            if generation > get_everyday(store, IDENTITY)['generation']:    # it was replaced on another computer
                branches = dev.get_everyday_branches(generation, IDENTITY)
                if raw:         # anybody can write a number on a list: it counts if the key opens it
                    branches = S.fitted(branches, opened)[0]
                replace.move(dev, self._home, store, generation, branches)
            else:
                branches = dev.get_everyday_branches(generation, IDENTITY)
                branches = S.fitted(branches, opened)[0] if raw else branches[:seeds]
                put_everyday(store, f'{IDENTITY}-{generation}', everyday_record(IDENTITY, generation, branches), 'earlier')
            self.wanted.emit(-1, name)
        if generation >= 0:
            if self._state == 'looking':
                self._state = 'earlier'
                self.changed.emit()
            self._key.ask('earlier', ask, hot.shows_everyday(generation))
        elif again:
            again()

    def _forgotten(self):
        self._copied = ('', '')
        self.changed.emit()

    @Slot(str)
    def _on_seen(self, text: str):
        out = json.loads(text)
        self._state, self._list = out['state'], out['sites']
        self._note = out.get('note', '')
        if 'chosen' in out:
            self._chosen = self._added = out['chosen']

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy, self._phase = False, ''
        self._error = text
        if kind and self._state == 'looking':
            self._state = 'damaged'
        self._carried = carry.state(self._home)
        self.changed.emit()
        saved, self._saved = self._saved, False
        wants, self._wants = self._wants, None
        came, self._came = (-1, self._came) if wants else (self._came, -1)
        if wants:       # only now: with the key there it is done again, which a page at work does not take
            self._on_wanted(*wants)
        if came >= 0:
            self._on_synced(came)
        if saved:
            self._key.carry()


def _sites(n: int, what: str) -> str:
    return f'{n} site{"s" if n > 1 else ""} {what}.'


def _rows(sites, generation: int) -> list:
    keys = [{'id': e['id'], 'site': e['site'], 'login': e['login'], 'kind': 'passkey', 'style': '',
             'due': 'old' if sites.old_passkey(e) else ''} for e in sites.shown_passkeys()]
    return sorted([_row(e, generation) for e in sites.shown()] + keys, key=lambda r: (r['site'], r['login'], r['kind']))


def _row(e: dict, generation: int) -> dict:
    """An entry for the page: texts only, for Qt."""
    now = e['now']
    return {'id': e['id'], 'site': e['site'], 'login': e['login'], 'kind': now['kind'], 'style': now['style'],
            'due': 'changing' if e['before'] else 'old' if S.Sites.is_due(e, generation) else ''}
