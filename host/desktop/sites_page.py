"""The passwords page: the list of sites, and each one's password for a moment (docs/PASSWORDS.md).

The list is opened with the everyday key, which stays in this computer's keyring and is read anew for each thing done.
A device-only password, or one from an everyday key this computer no longer has, is asked of the device."""

import contextlib
import json
import os
from itertools import islice

from PySide6.QtCore import Property, QObject, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices

from authority import passwords as W
from authority import sites as S
from authority import transport
from authority.protocol import REPLACE_STEP
from authority.secret_store import get_everyday, make_store

from . import carry, copies, hot, moving, paper, replace, words
from .clipboard import SECONDS, Clipboard
from .computers import Book
from .page import Worker, local_path, shown

IDENTITY = 0
TRIES = 5       # passwords that a site could have, shown at a time


class NeedsKey(Exception):
    """An everyday key of another generation, which only the device can give again.  It is the one that opens the list in
    `raw`, or that made the password `how`."""
    def __init__(self, generation: int, raw: bytes = b'', how: dict = None):
        super().__init__(generation)
        self.generation, self.raw, self.how = generation, raw, how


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
        self._tries = []            # how those are made that are shown for the chosen one
        self._again, self._saved, self._came, self._needs, self._wants = {}, False, -1, None, None
        self._carried = (carry.NEVER, 0)
        self._backup, self._export, self._waiting = {}, '', []     # the last is for the thread at work only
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
    weakPasskeyText = Property('QVariantList', lambda self: shown(words.PASSKEY_WEAK), constant=True)
    oldPasskeyText = Property('QVariantList', lambda self: shown(words.PASSKEY_OLD), constant=True)
    changeText = Property('QVariantList', lambda self: shown(words.CHANGE), constant=True)
    triesText = Property(str, lambda self: words.TRIES, constant=True)
    tries = Property('QVariantList', lambda self: [h['kind'] for h in self._tries], notify=changed)
    state = Property(str, lambda self: self._state, notify=changed)
    note = Property(str, lambda self: self._note, notify=changed)
    sites = Property('QVariantList', lambda self: self._list, notify=changed)
    due = Property(int, lambda self: sum(e['due'] == 'old' for e in self._list), notify=changed)
    unfinished = Property(int, lambda self: sum(e['due'] in ('old', 'changing') for e in self._list), notify=changed)
    moving = Property(int, lambda self: sum(e['due'] in ('move', 'moving') for e in self._list), notify=changed)
    chosen = Property(str, lambda self: self._chosen, notify=changed)
    added = Property(str, lambda self: self._added, notify=changed)      # the one that was added just now
    copied = Property(str, lambda self: ' '.join(self._copied), notify=changed)
    revealed = Property(str, lambda self: ' '.join(self._revealed[:2]), notify=changed)
    revealedText = Property(str, lambda self: self._revealed[2], notify=changed)
    seconds = Property(int, lambda self: SECONDS, constant=True)

    # -- what the person does

    @Slot()
    def look(self):
        self._do(lambda sites, now: None, save=False)

    @Slot(str)
    def choose(self, entry_id: str):
        self._chosen, self._added = '' if entry_id == self._chosen else entry_id, ''
        self._note, self._error, self._tries = '', '', []
        self._key.clearError()
        self.hide()

    @Slot(str)
    def begin(self, entry_id: str):
        """The entry that somebody was sent here for.  Nothing is done with it yet."""
        self._chosen = ''
        if entry_id:
            self.choose(entry_id)
        self.look()

    @Slot()
    def hide(self):
        self._hide.stop()
        self._revealed = ('', '', '')
        self.changed.emit()

    @Slot(str, str, bool)
    def add(self, typed: str, login: str, device_only: bool):
        def work(sites, now):
            try:
                site = W.site_name(typed)
            except ValueError:
                raise S.SitesError('Give the site\'s address, such as shop.example.') from None
            return sites.add(site, now, login, S.DEVICE if device_only else S.EVERYDAY)['id']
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
        self._do(lambda sites, now: sites.change(entry_id, now))

    @Slot(str, bool)
    def setDeviceOnly(self, entry_id: str, on: bool):
        self._do(lambda sites, now: sites.change(entry_id, now, S.DEVICE if on else S.EVERYDAY))

    @Slot(str, str)
    def setStyle(self, entry_id: str, style: str):
        def work(sites, now):
            sites.change(entry_id, now, style=style)
            if any(e['id'] == entry_id for e in self._waiting):
                sites.done(entry_id)        # the site never had the one before
        self._do(work)

    @Slot(str)
    def done(self, entry_id: str):
        self._do(lambda sites, now: sites.done(entry_id))

    @Slot(str)
    def undo(self, entry_id: str):
        self._do(lambda sites, now: sites.undo(entry_id))

    @Slot(str)
    def doesNotWork(self, entry_id: str):
        """Show the other passwords that the site could have, or some more of them."""
        most = len(self._tries) + TRIES

        def work(sites, now):
            store = make_store(self._store_kind, self._home)
            keys = [(g, b) for g in sorted({now.generation, *replace.kept(store)}, reverse=True) for b in replace.keys(store, g)]
            more = [dict(S.Now(g, b).how(S.EVERYDAY), kind=S.EVERYDAY) for g, b in keys]
            known = 2 if _there(sites, entry_id)['before'] else 1      # those it says itself are on the page already
            return list(islice(sites.could_be(entry_id, now, more), known, known + most))
        self._do(work, save=False, tries=True)

    @Slot()
    def noTries(self):
        self._tries = []
        self.hide()

    @Slot(str, int)
    def works(self, entry_id: str, n: int):
        """The site has this one of them."""
        how = self._tries[n]

        def work(sites, now):
            _there(sites, entry_id)
            sites.settle(entry_id, how)
            return 'The list has that one now.'
        self._do(work, say=True)

    @Slot(str, str)
    def rename(self, entry_id: str, login: str):
        def work(sites, now):
            e = _there(sites, entry_id)
            if any(o['site'] == e['site'] and o['login'] == S.clean_login(login) and o['id'] != entry_id for o in sites.shown()):
                raise S.SitesError(f'{e["site"]} is in the list with that name already.')
            sites.rename(entry_id, login)
        self._do(work)

    @Slot(str)
    def remove(self, entry_id: str):
        self._do(lambda sites, now: (sites.remove_passkey if entry_id in sites.passkeys else sites.remove)(entry_id))

    @Slot(QUrl)
    def saveCopy(self, file: QUrl):
        path = local_path(file)

        def work(sites, now):
            raw = S.read(self._home)
            if raw is None:
                raise S.SitesError('There is no list to copy yet.')
            _to_file(S.write, path, raw)
            copies.note(self._home, 'file', sites, self._box, raw)
            return f'A copy is saved: {path}'
        if path:
            self._do(work, save=False, say=True)

    @Slot(QUrl)
    def printCopy(self, file: QUrl):
        path = local_path(file)

        def work(sites, now):
            _to_file(paper.draw, path, sites.carry(now.branches, now.generation))
            copies.note(self._home, 'paper', sites, self._box)
            return f'Print this file: {path}'
        if path:
            self._do(work, save=False, say=True)

    @Slot(QUrl)
    def keepCopies(self, folder: QUrl):
        """Save a copy in this folder after each change from now on, or with no folder, stop."""
        path = local_path(folder)

        def work(sites, now):
            if path and os.path.realpath(path) == os.path.realpath(self._home):
                raise S.SitesError('That is where the list itself is. Pick another folder.')
            copies.choose(self._home, path, self._box)
        self._do(work, save=False)

    @Slot('QVariantList')
    def openCopy(self, files: list):
        paths = [p for p in (local_path(QUrl(f)) for f in files) if p]
        if paths:
            self._open_copy(paths)

    backupText = Property('QVariantList', lambda self: shown(words.BACKUP), constant=True)
    folderText = Property('QVariantList', lambda self: shown(words.BACKUP_FOLDER), constant=True)
    paperText = Property('QVariantList', lambda self: shown(words.BACKUP_PAPER), constant=True)
    backup = Property('QVariantMap', lambda self: self._backup, notify=changed)

    # -- coming from another password manager

    moveText = Property('QVariantList', lambda self: shown(words.MOVE), constant=True)
    toMoveText = Property(str, lambda self: words.TO_MOVE, constant=True)
    movingText = Property(str, lambda self: words.MOVING, constant=True)
    export = Property(str, lambda self: self._export, notify=changed)       # the file that was read just now

    @Slot(QUrl)
    def readExport(self, file: QUrl):
        path, read = local_path(file), []

        def first():        # without the list's lock: a long one takes a while
            read[:] = moving.read_export(_to_file(paper.content, path, moving.FILE_MAX))

        def work(sites, now):
            found, skipped = read
            before = len(self._waiting)
            self._waiting = moving.settled(moving.join(self._waiting, found), sites)
            self._export = path
            n = len(self._waiting) - before
            said = _sites(n, 'to move') if n else 'No site in it was new.'
            return said + (f' {skipped} {"entries have" if skipped > 1 else "entry has"} no address of a site and stayed out.' if skipped else '')
        if path:
            self._do(work, save=False, say=True, first=first)

    @Slot()
    def deleteExport(self):
        path = self._export

        def work(sites, now):
            _to_file(os.unlink, os.path.realpath(path))     # and not a link to it
            if os.path.islink(path):
                _to_file(os.unlink, path)
            self._export = ''
            return 'The export is deleted. If it was copied anywhere, such as to a trash folder or a backup, delete it there too.'
        if path:
            self._do(work, save=False, say=True)

    @Slot()
    def keepExport(self):
        self._export = ''
        self.changed.emit()

    @Slot()
    def nextMove(self):
        """The one being moved, or the next that waits."""
        rows = sorted((e for e in self._list if e['due'] in ('move', 'moving')), key=lambda e: e['due'] == 'move')
        if rows and rows[0]['id'] != self._chosen:
            self.choose(rows[0]['id'])

    @Slot(str)
    def move(self, row: str):
        """Make a new password for a site that waits."""
        def work(sites, now):
            e = self._waits(row)
            e['id'] = sites.add(e['site'], now, e['login'])['id']
            return e['id']
        self._do(work, choose=True)

    @Slot(str)
    def moved(self, row: str):
        def work(sites, now):
            self._waiting.remove(self._waits(row))
        self._do(work, save=False)

    @Slot(str)
    def notNow(self, row: str):
        def work(sites, now):
            e = self._waits(row)
            sites.remove(e['id'])
            e['id'] = ''
            return moving.row_id(e)
        self._do(work, choose=True)

    @Slot(str, bool)
    def openSite(self, row: str, change: bool):
        """In the browser: the site, or its page for a new password.  The app itself asks nothing of either."""
        host = next((e['host'] for e in self._list if e['id'] == row), '')
        if transport.is_onion(host):
            self._error = words.ONION_SITE.format(host)
            self.changed.emit()
        elif host:
            QDesktopServices.openUrl(QUrl(moving.change_page(host) if change else f'https://{host}/'))

    def _keep_waiting(self, branches, generation: int):
        raw = moving.read(self._home)
        if not self._waiting and raw is None:
            return
        try:        # nothing new: the file stays as it is
            if raw and moving.head(raw) == generation and moving.opened(raw, branches) == self._waiting:
                return
        except S.SitesError:
            if not self._waiting:
                return      # one that cannot be read is left for whoever can
        moving.keep(self._home, self._waiting, branches, generation)

    def _waits(self, row: str) -> dict:
        e = next((e for e in self._waiting if moving.row_id(e) == row), None)
        if not e:
            raise S.SitesError('The list has changed. Look again.')
        return e

    def _read_waiting(self, store, sites) -> list:
        """What waits by the file, less what the list has by now."""
        raw = moving.read(self._home)
        if raw is None:
            return []
        try:
            return moving.settled(S.opened_by(replace.keys(store, moving.head(raw)), lambda b: moving.opened(raw, b))[1], sites)
        except S.SitesError:
            pass
        return []       # its export can be read again

    aside = Property(bool, lambda self: bool(replace.aside(self._home)), notify=changed)
    asideText = Property(str, lambda self: words.LIST_ASIDE, constant=True)

    @Slot()
    def deleteAside(self):
        for path in replace.aside(self._home):
            with contextlib.suppress(OSError):
                os.remove(path)
        self.changed.emit()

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
            self._do(lambda sites, now: _sites(came, 'came from the device'), save=False, say=True)
        self.changed.emit()

    # -- underneath

    def _open_copy(self, paths: list):
        copy = []

        def first():        # without the list's lock: pictures take a while
            copy[:] = [_to_file(paper.read, paths)]

        def work(sites, now):
            store = make_store(self._store_kind, self._home)
            n = sites.merge(self._opened(copy[0], store), earlier=_number(copy[0]) < now.generation)
            return 'Nothing in it was new.' if not n else _sites(n, 'added or brought up to date')
        self._do(work, say=True, again=lambda: self._open_copy(paths), first=first, instead=True)

    def _opened(self, raw: bytes, store) -> S.Sites:
        generation = _number(raw)
        # no key gets so far ahead, unless this computer began with the first for want of knowing better.  It has to open it anyway
        if generation > get_everyday(store, IDENTITY)['generation'] + REPLACE_STEP and not Book(self._home).unsure:
            raise S.SitesError('That is not a list of sites, or it is damaged.')
        keys = replace.keys(store, generation)
        if not keys:
            raise NeedsKey(generation, raw)
        return S.opened_by(keys, lambda b: _open(raw, b, generation))[1]

    def _do(self, act, save: bool = True, choose: bool = False, say: bool = False, again=None, first=None, instead: bool = False,
            tries: bool = False):
        """Open the list, do something with it, and keep it.  `act` gets the list, and what
        a password would be made with now.  `first`: what to do before anything is opened.
        `instead`: go on with an empty list if the one here is damaged."""
        def work():
            if first:
                first()
            store = make_store(self._store_kind, self._home)
            now = replace.current(self._home, store)
            if not now:
                self.seen.emit(json.dumps({'state': 'nokey', 'sites': []}))
                return
            generation, branches = now.generation, now.branches
            self._box = copies.Box(now, lambda g: replace.keys(store, g))
            with S.locked(self._home):
                raw = S.read(self._home)
                aside = False
                try:
                    try:
                        sites = S.Sites() if raw is None else self._opened(raw, store)
                    except (NeedsKey, S.NewerApp):
                        raise
                    except S.SitesError:
                        if not instead:
                            raise
                        sites, aside = S.Sites(), True
                    sites.generation = generation
                    self._waiting = self._read_waiting(store, sites)
                    begun = {e['id'] for e in self._waiting}
                    out = act(sites, now)
                    self._waiting = moving.settled(self._waiting, sites)
                except NeedsKey as e:
                    self._needs, self._wants = e, (e.generation, name)
                    return
                none = {e['id'] for e in self._waiting} <= begun
                if aside:
                    replace.set_aside(self._home)
                if not none:       # what the list gets for a site that waits is known here first (moving.settled)
                    moving.keep(self._home, self._waiting, branches, generation)
                if save or (raw is not None and S.Sites.head(raw)['generation'] != generation):
                    raw = sites.seal(branches, IDENTITY, generation)
                    S.write(os.path.join(self._home, S.NAME), raw)
                if none:
                    self._keep_waiting(branches, generation)
            backup = copies.keep(self._home, sites, raw, self._box)
            if save:
                replace.prune(store, sites)
                self._saved = True
            self.seen.emit(json.dumps({'state': 'list', 'sites': _rows(sites, now, self._waiting),
                                       'backup': backup,
                                       **({'chosen': out} if choose else {}), **({'note': out} if say else {}),
                                       **({'tries': out} if tries else {'tries': []} if save else {})}))
        if self._busy:
            return
        name = os.urandom(4).hex()
        self._again = {name: again or (lambda: self._do(act, save, choose, say, tries=tries))}
        self._note = ''
        self._key.clearError()
        self._work(work, 'list')

    def _make(self, entry_id: str, which: str, use: str):
        """Make a password, here or on the device.  `which`: now, before, or `try` and which of those that it could be."""
        tries = self._tries

        def act(sites, now):
            e = sites.entries[entry_id]
            how = tries[int(which[4:])] if which.startswith('try ') else e['before'] if which == 'before' else e['now']
            if how['kind'] == S.DEVICE:
                self.made.emit(entry_id, which, 'device ' + use, json.dumps([e['site'], how]))
                return
            branches = replace.key_of(make_store(self._store_kind, self._home), how)
            if not branches:
                raise NeedsKey(how['generation'], how=how)
            self.made.emit(entry_id, which, use, W.write(W.everyday_key(branches, e['site'], how['number']), how['style']))
        self._do(act, save=False)

    @Slot(str, str, str, str)
    def _on_made(self, entry_id: str, which: str, use: str, text: str):
        if use.startswith('device '):
            site, how = json.loads(text)

            def ask(dev):
                key = replace.password_key(dev, site, how)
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
        again, needs = self._again.get(name), self._needs

        def opened(branches):
            return _open(needs.raw, branches, generation)

        def ask(dev):
            store = make_store(self._store_kind, self._home)
            if generation > get_everyday(store, IDENTITY)['generation']:    # it was replaced on another computer
                branches = dev.get_everyday_branches(generation, IDENTITY)
                if needs.raw:   # anybody can write a number on a list: it counts if the key opens it
                    branches = S.fitted(branches, opened)[0]
                replace.move(dev, self._home, store, generation, branches)
            else:
                replace.known(dev, self._home)
                if needs.how:
                    replace.key_from_device(dev, store, needs.how)
                else:
                    replace.keep(store, generation, S.fitted(dev.get_everyday_branches(generation, IDENTITY), opened)[0])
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
        self._note, self._backup = out.get('note', ''), out.get('backup', {})
        self._tries = out.get('tries', self._tries)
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


def _there(sites, entry_id: str) -> dict:
    e = sites.entries.get(entry_id)
    if not e or e['gone']:
        raise S.SitesError('The list has changed. Look again.')
    return e


def _sites(n: int, what: str) -> str:
    return f'{n} site{"s" if n > 1 else ""} {what}.'


def _to_file(do, *a):
    """do(*a), with what goes wrong said of the file and not of the device."""
    try:
        return do(*a)
    except OSError as e:
        raise S.SitesError(f'That file or folder cannot be used: {e.strerror or e}.') from None


def _number(raw: bytes) -> int:
    """The number of the everyday key that a list, as in the file or packed, is sealed with."""
    if raw[:4] == S.CARRIED:
        return S.Sites.carried_generation(raw)
    head = S.Sites.head(raw)
    if head['identity'] != IDENTITY:
        raise S.SitesError('That list belongs to another identity.')
    return head['generation']


def _open(raw: bytes, branches, generation: int) -> S.Sites:
    return S.Sites.carried(raw, branches) if raw[:4] == S.CARRIED else S.Sites.open(raw, branches, IDENTITY, generation)


def _rows(sites, now: S.Now, waiting=()) -> list:
    begun = {e['id']: e for e in waiting if e['id']}
    keys = [{'id': e['id'], 'site': e['site'], 'login': e['login'], 'kind': 'passkey', 'style': '',
             'due': 'old' if now.is_old(e, S.kind_of(e)) else '', 'weak': S.kind_of(e) == S.EVERYDAY} for e in sites.shown_passkeys()]
    keys += [{'id': moving.row_id(e), 'site': e['site'], 'login': e['login'], 'kind': 'move', 'style': '', 'due': 'move',
              'host': e['host']} for e in waiting if not e['id']]
    mine = [dict(_row(e, now), **({'due': 'moving', 'host': begun[e['id']]['host']} if e['id'] in begun else {}))
            for e in sites.shown()]
    return sorted(mine + keys, key=lambda r: (r['site'], r['login'], r['kind']))


def _row(e: dict, now: S.Now) -> dict:
    """An entry for the page: texts only, for Qt."""
    return {'id': e['id'], 'site': e['site'], 'login': e['login'], 'kind': e['now']['kind'], 'style': e['now']['style'],
            'due': 'changing' if e['before'] else 'old' if S.Sites.is_due(e, now) else ''}
