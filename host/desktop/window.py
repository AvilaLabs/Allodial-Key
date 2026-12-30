"""The desktop app's window (Qt Quick, from PySide6-Essentials).  The pages are in ui/, what they say in words.py, and
what they do in setup.py, on a thread of its own so that the window never waits."""

import contextlib
import functools
import gc
import json
import os
import tempfile
import threading
import time

from PySide6.QtCore import Property, QObject, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication, QIcon
from PySide6.QtNetwork import QNetworkProxy
from PySide6.QtQml import QQmlApplicationEngine
from PySide6.QtQuickControls2 import QQuickStyle

from authority.cli import FileDamaged
from authority.device import Device, DeviceBusy, DeviceError
from authority.hashsig import Faulty
from authority.holder_store import HolderFileError
from authority.protocol import GENERATION_MAX, REPLACE_STEP
from authority.secret_store import SecretStoreError, StoreHolder, get_everyday, make_store
from authority.sites import SitesError

from . import carry, computers, hot, qr, release, replace, setup, telling, words
from .approvals import Approvals
from .browsers import Browsers
from .bundle import Bundle, BundleError
from .hot_page import Hot
from .inbox_page import Inbox
from .otherways_page import OtherWays
from .page import Worker, local_path, of_a_file, shown
from .public_page import Accounts
from .sites_page import Passwords

HERE = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HERE, 'ui')
FONT = os.path.join(HERE, '..', '..', 'phone', 'res', 'font', 'inter.ttf')       # Qt cannot read woff2 on Windows
ORDER = list(words.STEPS)
HOLDERS_MAX = 4         # as many computers as a device keeps
PHASES = {'download': 'Downloading', 'connect': 'Connecting', 'erase': 'Erasing', 'write': 'Installing', 'check': 'Checking',
          'start': 'Starting the device'}
QUIET = ('look', 'carry')     # what the app does by itself: nobody waits for it


class Setup(QObject, Worker):
    changed = Signal()
    heard = Signal(str, float)
    finished = Signal(str, str)
    busy = Property(bool, lambda self: self._busy, notify=changed)
    phase = Property(str, lambda self: self._phase, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, bundle_path: str, home: str, store: str, open_device=None, ports=setup.ports,
                 install=setup.install):
        super().__init__()
        self._start()
        self._bundle, self._home, self._store = bundle_path, home, store
        self._open = open_device or Device.serial
        self._find, self._install = ports, install
        self._step, self._has_key = 0, False
        self._ports, self._port = [], ''
        self._test = False
        self._timer = QTimer(self, interval=700, timeout=self._look)

    # -- what the page shows

    name = Property(str, lambda self: ORDER[self._step], notify=changed)
    looks = Property(bool, lambda self: self._find is not setup.no_ports, constant=True)
    number = Property(int, lambda self: self._step + 1, notify=changed)
    count = Property(int, lambda self: len(ORDER), constant=True)
    title = Property(str, lambda self: words.STEPS[ORDER[self._step]][0], notify=changed)
    text = Property('QVariantList', lambda self: shown(words.STEPS[ORDER[self._step]][1]), notify=changed)
    points = Property('QVariantList', lambda self: [shown(p) for p in words.STEPS[ORDER[self._step]][2]],
                      notify=changed)
    screens = Property('QVariantList', lambda self: words.SCREENS[ORDER[self._step]], notify=changed)
    help = Property('QVariantList', lambda self: [{'ask': a, 'answer': b} for a, b in words.HELP[ORDER[self._step]]],
                    notify=changed)
    boards = Property('QVariantList', lambda self: list(setup.BOARDS.values()), constant=True)
    ports = Property('QVariantList', lambda self: self._ports, notify=changed)
    port = Property(str, lambda self: self._port, notify=changed)
    phaseText = Property(str, lambda self: PHASES.get(self._phase, ''), notify=changed)
    share = Property(float, lambda self: self._share, notify=changed)
    hasKey = Property(bool, lambda self: self._has_key, notify=changed)
    testSoftware = Property(bool, lambda self: self._test, notify=changed)

    # -- what the person does

    @Slot()
    def next(self):
        if self._busy or self._step == len(ORDER) - 1 or (ORDER[self._step] == 'board' and not self._port):
            return
        self._go(self._step + 1)

    @Slot()
    def back(self):
        if not self._busy and 0 < self._step < ORDER.index('seed'):
            self._go(self._step - 1)

    @Slot()
    def restart(self):
        if not self._busy:
            self._go(0)

    @Slot(str)
    def choose(self, port: str):
        if port in self._ports:
            self._port = port
            self.changed.emit()

    @Slot(bool)
    def install(self, erase_key: bool = False):
        if ORDER[self._step] != 'install' or (self._has_key and not erase_key):
            return

        def work():
            self._install(self._port, Bundle.read(self._bundle), self.heard.emit, erase_key)
        self._work(work)

    @Slot()
    def onTheDevice(self):
        if ORDER[self._step] != 'seed':
            return

        def work():
            with self._open(self._port) as dev:
                holder = StoreHolder(make_store(self._store, self._home))
                setup.first_unlock(dev, holder, lambda phase: self.heard.emit(phase, 0))
        self._work(work)

    # -- underneath

    def _go(self, step: int):
        self._step, self._phase, self._share, self._error, self._has_key = step, '', 0.0, '', False
        if ORDER[step] == 'board':
            self._look()
            self._timer.start()
        else:
            self._timer.stop()
        if ORDER[step] == 'install':
            try:
                self._test = Bundle.read(self._bundle).debug
            except BundleError as e:
                self._error = f'The software for this board is missing: {e}.'
        self.changed.emit()
        if ORDER[step] == 'seed':
            self.onTheDevice()

    def _look(self):
        found = self._find()
        if found != self._ports or (self._port not in found):
            self._ports = found
            self._port = found[0] if len(found) == 1 else self._port if self._port in found else ''
            self.changed.emit()

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy = False
        if not kind:
            self._go(self._step + 1)
            return
        self._error, self._has_key, self._phase = text, kind == 'key', ''
        self.changed.emit()


class Key(QObject, Worker):
    """The device's page: unlock it, and the computers that can.

    The device is looked at only when a cable is moved, when the window is returned to, and after something was done.
    Never on a clock: any message counts as use, and would keep it from locking itself."""
    changed = Signal()
    coded = Signal(str)         # JSON: pictures of the codes that connect a phone
    synced = Signal(int)        # the lists were compared: how many sites here that changed
    offered = Signal(str)       # JSON: a newer version found online, or ''
    seen = Signal(str)          # JSON: Qt cannot carry a dict with a bool in it between threads
    heard = Signal(str, float)
    finished = Signal(str, str)
    dropped = Signal(str, str)  # the same for what was given up before it began
    told = Signal()             # a place was told of a new key, or was tried
    busy = Property(bool, lambda self: self._busy, notify=changed)
    phase = Property(str, lambda self: self._phase, notify=changed)
    error = Property(str, lambda self: self._error or self._info.get('damaged', ''), notify=changed)

    def __init__(self, home: str, store: str, open_device=None, ports=setup.ports, bundle: str = '',
                 install=setup.install, fetch=None, release_key=None):
        super().__init__()
        self._start()
        self._bundle, self._install, self._fetch = bundle, install, fetch or functools.partial(release.get, home)
        self._release_key = release_key or release.KEY
        self._news = None           # a newer version for this device: {'path' or 'file', 'version'}
        self._home, self._store_kind = home, store
        self._open, self._find = open_device or Device.serial, ports
        self._shown = False
        self._ports, self._port = [], ''
        self._state, self._info, self._note = 'none', {}, ''
        self._codes, self._came = [], 0
        self.inbox = None       # its page, which reaches an inbox for this one
        self._next = None       # asked for while the device was being looked at
        self.seen.connect(self._on_seen, Qt.QueuedConnection)
        self.coded.connect(self._on_coded, Qt.QueuedConnection)
        self.offered.connect(self._on_offered, Qt.QueuedConnection)
        self._timer = QTimer(self, interval=700, timeout=self._cable)     # the list of ports, not the device
        self.told.connect(self._on_told, Qt.QueuedConnection)
        self._sending, self._since = False, 0.0
        self._closed = False        # the device's list was found not to open with the device's key
        self._post = QTimer(self, interval=20000, timeout=self._send_due)
        with contextlib.suppress(SecretStoreError, OSError):        # said when something is done
            replace.heal(home, self._store())
        self._through_tor = bool(telling.load(home)['tor'])
        self.browsers = Browsers(self, home, store)
        self.hot = Hot(self, home, store)       # a seed on this computer, in the place of a device or moving to one
        self.ways = OtherWays(self, home)
        self.changed.connect(self.ways.changed)

    shown = Property(bool, lambda self: self._shown, notify=changed)
    working = Property(bool, lambda self: self._busy and (self._phase not in QUIET or self._next is not None) or
                       self.hot.asking, notify=changed)
    state = Property(str, lambda self: self._state, notify=changed)
    title = Property(str, lambda self: self._words()[0], notify=changed)
    text = Property('QVariantList', lambda self: shown(self._words()[1]), notify=changed)
    help = Property('QVariantList', lambda self: [{'ask': a, 'answer': b} for a, b in words.HELP['device']],
                    constant=True)
    ports = Property('QVariantList', lambda self: self._ports, notify=changed)
    port = Property(str, lambda self: self._port, notify=changed)
    note = Property(str, lambda self: self._note, notify=changed)
    computers = Property('QVariantList', lambda self: [{k: str(v or '') for k, v in c.items()}     # texts only, for Qt
                                                       for c in self._info.get('computers', [])], notify=changed)
    full = Property(bool, lambda self: len(self._info.get('computers', [])) >= HOLDERS_MAX, notify=changed)
    newVersion = Property(str, lambda self: self._news['version'] if self._news else '', notify=changed)
    canLook = Property(bool, lambda self: self._release_key is not None, constant=True)
    share = Property(float, lambda self: self._share, notify=changed)
    phaseText = Property(str, lambda self: PHASES.get(self._phase, ''), notify=changed)
    updating = Property(bool, lambda self: self._busy and self._phase in PHASES, notify=changed)
    seeds = Property(str, lambda self: self._info.get('seeds', ''), notify=changed)
    version = Property(str, lambda self: self._info.get('version', ''), notify=changed)
    testSoftware = Property(bool, lambda self: self._info.get('test', False), notify=changed)
    everyday = Property(bool, lambda self: self._info.get('everyday', False), notify=changed)
    everydayNumber = Property(int, lambda self: self._info.get('number', 0), notify=changed)
    seedReplaced = Property(bool, lambda self: self._info.get('replaced', False), notify=changed)
    oldSeed = Property(bool, lambda self: self._info.get('old', False), notify=changed)
    places = Property('QVariantList', lambda self: [self._place(*p) for p in self._info.get('places', [])], notify=changed)
    throughTor = Property(bool, lambda self: self._through_tor, notify=changed)
    torText = Property('QVariantList', lambda self: shown(words.TELL_TOR), constant=True)
    spreadText = Property('QVariantList', lambda self: shown(words.SPREAD), constant=True)
    due = Property(int, lambda self: self._info.get('due', 0), notify=changed)
    replaceText = Property('QVariantList', lambda self: shown(words.REPLACE + (words.REPLACE_FAR if computers.Book(self._home).unsure else '')),
                           notify=changed)
    seedText = Property('QVariantList', lambda self: shown(
        words.HOT_TWIN if self.hot.twin else words.HOT_MOVE if self.hot.leaving else words.SEEDS_ADDED if self._info.get('grown')
        else words.OTHER_SEED if self._info.get('other') else words.SEED_REPLACED), notify=changed)
    seedsAdded = Property(bool, lambda self: self._info.get('grown', False), notify=changed)
    everydayText = Property('QVariantList', lambda self: shown(words.EVERYDAY), constant=True)
    codes = Property('QVariantList', lambda self: self._codes, notify=changed)
    phoneText = Property('QVariantList', lambda self: shown(words.PHONE), constant=True)
    phoneNext = Property('QVariantList', lambda self: shown(words.PHONE_NEXT), constant=True)
    addTitle = Property(str, lambda self: words.ADD[0], constant=True)
    addText = Property('QVariantList', lambda self: shown(words.ADD[1]), constant=True)

    def _words(self) -> tuple:
        return words.DEVICE['off' if self._state == 'none' and self._find is setup.no_ports else self._state]

    def connected_before(self) -> bool:
        """Whether this computer has a device's secret, to open on this page instead of the setup."""
        try:
            return self.hot.state != hot.NONE or bool(StoreHolder(self._store()).ids())
        except (SecretStoreError, OSError):     # the page says what is wrong.  Somebody new sees the setup
            return any(os.path.exists(os.path.join(self._home, n)) for n in (computers.NAME, f'protocol-{replace.IDENTITY}.json'))

    # -- what the person does

    @Slot()
    def show(self):
        self._shown = True
        self._ports, self._port, self._state, self._info = [], '', 'none', {}
        self._timer.start()
        self.changed.emit()
        self._cable()

    @Slot()
    def hide(self):
        self._shown = False
        self._timer.stop()
        self.changed.emit()

    @Slot(str)
    def choose(self, port: str):
        if port in self._ports and not self._busy:
            self._port = port
            self.look()

    @Slot()
    def look(self):
        if self._shown:
            self._quietly('look')

    def _quietly(self, phase: str):
        if (self._port or self.hot.here) and not self._busy:
            # keep what was said last: this is not something the person did
            error, note = self._error, self._note
            self._do(phase, lambda dev: None)
            self._error, self._note = error, note
            self.changed.emit()

    def carry(self):
        """The list changed here: have the device carry it too, if it is unlocked anyway."""
        if self._state == 'unlocked':
            self._quietly('carry')

    @Slot()
    def sync(self):
        self._sync()

    def _sync(self, over: bool = False):
        def act(dev):
            replace.known(dev, self._home, (replace.SAME, replace.GROWN, replace.NEW))
            self._came = carry.sync(dev, self._home, self._store(), ask=lambda: self.heard.emit('earlier', 0), over=over)
            if carry.state(self._home)[0] == carry.LATER:
                raise setup.SetupError(words.SYNC_LATER)
        self.ask('sync', act)

    @Slot()
    def replaceList(self):
        """The device's list does not open here, and its owner has been told what that can mean."""
        self._sync(over=True)

    @Slot()
    def unlock(self):
        def work(dev):
            holder = StoreHolder(self._store())
            if not holder.ids():
                raise HolderFileError('none')
            if not dev.auth_user(holder=holder, asking=lambda: self.heard.emit('unlock', 0)):
                raise setup.SetupError('The device did not unlock. Three wrong PINs in a row erase it.')
        self._do('prove', work)

    def ask(self, phase: str, act, shows=(), seed_here=False):
        """Do something another page needs the device for, unlocking it first if need be.  With the seed on this computer
        `act` gets that, once the person has seen what it `shows` and entered its password.  `seed_here`: it takes that one although
        a device's key is in use already."""
        def work(dev):
            if dev.call('get_version_info', timeout=5).get('JADE_STATE') == 'LOCKED':
                if not dev.auth_user(holder=StoreHolder(self._store()), asking=lambda: self.heard.emit('unlock', 0)):
                    raise setup.SetupError('The device did not unlock. Three wrong PINs in a row erase it.')
                self.heard.emit(phase, 0)
            if phase in ('password', 'site'):
                replace.known(dev, self._home)
            return act(dev)
        cannot = words.HOT_WAITS if self.hot.leaving and phase != 'everyday' else \
            words.HOT_NEEDS if self.hot.here and phase in ('password', 'public') else ''
        if cannot and not self.working:
            self._error = cannot
            self.changed.emit()
        elif cannot:
            pass
        elif self.hot.here or seed_here:
            if not self.working:
                self._error = self._note = ''
                self.hot.ask(list(shows), lambda seed: self._do(phase, act, seed))
                self.changed.emit()
        elif self._port:
            self._do(phase, work)
        elif not self._busy:
            self._error = 'Several devices are plugged in. Leave only one.' if self._ports else \
                'This needs the device, and the app was started without devices.' if self._find is setup.no_ports else \
                'This needs the device. Plug it in, then try again.'
            self.changed.emit()

    def _other_way(self) -> bool:
        """Whether another window has changed the way to the places.  Then nothing goes out before that is seen here."""
        tor = bool(telling.load(self._home)['tor'])
        if self._busy or tor == self._through_tor:
            return False
        self._through_tor, self._error = tor, words.TELL_OTHER_WAY
        self.changed.emit()
        return True

    def _ask_places(self, contexts: list, act):
        """The same for telling places.  `act` also gets the seed on this computer, opened, if accounts move from it."""
        old = [c for c in contexts if c in [*self.hot.left, *self.hot.behind]] if self.hot.moving else []
        if old and self._port:
            if not self.working:
                self._error = self._note = ''
                self.hot.ask(hot.shows_places(old, self.everydayNumber - 1, moving=True),
                             lambda seed: self.ask('tell', lambda dev: act(dev, seed)))
                self.changed.emit()
        else:
            self.ask('tell', lambda dev: act(dev, None), hot.shows_places(contexts, self.everydayNumber - 1))

    def drop(self, text: str):
        """What was asked for is given up: the password of the seed here was not entered."""
        self._error = text
        self.changed.emit()
        self.dropped.emit('error', text)

    @Slot()
    def clearError(self):
        if self._error and not self._busy:
            self._error = ''
            self.changed.emit()

    @Slot()
    def lock(self):
        def work(dev):
            dev.call('logout')
        self._do('lock', work)

    @Slot(str, QUrl)
    def add(self, name: str, file: QUrl):
        path = local_path(file)

        def work(dev):
            computers.add(dev, path, name, self._store(), computers.Book(self._home))
            return f'The pairing file is ready: {path}'
        if path:
            self._do('add', work)

    @Slot(str)
    def addPhone(self, name: str):
        def work(dev):
            self.coded.emit(json.dumps(qr.pictures(
                computers.add_phone(dev, name, self._store(), computers.Book(self._home)))))
        self._do('add', work)

    @Slot(str)
    def _on_coded(self, text: str):
        self._codes = json.loads(text)
        self.changed.emit()

    @Slot()
    def closeCodes(self):
        self._on_coded('[]')

    @Slot(QUrl)
    def openPairing(self, file: QUrl):
        path = local_path(file)

        def work(dev):
            store = self._store()
            erased = computers.accept(path, store, computers.Book(self._home), dev)
            note = '' if erased else f'The pairing file could not be erased. Delete it: {path}'
            if not dev.auth_user(holder=StoreHolder(store), asking=lambda: self.heard.emit('unlock', 0)):
                raise setup.SetupError('This computer now has its secret, but the device did not unlock. ' + note)
            return 'This computer is connected. ' + (note or 'The pairing file has been erased.')
        if path:
            self._do('prove', work)

    @Slot(str)
    def remove(self, holder_id: str):
        def work(dev):
            dev.remove_holder(bytes.fromhex(holder_id))
            book = computers.Book(self._home)
            if book.names.pop(holder_id, None) is not None:
                book.save()
            return 'Removed. It can no longer unlock the device. Its everyday key works until that key is replaced.'
        self._do('remove', work)

    closedList = Property(bool, lambda self: self._closed, notify=changed)
    closedText = Property(str, lambda self: words.CLOSED_FIRST, constant=True)

    @Slot()
    def addEveryday(self):
        self._add_everyday()

    @Slot()
    def addEverydayAnyway(self):
        """The device's list does not open with its key, and its owner has been told what that can mean."""
        self._add_everyday(anyway=True)

    def _add_everyday(self, anyway: bool = False):
        def act(dev):       # the device's list tells which one the others have
            book, found = computers.Book(self._home), None
            self._closed = False
            try:
                found = None if anyway else carry.newer(dev, book.known, GENERATION_MAX)
            except carry.Closed:
                self._closed = True
                raise
            generation, branches = found or (book.known, None)
            # a pairing file has the other computer's name in it, and tells its number too
            replace.move(dev, self._home, self._store(), generation, branches, unsure=not found and not book.names)
        self.ask('everyday', act, hot.shows_everyday(computers.Book(self._home).generation))

    @Slot(int)
    def getEveryday(self, number: int):
        """The one another computer has: its number is shown there, or on the device's list."""
        def act(dev):
            store, generation = self._store(), number - 1
            if generation > computers.Book(self._home).known + REPLACE_STEP:
                raise setup.SetupError('That number is too far ahead of the one here. Look at it again on the other '
                                       'computer.')
            branches = None
            if carry.listed(dev) == generation:     # anybody can write a number on a list: the key has to open it
                try:
                    _, branches = carry.newer(dev, generation, generation) or (None, None)
                except carry.Closed:
                    if get_everyday(store, 0):
                        carry.closed(self._home, store, dev.get_list()[0])
                    raise
            replace.move(dev, self._home, store, generation, branches)
        self.ask('everyday', act)

    @Slot()
    def replaceEveryday(self):
        leaving = self.hot.leaving

        def act(dev):
            if leaving:
                replace.leave_computer(dev, self._home, self._store())
                carry.carry_new(dev, self._home, self._store())
            else:
                carry.renew(dev, self._home, self._store())
        self.ask('everyday', act, hot.shows_everyday(self.everydayNumber))

    @Slot(str)
    def tell(self, context: str):
        def act(dev, seed):
            place, after = self.inbox.place(context) if self.inbox else (None, lambda: None)
            if place:
                replace.tell(dev, self._home, self._store(), context, place, seed)
                return after()
            telling.ready(self._home)
            telling.sign(dev, self._home, self._store(), context, seed)
            self.heard.emit('send', 0)
            telling.send(self._home, self._store(), context)
        if not self._other_way():
            self._ask_places([context], act)

    @Slot(bool)
    def tellAll(self, spread: bool):
        """Every place but the inbox, which its own page looks after."""
        todo = [p['name'] for p in self.places if p['due'] == 'here' and not p['inbox']]
        if self._other_way():
            return

        def act(dev, seed):
            telling.ready(self._home)
            signed, stopped = 0, None
            for context in todo:
                try:
                    telling.sign(dev, self._home, self._store(), context, seed)
                    signed += 1
                except (DeviceError, Faulty) as e:
                    stopped = e
                    break
            if stopped and not signed:
                raise stopped
            if spread:
                telling.spread(self._home)
            else:
                self.heard.emit('send', 0)
                telling.send_all(self._home, self._store())
            if stopped:
                raise setup.SetupError('Stopped on the device. ' + ('What was approved before that goes out over the next week.'
                                                                    if spread else 'What was approved before that has gone out.'))
        if todo:
            self._ask_places(todo, act)

    @Slot(str)
    def send(self, context: str):
        """One that waits, now.  The device has signed it already."""
        def work():
            try:
                telling.send(self._home, self._store(), context)
            finally:
                self.told.emit()
        if not self._other_way():
            self._work(work, 'send')

    def away(self, work, phase: str):
        """Something that needs a site and not the device."""
        if not self._other_way():
            self._work(work, phase)

    def store(self):
        return self._store()

    @Slot(bool)
    def setTor(self, on: bool):
        if not self._busy:
            telling.set_tor(self._home, on)
        self._through_tor = bool(telling.load(self._home)['tor'])
        self.changed.emit()

    def begin(self):
        """Send what waits for its time, for as long as the app is open."""
        telling.opened(self._home)
        self._post.start()

    def _send_due(self):
        stuck = self._sending and time.monotonic() - self._since > 600     # that place may never let go
        if self._sending and not stuck or self._busy or not telling.due(self._home):
            return
        self._sending, self._since = True, time.monotonic()

        def run():
            try:
                telling.send_due(self._home, self._store())
            except (SecretStoreError, OSError, ValueError):
                pass        # nothing is lost: it is tried again
            finally:
                self.told.emit()
        threading.Thread(target=run, daemon=True).start()

    @Slot()
    def _on_told(self):
        self._sending = False
        if 'places' in self._info:
            self._info |= self._told_so_far()
            self.hot.told()
            self.changed.emit()

    def _told_so_far(self) -> dict:
        store = self._store()
        replace.heal(self._home, store)
        try:
            return {'places': replace.told(self._home), 'waiting': telling.waiting(self._home), 'fewer': replace.fewer(self._home, store)}
        except FileDamaged as e:
            return {'places': [], 'damaged': str(e)}

    def _place(self, context: str, url: str, done: bool) -> dict:
        inbox = bool(self.inbox) and context == self.inbox.domain
        waiting = self._info.get('waiting', {}).get(context)
        lost = self.hot.state == hot.NONE and context in self.hot.behind        # with the seed that was erased
        return {'name': context, 'fewer': 'yes' if context in self._info.get('fewer', []) else '', 'inbox': 'yes' if inbox else '', 'refused': waiting or '',
                'again': 'yes' if waiting == telling.OLDER else '',
                'tor': 'yes' if url and telling.only_tor(url) and not self._through_tor else '',
                'due': '' if done else 'lost' if lost else 'waiting' if waiting == '' else
                'here' if url or inbox else 'elsewhere'}

    @Slot()
    def lookForUpdate(self):
        """Ask GitHub, when the person asks for it and never by itself."""
        board, have = setup.BOARD_TYPES.get(self._info.get('board')), self._info.get('version', '')

        def work():
            file = release.look(board, have, self._fetch, self._release_key)
            if file:
                self.offered.emit(json.dumps({'file': file, 'version': file['version']}))
            else:
                self.offered.emit('')
        self._note = ''
        self._work(work, 'online')

    @Slot(str)
    def _on_offered(self, text: str):
        if text:
            self._news = json.loads(text)
        else:
            self._note = 'This is the newest version.'
        self.changed.emit()

    @Slot()
    def update(self):
        news, port = self._news, self._port

        def work():
            note = None
            try:
                if 'file' in news:
                    self.heard.emit('download', 0)
                    with tempfile.TemporaryDirectory() as tmp:
                        bundle = release.download(news['file'], os.path.join(tmp, 'firmware.zip'), self._fetch)
                else:
                    bundle = Bundle.read(news['path'])
                self._install(port, bundle, self.heard.emit, keep=True)
                note = f'The device runs version {bundle.version} now. Its key is as it was.'
            finally:
                try:
                    with self._open(port) as dev:
                        dev.expect(StoreHolder(self._store()))
                        self._see(dev, note)
                except (DeviceBusy, OSError):
                    self.seen.emit(json.dumps({'state': 'silent'}))
        if news and port and self._work(work, 'connect'):
            self._note, self._state = '', 'updating'
            self.changed.emit()

    def _newer(self, info) -> dict:
        """What came with the app, if it is newer than what the device runs."""
        try:
            b = Bundle.read(self._bundle) if self._bundle else None
        except BundleError:
            return None
        if b and b.board == setup.BOARD_TYPES.get(info.get('BOARD_TYPE')) and release.newer(b.version, info['JADE_VERSION']) \
                and (not b.debug or 'JADE_FREE_HEAP' in info):
            return {'path': self._bundle, 'version': b.version}
        return None

    # -- underneath

    def _store(self):
        return make_store(self._store_kind, self._home)

    def _cable(self):
        if self._busy:
            return
        if self.hot.here:
            if self._state != 'here':
                self.look()
            return
        found = self._find()
        if found == self._ports:
            return
        self._ports = found
        self._error = self._note = ''
        if self._port not in found or self._state in ('none', 'choose'):
            self._port = found[0] if len(found) == 1 else ''
        if self._port:
            self._state = 'looking'
            self.changed.emit()
            self.look()
        else:
            self._state, self._info = 'choose' if found else 'none', {}
            self.changed.emit()

    def _do(self, phase: str, act, seed=None):
        """Do something with the device, or with the seed on this computer, then see how it is now, whether that went well or
        not."""
        port, here = self._port, self.hot.here

        def work():
            if here:
                note = None
                replace.heal(self._home, self._store())
                try:
                    note = act(seed)
                finally:
                    self._see_here(note)
                return
            try:
                holder = StoreHolder(self._store())
                replace.heal(self._home, holder.store)
                with self._open(port) as dev:
                    dev.expect(holder)      # whatever is asked of it, it proves first that it is ours
                    try:
                        note = act(dev)
                    except BaseException:
                        self._see(dev)
                        raise
                    self._see(dev, note)
            except (DeviceBusy, OSError) as e:
                if of_a_file(e):
                    raise
                self.seen.emit(json.dumps({'state': 'used' if isinstance(e, DeviceBusy) else
                                           'denied' if isinstance(e, PermissionError) else 'silent'}))
                if phase != 'look':
                    raise
        if not port and not here:
            return
        if self._busy:
            if self._phase in QUIET and phase not in QUIET:
                self._next = (phase, act, seed)
                self.changed.emit()
            return
        self._note = ''
        self._work(work, phase)

    def _see(self, dev, note=None):
        info = setup.look(dev, 3)
        if not info:
            self.seen.emit(json.dumps({'state': 'silent'}))
            return
        state = {'READY': 'unlocked', 'LOCKED': 'locked'}.get(info['JADE_STATE'], 'blank')
        out = {'state': state, 'version': info['JADE_VERSION'], 'note': note or '',
               'test': 'JADE_FREE_HEAP' in info,       # sent by debug builds only
               'board': info.get('BOARD_TYPE', ''), 'newer': self._newer(info)}
        store = self._store()
        try:
            if state != 'blank':
                dev.prove(timeout=3)
        except HolderFileError:
            state = out['state'] = 'strange'
        except TimeoutError:
            if state != 'locked':       # one that is locked may be busy, and is asked again before the PIN is
                raise
        if state == 'unlocked':
            n, m = dev.key_set_info()[:2]
            out['seeds'] = 'One seed' if n == 1 else f'{m} of {n} seeds'
            out['computers'] = computers.listed(dev.list_holders(), store, computers.Book(self._home))
            record, book = get_everyday(store, 0), computers.Book(self._home)
            seeds, old = dev.seed_marks()
            seen, stands = replace.compare(book, seeds, old), self.hot.look(store, [*seeds, *old.values()])
            if stands['state'] not in (hot.NONE, hot.LEAVING):
                seen = replace.OTHER        # not this computer's: nothing is written down of it, and no list goes to it
            elif not book.seeds or (seen != replace.SAME and not record):
                book.seeds, seen = seeds, replace.SAME
                book.save()
            if record and seen == replace.SAME:
                try:
                    out['synced'] = self._came + carry.sync(dev, self._home, store)
                except (DeviceError, SitesError, setup.SetupError):
                    out['synced'] = self._came      # the passwords page says what the device lacks
                self._came = 0
            out |= {'replaced': seen != replace.SAME, 'other': seen == replace.OTHER, 'grown': seen == replace.GROWN,
                    'old': bool(old), 'hot': stands, **self._everyday_now(store, record)}
        self.seen.emit(json.dumps(out))

    def _see_here(self, note=None):
        """The same with the seed on this computer, which has everything but a device."""
        store = self._store()
        self.seen.emit(json.dumps({'state': 'here', 'note': note or '', 'hot': self.hot.look(store),
                                   **self._everyday_now(store, get_everyday(store, 0))}))

    def _everyday_now(self, store, record) -> dict:
        return {'everyday': record is not None, 'number': record['generation'] + 1 if record else 0,
                'due': replace.unfinished(self._home, store) if record else 0,
                **(self._told_so_far() if record else {'places': []})}

    @Slot(str)
    def _on_seen(self, text: str):
        out = json.loads(text)
        self._state, self._info = out['state'], out
        self._through_tor = bool(telling.load(self._home)['tor'])
        if 'hot' in out:
            self.hot.stands(out['hot'])
        if 'version' in out and not (self._news and 'file' in self._news and release.newer(self._news['version'], out['version'])):
            self._news = out['newer']
        if out.get('note'):
            self._note = out['note']
        if 'synced' in out:
            self.synced.emit(out['synced'])

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy, self._phase = False, ''
        if kind:
            self._error = text
        if kind == 'strange' and self._state == 'locked':
            self._state = 'strange'
        if self._state == 'looking':
            self._state = 'stuck' if text else 'silent'
        if not self._next:
            self.changed.emit()
        else:
            following, self._next = self._next, None
            self._do(*following)
            self.changed.emit()


def make_app(argv=()):
    if not QGuiApplication.instance():
        QQuickStyle.setStyle('Basic')
    app = QGuiApplication.instance() or QGuiApplication(list(argv) or ['allodial-key'])
    if gc.isenabled():
        # Python clears away what nothing uses any more in whichever thread it happens to notice, and Qt may stop the whole
        # program when one of its objects is removed outside this one
        gc.disable()
        QTimer(app, interval=60_000, timeout=gc.collect).start()
    app.setApplicationName('allodial-key')      # and with it the name of its folder in ~/.cache
    app.setApplicationDisplayName('Allodial Key')
    app.setDesktopFileName('allodial-key')
    app.setWindowIcon(QIcon(os.path.join(UI, 'logo.svg')))
    # The window reaches no other computer, whatever a text in it asks for: nobody answers at this address
    QNetworkProxy.setApplicationProxy(QNetworkProxy(QNetworkProxy.HttpProxy, '127.0.0.1', 1))
    font = QFontDatabase.addApplicationFont(FONT)
    if font >= 0:
        app.setFont(QFont(QFontDatabase.applicationFontFamilies(font)[0]))
    return app


def open_window(model: Setup, key: Key, passwords: Passwords, approvals: Approvals, inbox: Inbox, accounts: Accounts) -> QQmlApplicationEngine:
    engine = QQmlApplicationEngine()
    engine.setInitialProperties({'model': model, 'key': key, 'passwords': passwords, 'approvals': approvals,
                                 'inbox': inbox, 'accounts': accounts, 'hot': key.hot, 'browsers': key.browsers,
                                 'ways': key.ways})
    engine.load(QUrl.fromLocalFile(os.path.join(UI, 'Main.qml')))
    if not engine.rootObjects():
        raise SystemExit('the window could not be made')
    return engine
