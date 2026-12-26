"""The desktop app's window (Qt Quick, from PySide6-Essentials).  The pages are in ui/, what they say in words.py, and
what they do in setup.py, on a thread of its own so that the window never waits."""

import json
import os
import threading

from PySide6.QtCore import Property, QObject, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication, QIcon
from PySide6.QtQml import QQmlApplicationEngine
from PySide6.QtQuickControls2 import QQuickStyle

from authority.device import USER_CANCELLED, Device, DeviceBusy, DeviceError
from authority.holder_store import HolderFileError
from authority.secret_store import (SecretStoreError, StoreHolder, everyday_record, get_everyday, make_store,
                                    put_everyday)

from . import computers, setup, words
from .bundle import Bundle, BundleError

HERE = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HERE, 'ui')
FONT = os.path.join(HERE, '..', 'inbox', 'ui', 'inter.woff2')
ORDER = list(words.STEPS)
HOLDERS_MAX = 4         # as many computers as a device keeps
HW_LOCKED = -32002      # the device's code for a request that needs it unlocked
PHASES = {'connect': 'Connecting', 'erase': 'Erasing', 'write': 'Installing', 'check': 'Checking',
          'start': 'Starting the device'}


def shown(text: str) -> list:
    return [[{'text': t, 'meaning': m or ''} for t, m in word] for word in words.tokens(text)]


class Worker:
    """Does one thing at a time on a thread of its own, and says how it ended in words for the person.  Each page has
    the signals and properties itself: Qt crashes on a page that inherits them from Python.  `heard` tells of a phase
    and its share, `finished` of the end: '' or 'error' or 'key' or 'strange', with what to say."""

    def _start(self):
        self._busy, self._phase, self._share, self._error = False, '', 0.0, ''
        self.heard.connect(self._on_heard, Qt.QueuedConnection)
        self.finished.connect(self._on_finished, Qt.QueuedConnection)

    def _work(self, work, phase: str = '') -> bool:
        if self._busy:
            return False
        self._busy, self._error, self._phase, self._share = True, '', phase, 0.0
        self.changed.emit()

        def run():
            self.finished.emit(*self._outcome(work))
        threading.Thread(target=run, daemon=True).start()
        return True

    @staticmethod
    def _outcome(work):
        try:
            work()
        except setup.HasKey as e:
            return 'key', str(e)
        except HolderFileError:
            return 'strange', 'This computer has no unlock secret for the device. No PIN try was used up.'
        except (setup.SetupError, SecretStoreError) as e:
            return 'error', str(e)
        except BundleError as e:
            return 'error', f'The software for this board cannot be used: {e}.'
        except DeviceBusy:
            return 'error', 'Another program is using the device. Finish there and try again.'
        except DeviceError as e:
            if e.code == USER_CANCELLED:
                return 'error', 'Stopped on the device. Nothing was changed.'
            if e.code == HW_LOCKED:
                return 'error', 'The device has locked itself. Unlock it and try again.'
            return 'error', f'The device refused: {e.message}.'
        except PermissionError:
            return 'error', words.DEVICE['denied'][1]
        except (OSError, TimeoutError):
            return 'error', 'The device was unplugged. Plug it in and try again.'
        except Exception as e:      # never a page that waits for ever
            return 'error', f'Something went wrong in the app: {type(e).__name__}: {e}'
        return '', ''

    def _on_heard(self, phase: str, share: float):
        if phase != self._phase or share - self._share >= 0.005 or share >= 1:
            self._phase, self._share = phase, share
            self.changed.emit()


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
    seen = Signal(str)          # JSON: Qt cannot carry a dict with a bool in it between threads
    heard = Signal(str, float)
    finished = Signal(str, str)
    busy = Property(bool, lambda self: self._busy, notify=changed)
    phase = Property(str, lambda self: self._phase, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def __init__(self, home: str, store: str, open_device=None, ports=setup.ports):
        super().__init__()
        self._start()
        self._home, self._store_kind = home, store
        self._open, self._find = open_device or Device.serial, ports
        self._shown = False
        self._ports, self._port = [], ''
        self._state, self._info, self._note = 'none', {}, ''
        self._next = None       # asked for while the device was being looked at
        self.seen.connect(self._on_seen, Qt.QueuedConnection)
        self._timer = QTimer(self, interval=700, timeout=self._cable)     # the list of ports, not the device

    shown = Property(bool, lambda self: self._shown, notify=changed)
    working = Property(bool, lambda self: self._busy and self._phase != 'look', notify=changed)
    state = Property(str, lambda self: self._state, notify=changed)
    title = Property(str, lambda self: words.DEVICE[self._state][0], notify=changed)
    text = Property('QVariantList', lambda self: shown(words.DEVICE[self._state][1]), notify=changed)
    help = Property('QVariantList', lambda self: [{'ask': a, 'answer': b} for a, b in words.HELP['device']],
                    constant=True)
    ports = Property('QVariantList', lambda self: self._ports, notify=changed)
    port = Property(str, lambda self: self._port, notify=changed)
    note = Property(str, lambda self: self._note, notify=changed)
    computers = Property('QVariantList', lambda self: [{k: str(v or '') for k, v in c.items()}     # texts only, for Qt
                                                       for c in self._info.get('computers', [])], notify=changed)
    full = Property(bool, lambda self: len(self._info.get('computers', [])) >= HOLDERS_MAX, notify=changed)
    seeds = Property(str, lambda self: self._info.get('seeds', ''), notify=changed)
    version = Property(str, lambda self: self._info.get('version', ''), notify=changed)
    testSoftware = Property(bool, lambda self: self._info.get('test', False), notify=changed)
    everyday = Property(bool, lambda self: self._info.get('everyday', False), notify=changed)
    everydayText = Property('QVariantList', lambda self: shown(words.EVERYDAY), constant=True)
    addTitle = Property(str, lambda self: words.ADD[0], constant=True)
    addText = Property('QVariantList', lambda self: shown(words.ADD[1]), constant=True)

    def connected_before(self) -> bool:
        """Whether this computer has a device's secret, to open on this page instead of the setup."""
        try:
            return bool(StoreHolder(self._store()).ids())
        except (SecretStoreError, OSError):
            return False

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
        if self._shown and self._port and not self._busy:
            # keep what was said last: this is not something the person did
            error, note = self._error, self._note
            self._do('look', lambda dev: None)
            self._error, self._note = error, note
            self.changed.emit()

    @Slot()
    def unlock(self):
        def work(dev):
            holder = StoreHolder(self._store())
            if not holder.ids():
                raise HolderFileError('none')
            if not dev.auth_user(holder=holder):
                raise setup.SetupError('The device did not unlock. Three wrong PINs in a row erase it.')
        self._do('unlock', work)

    @Slot()
    def lock(self):
        def work(dev):
            dev.call('logout')
        self._do('lock', work)

    @Slot(str, QUrl)
    def add(self, name: str, file: QUrl):
        path = file.toLocalFile()

        def work(dev):
            computers.add(dev, path, name, self._store(), computers.Book(self._home))
            return f'The pairing file is ready: {path}'
        if path:
            self._do('add', work)

    @Slot(QUrl)
    def openPairing(self, file: QUrl):
        path = file.toLocalFile()

        def work(dev):
            store = self._store()
            erased = computers.accept(path, store, computers.Book(self._home))
            self.heard.emit('unlock', 0)
            note = '' if erased else f'The pairing file could not be erased. Delete it: {path}'
            if not dev.auth_user(holder=StoreHolder(store)):
                raise setup.SetupError('This computer now has its secret, but the device did not unlock. ' + note)
            return 'This computer is connected. ' + (note or 'The pairing file has been erased.')
        if path:
            self._do('open', work)

    @Slot(str)
    def remove(self, holder_id: str):
        def work(dev):
            dev.remove_holder(bytes.fromhex(holder_id))
            book = computers.Book(self._home)
            if book.names.pop(holder_id, None) is not None:
                book.save()
            return 'Removed. It can no longer unlock the device. Its everyday key works until that key is replaced.'
        self._do('remove', work)

    @Slot()
    def addEveryday(self):
        def work(dev):
            generation = computers.Book(self._home).generation
            branches = dev.get_everyday_branches(generation, 0)
            put_everyday(self._store(), 0, everyday_record(0, generation, branches))
        self._do('everyday', work)

    # -- underneath

    def _store(self):
        return make_store(self._store_kind, self._home)

    def _cable(self):
        if self._busy:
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

    def _do(self, phase: str, act):
        """Do something with the device, then see how it is now, whether that went well or not."""
        port = self._port

        def work():
            try:
                with self._open(port) as dev:
                    try:
                        note = act(dev)
                    except BaseException:
                        self._see(dev)
                        raise
                    self._see(dev, note)
            except (DeviceBusy, OSError) as e:
                self.seen.emit(json.dumps({'state': 'used' if isinstance(e, DeviceBusy) else
                                           'denied' if isinstance(e, PermissionError) else 'silent'}))
                if phase != 'look':
                    raise
        if not port:
            return
        if self._busy:
            if self._phase == 'look' and phase != 'look':
                self._next = (phase, act)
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
               'test': 'JADE_FREE_HEAP' in info}       # sent by debug builds only
        store = self._store()
        if state == 'locked' and not StoreHolder(store).ids():
            out['state'] = 'strange'
        if state == 'unlocked':
            n, m = dev.key_set_info()[:2]
            out['seeds'] = 'One seed' if n == 1 else f'{m} of {n} seeds'
            out['computers'] = computers.listed(dev.list_holders(), store, computers.Book(self._home))
            out['everyday'] = get_everyday(store, 0) is not None
        self.seen.emit(json.dumps(out))

    @Slot(str)
    def _on_seen(self, text: str):
        out = json.loads(text)
        self._state, self._info = out['state'], out
        if out.get('note'):
            self._note = out['note']

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy, self._phase = False, ''
        if kind:
            self._error = text
        if kind == 'strange' and self._state == 'locked':
            self._state = 'strange'
        if self._state == 'looking':
            self._state = 'silent'
        self.changed.emit()
        if self._next:
            following, self._next = self._next, None
            self._do(*following)


def make_app(argv=()):
    if not QGuiApplication.instance():
        QQuickStyle.setStyle('Basic')
    app = QGuiApplication.instance() or QGuiApplication(list(argv) or ['allodial-key'])
    app.setApplicationDisplayName('Allodial Key')
    app.setDesktopFileName('allodial-key')
    app.setWindowIcon(QIcon(os.path.join(UI, 'logo.svg')))
    font = QFontDatabase.addApplicationFont(FONT)
    if font >= 0:
        app.setFont(QFont(QFontDatabase.applicationFontFamilies(font)[0]))
    return app


def open_window(model: Setup, key: Key) -> QQmlApplicationEngine:
    engine = QQmlApplicationEngine()
    engine.setInitialProperties({'model': model, 'key': key})
    engine.load(QUrl.fromLocalFile(os.path.join(UI, 'Main.qml')))
    if not engine.rootObjects():
        raise SystemExit('the window could not be made')
    return engine
