"""The desktop app's window (Qt Quick, from PySide6-Essentials).  The pages are in ui/, what they say in words.py, and
what they do in setup.py, on a thread of its own so that the window never waits."""

import os
import threading

from PySide6.QtCore import Property, QObject, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication, QIcon
from PySide6.QtQml import QQmlApplicationEngine
from PySide6.QtQuickControls2 import QQuickStyle

from authority.device import Device, DeviceError
from authority.secret_store import SecretStoreError, StoreHolder, make_store

from . import setup, words
from .bundle import Bundle, BundleError

HERE = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(HERE, 'ui')
FONT = os.path.join(HERE, '..', 'inbox', 'ui', 'inter.woff2')
ORDER = list(words.STEPS)
PHASES = {'connect': 'Connecting', 'erase': 'Erasing', 'write': 'Installing', 'check': 'Checking',
          'start': 'Starting the device'}


def shown(text: str) -> list:
    return [[{'text': t, 'meaning': m or ''} for t, m in word] for word in words.tokens(text)]


class Setup(QObject):
    changed = Signal()
    heard = Signal(str, float)          # from the working thread: a phase and its share
    finished = Signal(str, str)         # and its end: '' or 'error' or 'key', with what to say

    def __init__(self, bundle_path: str, home: str, store: str, open_device=None, ports=setup.ports,
                 install=setup.install):
        super().__init__()
        self._bundle, self._home, self._store = bundle_path, home, store
        self._open = open_device or Device.serial
        self._find, self._install = ports, install
        self._step, self._phase, self._share, self._error = 0, '', 0.0, ''
        self._busy = self._has_key = False
        self._ports, self._port = [], ''
        self._test = False
        self.heard.connect(self._on_heard)
        self.finished.connect(self._on_finished)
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
    phase = Property(str, lambda self: self._phase, notify=changed)
    phaseText = Property(str, lambda self: PHASES.get(self._phase, ''), notify=changed)
    share = Property(float, lambda self: self._share, notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)
    busy = Property(bool, lambda self: self._busy, notify=changed)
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

    def _work(self, work):
        if self._busy:
            return
        self._busy, self._error, self._phase, self._share = True, '', '', 0.0
        self.changed.emit()

        def run():
            try:
                work()
            except setup.HasKey as e:
                self.finished.emit('key', str(e))
            except (setup.SetupError, SecretStoreError) as e:
                self.finished.emit('error', str(e))
            except BundleError as e:
                self.finished.emit('error', f'The software for this board cannot be used: {e}.')
            except DeviceError as e:
                self.finished.emit('error', f'The device refused: {e}')
            except (OSError, TimeoutError):
                self.finished.emit('error', 'The device was unplugged. Plug it in and try again.')
            except Exception as e:      # never a page that waits for ever
                self.finished.emit('error', f'Something went wrong in the app: {type(e).__name__}: {e}')
            else:
                self.finished.emit('', '')
        threading.Thread(target=run, daemon=True).start()

    @Slot(str, float)
    def _on_heard(self, phase: str, share: float):
        if phase != self._phase or share - self._share >= 0.005 or share >= 1:
            self._phase, self._share = phase, share
            self.changed.emit()

    @Slot(str, str)
    def _on_finished(self, kind: str, text: str):
        self._busy = False
        if not kind:
            self._go(self._step + 1)
            return
        self._error, self._has_key, self._phase = text, kind == 'key', ''
        self.changed.emit()


def make_app(argv=()):
    QQuickStyle.setStyle('Basic')
    app = QGuiApplication.instance() or QGuiApplication(list(argv) or ['allodial-key'])
    app.setApplicationDisplayName('Allodial Key')
    app.setDesktopFileName('allodial-key')
    app.setWindowIcon(QIcon(os.path.join(UI, 'logo.svg')))
    font = QFontDatabase.addApplicationFont(FONT)
    if font >= 0:
        app.setFont(QFont(QFontDatabase.applicationFontFamilies(font)[0]))
    return app


def open_window(model: Setup) -> QQmlApplicationEngine:
    engine = QQmlApplicationEngine()
    engine.setInitialProperties({'model': model})
    engine.load(QUrl.fromLocalFile(os.path.join(UI, 'Main.qml')))
    if not engine.rootObjects():
        raise SystemExit('the window could not be made')
    return engine
