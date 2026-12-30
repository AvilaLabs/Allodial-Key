"""The desktop app's window, with nobody looking: the pages, the definitions, the question mark, and a whole setup.

  python3 -m unittest tests.test_desktop_window                               needs PySide6-Essentials, else skips
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_window    and the seed and PIN on an emulator that
                                                                              approves by itself
PICTURES=dir saves each page, light and dark."""

import os
import tempfile
import time
import unittest

from authority import hashsig
from authority.device import DeviceError, SignatureWrong
from authority.holder_store import HolderFile
from desktop import setup, words
from desktop.bundle import Bundle
from tests.test_device import connect

try:
    os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
    os.environ.setdefault('QT_QUICK_BACKEND', 'software')
    from PySide6.QtCore import QEventLoop, QPoint, QPointF, Qt, QTimer, QUrl, qInstallMessageHandler
    from PySide6.QtQml import QQmlComponent
    from PySide6.QtTest import QTest

    from desktop import window
    from desktop.page import Worker
except ImportError:
    window = None


def wait(ms: int):
    """The window goes on for so long, as it does in the app.  Qt's own qWait keeps Python for itself while it waits: what the
    app does on other threads would hardly run, and never at the same time as the window."""
    loop = QEventLoop()
    QTimer.singleShot(ms, loop.quit)
    loop.exec()


def items(item):
    yield item
    for child in item.childItems():
        yield from items(child)


@unittest.skipUnless(window, 'PySide6-Essentials is not installed')
class SaidOnThePage(unittest.TestCase):

    def test_a_signature_that_came_out_wrong(self):
        def refused(e):
            def work():
                raise e
            return Worker._outcome(work)
        self.assertEqual(refused(SignatureWrong(-32603, "The signature didn't come out right, so nothing of it is used. Try again.")),
                         ('error', "The signature didn't come out right, so nothing of it is used. Try again."))
        self.assertEqual(refused(hashsig.Faulty(hashsig.WRONG)), ('error', "The signature didn't come out right. Try again."))
        self.assertEqual(refused(DeviceError(-32603, 'Failed to commit')), ('error', 'The device refused: Failed to commit.'))


@unittest.skipUnless(window, 'PySide6-Essentials is not installed')
class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = window.make_app()

    def setUp(self):
        self.said = []
        before = qInstallMessageHandler(lambda kind, where, text: self.said.append(text))
        self.addCleanup(lambda: qInstallMessageHandler(before))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = os.path.join(tmp.name, 'home')
        self.fw = os.path.join(tmp.name, 'fw.zip')
        Bundle('tdisplay', 'esp32', '1.2.3', False, 1 << 20, [(0x1000, b'x')]).write(self.fw)
        self.found, self.installs, self.install_error, self.opened = [], [], None, []

    def open(self, way=None, **kw):
        self.model = window.Setup(self.fw, self.home, 'files', ports=lambda: list(self.found), install=self.install,
                                  **kw)
        self.key = window.Key(self.home, 'files', ports=lambda: list(self.found), **kw)
        self.passwords = window.Passwords(self.home, 'files', self.key)
        self.approvals = window.Approvals(self.home, 'files', self.key, port=0)
        self.addCleanup(self.approvals.close)
        self.inbox = window.Inbox(self.home, 'files', self.key, browser=lambda *a: self.opened.append(a))
        self.addCleanup(self.inbox.close)
        self.accounts = window.Accounts(self.home, 'files', self.key, way)
        self.addCleanup(self.accounts.close)
        self.engine = window.open_window(self.model, self.key, self.passwords, self.approvals, self.inbox, self.accounts)
        self.win = self.engine.rootObjects()[0]
        self.addCleanup(self.close)

    def close(self):
        self.win.close()
        wait(50)
        self.win = None
        self.engine.deleteLater()
        self.engine = None
        wait(50)
        self.assertEqual([t for t in self.said if 'qml' in t.lower()], [])

    def install(self, port, bundle, say, erase_key):
        self.installs.append((port, bundle.version, erase_key))
        for phase, share in (('connect', 0), ('erase', 0), ('write', 0.5), ('write', 1), ('check', 1), ('start', 1)):
            say(phase, share)
            time.sleep(0.02)
        if self.install_error:
            error, self.install_error = self.install_error, None
            raise error

    def shown(self, prop, value=None):
        return [i for i in items(self.win.contentItem()) if i.isVisible() and i.property(prop)
                and (value is None or i.property(prop) == value)]

    def click(self, text):
        (button,) = [b for b in self.shown('text', text) if b.property('plain') is not None]
        if not button.isEnabled():      # some take no click for a moment, which is longer on a slow computer
            self.until(button.isEnabled)
        self.bring(button)
        QTest.mouseClick(self.win, Qt.LeftButton, Qt.NoModifier, self.middle(button))

    def twice(self, first, then):
        """A button that asks once more.  The second half of a double click is no answer."""
        self.click(first)
        self.click(then)
        wait(700)
        self.click(then)

    def bring(self, item):
        """Scroll to it, as a person would: how much fits depends on the letters this system has."""
        up = item.parentItem()
        while up and up.property('contentY') is None:
            up = up.parentItem()
        if up:
            y, room = item.mapToItem(up, QPointF(0, 0)).y(), up.property('height') - item.height()
            if not 0 <= y <= room:
                up.setProperty('contentY', max(0, up.property('contentY') + y - room / 2))
                wait(50)

    def middle(self, item):
        return item.mapToScene(QPointF(item.width() / 2, item.height() / 2)).toPoint()

    def until(self, check, seconds=30):
        start = time.monotonic()
        while not check():
            self.assertLess(time.monotonic(), start + seconds, (self.model.name, self.model.phase, self.model.error))
            wait(20)
        if (took := time.monotonic() - start) > 5:
            print(f'[waited {took:.1f} s]', end=' ', flush=True)

    def still(self):
        """The words of a new page get their places a frame after it is there."""
        places, same = None, 0
        while same < 5:
            wait(20)
            now = [(t.property('meaning'), self.middle(t)) for t in self.shown('meaning')]
            places, same = now, same + 1 if now == places else 0

    def reachable(self):
        """Every word on the page can be seen, by scrolling where the page scrolls."""
        for i in self.shown('text'):
            if not i.property('text') or not i.height():
                continue
            up = i.parentItem()
            while up and up.property('contentY') is None:
                up = up.parentItem()
            if up:
                end = i.mapToItem(up, QPointF(0, i.height())).y() + up.property('contentY')
                room = max(up.property('contentHeight'), up.height())
            else:
                end, room = i.mapToScene(QPointF(0, i.height())).y(), self.win.height()
            self.assertLessEqual(end, room + 1, i.property('text'))

    def picture(self, name):
        size = self.win.height()
        self.win.setMinimumHeight(min(440, self.win.minimumHeight()))     # stands in for a system with larger letters
        for h in (size, 560, 440):
            self.win.setProperty('height', h)
            wait(60)
            with self.subTest(picture=name, height=h):
                self.reachable()
        self.win.setProperty('height', size)
        wait(60)
        if os.environ.get('PICTURES'):
            wait(200)
            os.makedirs(os.environ['PICTURES'], exist_ok=True)
            self.win.grabWindow().save(os.path.join(os.environ['PICTURES'], name + '.png'))

    def test_the_window_reaches_no_other_computer(self):
        self.open()
        c = QQmlComponent(self.engine)
        c.setData(b'import QtQuick\nItem { Image { source: "http://192.0.2.1/a" } '
                  b'Text { textFormat: Text.RichText; text: "<img src=http://192.0.2.1/b>" } }', QUrl())
        item = c.create()
        self.assertIsNotNone(item, c.errorString())
        item.setParentItem(self.win.contentItem())
        self.until(lambda: len(self.said) == 2)
        # at once and by this computer: without the proxy that is not there, nothing would answer for minutes
        self.assertEqual([t for t in self.said if 'refused' not in t], [])
        self.said.clear()

    def test_every_definition_opens_above_its_word(self):
        self.open()
        self.model.onTheDevice = lambda: None
        for i, name in enumerate(words.STEPS):
            self.model._go(i)
            self.still()
            marked = self.shown('meaning')
            self.assertEqual({t.property('meaning') for t in marked},
                             {m for t in (words.STEPS[name][1], *words.STEPS[name][2])
                              for _, m in words.pieces(t) if m})
            for term in marked:
                QTest.mouseMove(self.win, self.middle(term))
                self.until(lambda t=term: t.property('shown'))
                popped = lambda t=term: [x for x in items(self.win.contentItem().parentItem() or self.win.contentItem())
                                         if x.property('text') == t.property('meaning') and x.isVisible()]
                self.until(popped)
                wait(120)        # it moves to its place
                (text,) = popped()
                bottom = text.mapToScene(QPointF(0, text.height())).y()
                self.assertLessEqual(bottom, term.mapToScene(QPointF(0, 0)).y())
                self.assertGreaterEqual(text.mapToScene(QPointF(0, 0)).x(), 0)
                QTest.mouseMove(self.win, QPoint(400, 40))
                self.until(lambda t=term: not t.property('shown'))
                # and without a mouse
                term.forceActiveFocus()
                self.assertTrue(term.property('shown'))
                QTest.keyClick(self.win, Qt.Key_Escape)
                self.assertFalse(term.property('shown'))

    def test_the_question_mark(self):
        self.open()
        QTest.mouseClick(self.win, Qt.LeftButton, Qt.NoModifier, QPoint(self.win.width() - 40, 36))
        wait(100)
        overlay = list(items(self.win.contentItem().parentItem() or self.win.contentItem()))
        texts = {x.property('text') for x in overlay if x.isVisible()}
        for ask, answer in words.HELP['welcome']:
            self.assertLessEqual({ask, answer}, texts)

    def test_a_whole_setup(self):
        emulator = os.environ.get('DEVICE', '').startswith('tcp:')
        if emulator:
            with connect() as dev:
                dev.call('debug_clean_reset')
        else:
            real, setup.first_unlock = setup.first_unlock, self.pretend_unlock
            self.addCleanup(lambda: setattr(setup, 'first_unlock', real))
        self.open(open_device=(lambda p: connect()) if emulator else (lambda p: tempfile.TemporaryDirectory()))
        self.picture('welcome')
        self.click('Start')
        self.until(lambda: self.model.name == 'board')
        self.assertFalse(self.shown('text', 'Continue')[0].isEnabled())
        self.found = ['/dev/ttyACM0']
        self.until(lambda: self.model.port)
        self.picture('board')
        self.click('Continue')
        self.until(lambda: self.model.name == 'install')
        # a device with a key: nothing until the box is ticked
        self.install_error = setup.HasKey('It holds a key.')
        self.click('Install')
        self.until(lambda: self.model.hasKey and not self.model.busy)
        self.picture('install-has-key')
        self.assertFalse(self.shown('text', 'Erase and install')[0].isEnabled())
        self.model.install(False)
        self.assertEqual(self.installs, [('/dev/ttyACM0', '1.2.3', False)])
        box = self.shown('text', 'Erase the key on this device')[0]
        QTest.mouseClick(self.win, Qt.LeftButton, Qt.NoModifier, self.middle(box))
        self.install_error = setup.SetupError('The board was unplugged.')
        self.click('Erase and install')
        self.until(lambda: self.model.error == 'The board was unplugged.')
        self.click('Try again')
        self.until(lambda: self.model.name == 'done', 60)
        self.assertEqual(self.installs[1:], [('/dev/ttyACM0', '1.2.3', True), ('/dev/ttyACM0', '1.2.3', False)])
        self.picture('done')
        self.click('Continue')
        self.until(lambda: self.key.shown and not self.key.busy and self.key.state != 'looking')
        if emulator:
            holder = HolderFile(os.path.join(self.home, 'holder-secrets.json'))
            with connect() as dev:
                dev.call('logout')
                dev.auth_user(holder=holder)
                self.assertEqual(dev.list_holders(), holder.ids())
                dev.call('debug_clean_reset')

    def pretend_unlock(self, dev, holder, say):
        for phase in ('seed', 'pin', 'link'):
            say(phase)
            time.sleep(0.05)

    def test_pictures_in_the_dark(self):
        self.open()
        self.model.onTheDevice = lambda: None
        dark = QQmlComponent(self.engine)
        dark.setData(b'import QtQuick\nimport "."\nItem { Component.onCompleted: Theme.dark = true }',
                     QUrl.fromLocalFile(os.path.join(window.UI, 'x.qml')))
        self.assertIsNotNone(dark.create(), dark.errorString())
        wait(50)
        self.assertEqual(self.win.property('color').name(), '#171717')
        for i, name in enumerate(words.STEPS):
            self.model._go(i)
            self.picture('dark-' + name)


if __name__ == '__main__':
    unittest.main()
