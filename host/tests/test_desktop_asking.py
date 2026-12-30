"""The window that asks for the seed's password when a browser wants a passkey (desktop/asking.py).
PICTURES=dir saves it."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from authority import passkeys as PK
from authority.secret_store import FileStore
from desktop import asking, hot
from tests import p256
from tests import test_desktop_window as V
from tests import test_examples as E

window = V.window
if window:
    from PySide6.QtCore import QUrl
    from PySide6.QtQml import QQmlApplicationEngine

WORDS = 'four rather plain words'
ASKED = {'do': 'make', 'site': 'shop.example', 'login': 'me\n@shop.example', 'ids': [], 'client': ''}


@unittest.skipUnless(window, 'PySide6-Essentials is not here')
class Asking(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        with mock.patch.object(hot, 'ROUNDS', hot.ROUNDS // 100):
            self.seed = hot.keep(self.home, FileStore(self.home), E.ZOO.split(), WORDS)

    def open(self, request):
        window.make_app()
        self.answers = []
        self.page = asking.make_page(self.home, 'files', request, self.answers.append)
        self.engine = QQmlApplicationEngine()
        self.engine.setInitialProperties({'hot': self.page})
        self.engine.load(QUrl.fromLocalFile(os.path.join(window.UI, 'Ask.qml')))
        self.win, = self.engine.rootObjects()

        def close():
            self.engine.deleteLater()
            V.wait(20)          # before what it shows goes
        self.addCleanup(close)
        V.wait(900)

    def picture(self, name):
        if os.environ.get('PICTURES'):
            self.win.grabWindow().save(os.path.join(os.environ['PICTURES'], name + '.png'))

    def key(self, text='', key=None):
        for c in text:
            V.QTest.keyClick(self.win, c)
        if key:
            V.QTest.keyClick(self.win, key)

    def until(self, what):
        end = time.monotonic() + 10
        while not what():
            self.assertLess(time.monotonic(), end)
            V.wait(20)

    def button(self, text):
        found = [b for b in V.items(self.win.contentItem()) if b.property('text') == text and b.property('plain') is not None and b.isVisible()]
        self.assertEqual(len(found), 1, text)
        found[0].clicked.emit()
        V.wait(50)

    def test_it_shows_the_site_and_takes_the_password(self):
        self.open(ASKED)
        self.assertEqual([(s['head'], s['value']) for s in self.page.shows],
                         [('Make a passkey for', 'shop.example'), ('Account name from the page', 'me @shop.example')])
        self.picture('asking-site')
        self.button('Yes, go on')
        self.picture('asking-password')
        self.key('not the password', V.Qt.Key_Return)
        self.until(lambda: not self.page.busy and self.page.error)
        self.assertIn('not the password', self.page.error)
        self.assertEqual(self.answers, [])
        self.picture('asking-wrong')
        self.key(WORDS, V.Qt.Key_Return)
        self.until(lambda: self.answers)
        (made,) = self.answers
        used = dict(ASKED, do='use', ids=[made['id']], client='11' * 32)
        out = asking.do(self.seed, used)
        self.assertTrue(p256.verify(bytes.fromhex(made['key']), hashlib.sha256(bytes.fromhex(out['data']) + b'\x11' * 32).digest(),
                                    bytes.fromhex(out['signature'])))
        self.assertEqual(bytes.fromhex(out['data']), PK.use_data('shop.example'))

    def test_a_no(self):
        self.open(dict(ASKED, do='use'))
        self.button('Cancel')
        self.assertEqual(self.answers[0], {'no': asking.STOPPED})

    def test_the_program_goes_when_nobody_waits_any_more(self):
        p = subprocess.Popen([sys.executable, '-I', '-c', asking.START, asking.HOST, self.home, 'files'], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env=dict(os.environ, QT_QPA_PLATFORM='offscreen'))
        with p:
            p.stdin.write(json.dumps(ASKED).encode() + b'\n')
            p.stdin.flush()
            with self.assertRaises(subprocess.TimeoutExpired):
                p.wait(3)       # it waits for the person
            p.stdin.close()
            self.assertEqual((p.wait(5), p.stdout.read()), (0, b''))

    def test_what_is_no_question(self):
        with mock.patch.dict(os.environ, QT_QPA_PLATFORM='offscreen'):
            self.assertIn('could not be opened', asking.ask(self.home, 'files', [])['no'])
