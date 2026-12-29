"""The key of one locked file (docs/LOCKS.md).

  python3 -m unittest tests.test_locks                                         the request, the answer, and the app's window
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_locks              and with a device
PICTURES=dir saves the pages."""

import hashlib
import os
import time
import unittest
import urllib.parse

from authority import asking as Q
from authority import encryption as N
from authority import keys as K
from authority import locks as L
from authority import protocol as P
from authority import secp
from authority.device import DeviceError
from authority.secret_store import FileStore
from desktop import hot, signing, words
from desktop.setup import SetupError
from tests import test_desktop_approvals as V
from tests import test_desktop_hot as H
from tests import test_desktop_key as D
from tests import test_desktop_window as W
from tests import test_encryption as E
from tests import test_listing as I
from tests.test_device import MNEMONIC, connect

SEED = K.bip39_seed(MNEMONIC)
FILE, LABEL = bytes(range(16)), 'Taxes 2026.pdf'
NAME = Q.NAME


def ask(key=I.KEY, at=None, text=LABEL, **more) -> str:
    q = {'action': 'lock', 'context': NAME, 'to': E.TO, 'return': E.HERE, 'id': FILE.hex(), 'label': Q.label(text, key),
         'time': int(time.time() if at is None else at), 'random': os.urandom(16).hex(), **more}
    return Q.prove(urllib.parse.urlencode({k: v for k, v in q.items() if v is not None}), key)


class Keys(unittest.TestCase):
    def test_as_the_document_has_it(self):
        def th(tag, m):
            t = hashlib.sha256(b'authority/v0/lock/' + tag).digest()
            return hashlib.sha256(t + t + m).digest()
        h = th(b'file', bytes([len(NAME)]) + NAME.encode() + FILE + bytes([len(LABEL)]) + LABEL.encode())
        path = [75698983, 0, 6, *(int.from_bytes(h[i:i + 4], 'big') & 0x7fffffff for i in (0, 4, 8, 12))]
        each = [K.derive(s, [i | 1 << 31 for i in path])[0].to_bytes(32, 'big') for s in H.NEW]
        self.assertEqual(L.file_key(H.NEW[:1], 0, NAME, FILE, LABEL), th(b'key', each[0]))
        self.assertEqual(L.file_key(H.NEW, 0, NAME, FILE, LABEL), th(b'key', th(b'multi', b''.join(each))))

    def test_each_part_counts(self):
        same = L.file_key([SEED], 0, NAME, FILE, LABEL)
        others = [L.file_key(*a) for a in (([H.NEW[0]], 0, NAME, FILE, LABEL), ([SEED], 1, NAME, FILE, LABEL), ([SEED], 0, 'program:other', FILE, LABEL),
                                           ([SEED], 0, NAME, bytes(16), LABEL), ([SEED], 0, NAME, FILE, 'Shopping list'), ([SEED, SEED], 0, NAME, FILE, LABEL))]
        self.assertEqual(len({same, *others}), 7)

    def test_labels(self):
        for good in ('a', 'x' * 60, 'a b', '~!"'):
            self.assertTrue(L.label_valid(good))
        for bad in ('', 'x' * 61, ' a', 'a ', 'a  b', 'a\nb', 'caf\u00e9', None, b'a'):
            self.assertFalse(L.label_valid(bad))
            with self.assertRaises(ValueError):
                L.file_key([SEED], 0, NAME, FILE, bad)
        for name, file in (('Program', FILE), (NAME, FILE[:15]), (NAME, FILE.hex())):
            with self.assertRaises(ValueError):
                L.file_key([SEED], 0, name, file, LABEL)


class Asking(I.Home):
    def test_what_is_asked(self):
        r = self.asked(ask())
        self.assertEqual({k: r[k] for k in ('action', 'context', 'id', 'label', 'seeds', 'old')},
                         {'action': 'lock', 'context': NAME, 'id': FILE.hex(), 'label': LABEL, 'seeds': None, 'old': False})
        r = self.asked(ask(seeds=3, old=1))
        self.assertEqual((r['seeds'], r['old']), (3, True))
        lengths = {len(Q.label('x' * n, I.KEY)) for n in range(1, 61)}
        self.assertEqual(len(lengths), 2)       # its length says little, and the name of the file is not in the address
        self.assertNotIn('Taxes', urllib.parse.unquote(ask()))

    def test_only_with_the_proof_and_once(self):
        t = 1_800_000_000
        q = ask(at=t)
        for bad in (q.replace('id=00', 'id=01'), q.replace('7391', '7392'), q.rpartition('&proof=')[0], q + '&old=1', q.replace('=lock', '=sites'),
                    ask(bytes(32), t), ask(E.own_key('program:other', 0, (I.SEED,)), t)):
            self.assertIsNone(self.asked(bad, t))
        self.assertIsNone(self.asked(q, t + 121))
        self.assertTrue(self.asked(q, t))
        self.assertIsNone(self.asked(q, t))
        self.assertIsNone(self.asked(q, t - 60))

    def test_what_may_not_be_asked(self):
        for more in ({'id': 'ab'}, {'id': None}, {'label': None}, {'label': 'AAAA'}, {'label': Q.label(LABEL, bytes(32))}, {'label': LABEL}, {'seeds': 0},
                     {'seeds': 16}, {'seeds': '1,2'}, {'old': 0}, {'old': 'true'}, {'list': ''}, {'do': 'get'}, {'return': 'https://evil.example/'},
                     {'context': 'program:other'}, {'context': 'shop.example'}, {'to': '02' + 'ff' * 32}):
            with self.subTest(more=more), self.assertRaises(P.ProtocolError):
                self.asked(ask(**more))
        for label in ('x' * 61, 'a  b', ' a', '', 'caf\u00e9'):
            with self.subTest(label=label), self.assertRaises(P.ProtocolError):
                self.asked(ask(text=label))
        with self.assertRaises(P.ProtocolError):
            self.asked(I.ask(seeds=1))

    def test_an_answer_is_for_one_file(self):
        r = self.asked(ask())
        answer = bytes.fromhex(Q.seal_file_key(r, 3, bytes(range(32)))['answer'])
        self.assertEqual(Q.open_file_key(E.SECRET, FILE, LABEL, answer), (3, bytes(range(32))))
        for secret, file, label in ((E.SECRET, bytes(16), LABEL), (E.SECRET, FILE, 'Taxes'), (bytes(31) + b'\1', FILE, LABEL)):
            with self.assertRaises(ValueError):
                Q.open_file_key(secret, file, label, answer)
        with self.assertRaises(ValueError):
            N.open_answer(E.SECRET, NAME, answer)

    def test_the_seed_gives_it_and_nothing_else(self):
        class Dev:
            def seed_marks(self):
                return [b'', b'', b''], {}

            def get_lock_key(self, *a):
                got.append(a)
                if self.fails:
                    raise DeviceError(self.fails, 'x')
                return bytes(32)
        got, dev = [], Dev()
        dev.fails = 0
        r = self.asked(ask(old=1))
        with self.assertRaises(signing.DeviceUnavailable):
            signing.sign(self.home, self.store, r)
        out = signing.sign(self.home, self.store, r, dev)
        self.assertEqual(got, [(NAME, FILE, LABEL, 0, True, 3)])
        self.assertEqual(Q.open_file_key(E.SECRET, FILE, LABEL, bytes.fromhex(out['answer'])), (3, bytes(32)))
        for code, text in ((-32601, words.LOCK_SOFTWARE), (-32602, words.LOCK_SEEDS)):
            dev.fails = code
            with self.assertRaises(SetupError) as cm:
                signing.sign(self.home, self.store, r, dev)
            self.assertEqual(str(cm.exception), text)


@unittest.skipUnless(W.window, 'PySide6-Essentials is not installed')
class WithoutADevice(H.Page):
    """The seed on this computer gives it, after its password, every time."""
    locals().update({k: None for k in dir(H.Page) if k.startswith('test_')})

    def key(self, generation=0):
        return N.key_for(self.now().branches, NAME)

    def now(self):
        return H.replace.current(self.home, FileStore(self.home))

    def lock(self, **more):
        """The page of the program: the browser that waits, once the question is in the window"""
        browser = V.T.Browser()
        r = browser.get(f'http://127.0.0.1:{self.approvals.port}/authorize?' + ask(self.enc, **more))
        self.assertEqual(r.status, 200, r.body)
        out = []
        import re
        import threading
        url = f'http://127.0.0.1:{self.approvals.port}' + re.search(r'content="0;url=([^"]+)"', r.body)[1]
        threading.Thread(target=lambda: out.append(browser.get(url)), daemon=True).start()
        self.until(lambda: self.approvals.asking)
        W.wait(900)
        return out

    def given(self, out) -> tuple:
        import re
        self.until(lambda: out)
        answer = re.search(r'#allodial-key=([0-9a-f]+)', out[0].body)[1]
        return Q.open_file_key(E.SECRET, FILE, LABEL, bytes.fromhex(answer))

    def test_with_the_password_each_time(self):
        self.begin_hot()
        self.enc = N.key_for(self.now().branches, NAME)
        want = 1, L.file_key([K.bip39_seed(' '.join(H.OLD))], 0, NAME, FILE, LABEL)
        for i in range(2):
            out = self.lock()
            self.assertIn(LABEL, self.approvals.title)
            self.assertIn('password of the seed', self.says())
            if not i:
                self.picture('lock-question')
            self.click('Approve')
            self.until(lambda: self.hot.asking)
            self.assertIn('File\n' + LABEL, self.says())
            self.assertEqual(out, [])
            self.password()
            self.assertEqual(self.given(out), want)
        out = self.lock()
        self.click('Deny')
        self.until(lambda: out)
        self.assertIn('denied', out[0].body)


@unittest.skipUnless(W.window and os.environ.get('DEVICE'), 'DEVICE is not set')
class WithADevice(V.Page):
    locals().update({k: None for k in dir(V.Page) if k.startswith('test_')})

    def test_the_device_gives_it(self):
        with connect() as dev:
            dev.call('debug_clean_reset')
            dev.debug_set_mnemonic(MNEMONIC)
            r = {'context': NAME, 'action': 'lock', 'to': E.TO, 'id': FILE.hex(), 'label': LABEL, 'seeds': None, 'old': False, 'return': E.HERE}
            self.assertEqual(Q.open_file_key(E.SECRET, FILE, LABEL, bytes.fromhex(signing._lock(r, dev)['answer'])),
                             (1, L.file_key([SEED], 0, NAME, FILE, LABEL)))
            for bad in ({'seeds': 2}, {'old': True}):
                with self.assertRaises(SetupError) as cm:
                    signing._lock(dict(r, **bad), dev)
                self.assertEqual(str(cm.exception), words.LOCK_SEEDS)
            dev.call('debug_clean_reset')


if __name__ == '__main__':
    unittest.main()
