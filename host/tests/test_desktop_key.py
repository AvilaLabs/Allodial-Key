"""The desktop app's page for a device that has a key, and the file that connects a second computer.

  python3 -m unittest tests.test_desktop_key                               the files; the page too if PySide6 is here
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_key    and two computers with one device, which has
                                                                           to approve by itself: an emulator or a board
PICTURES=dir saves the pages."""

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

try:
    import pty
except ImportError:
    pty = None          # Windows

from authority import keys as K
from authority.device import TOO_OFTEN, Device, DeviceBusy, DeviceError
from authority.holder_store import HolderFileError, NotOurDevice
from authority.secret_store import FileStore, StoreHolder, everyday_record, get_everyday, put_everyday
from browser import install
from desktop import computers, setup, words
from tests import FILE
from tests import test_desktop_window as W
from tests.test_browser import PLACES
from tests.test_device import MNEMONIC, connect

A, B, C = '0a' * 16, '0b' * 16, '0c' * 16


def not_ours(*a, **kw):
    raise NotOurDevice


class FakeDevice:
    """Unlocked, or locked, with some computers.  Counts every message."""
    def __init__(self, ids, state='READY'):
        self.ids, self.state, self.calls, self.fail = [bytes.fromhex(i) for i in ids], state, [], None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def call(self, method, params=None, timeout=0):
        self.calls.append(method)
        if method == 'logout':
            self.state = 'LOCKED'
            return True
        return {'JADE_STATE': self.state, 'JADE_VERSION': '1.2.3', 'JADE_HAS_PIN': self.state != 'UNINIT'}

    def list_holders(self):
        self.calls.append('list')
        return list(self.ids)

    often = False       # it takes no more lists for now
    carried = None      # the list on it, or None for software that cannot carry one

    def get_list(self, unless=None):
        if self.carried is None:
            raise DeviceError(-32601, 'Unknown method')
        digest = hashlib.sha256(self.carried).digest() if self.carried else bytes(32)
        return digest, None if digest == unless else self.carried

    def put_list(self, raw, was):
        digest = self.get_list()[0]
        if was != digest:
            raise DeviceError(-32602, 'The list has changed')
        if self.often:
            raise DeviceError(TOO_OFTEN, 'Too many changes to the list for now')
        self.calls.append('put')
        self.carried = raw
        return self.get_list()[0]

    marks, old_marks = ['01' * 8], {}

    def key_set_info(self):
        return len(self.marks), len(self.marks) // 2 + 1, [], sorted(self.old_marks)

    def seed_marks(self):
        return self.marks, self.old_marks

    holder, false = None, False

    def expect(self, holder):
        self.holder = holder
        return self

    def prove(self, holder=None, timeout=10):
        self.calls.append('prove')
        if not (holder or self.holder).ids():
            raise HolderFileError('none')
        if self.false:
            raise NotOurDevice

    def auth_user(self, holder=None, asking=lambda: None):
        self.prove(holder)
        asking()
        self.calls.append('auth_user')
        self.state = 'READY'
        return True

    def add_holder(self, holder):
        self.calls.append('add')
        before = set(holder.ids())
        holder.save(bytes.fromhex(C), b's' * 32)
        if self.fail:
            raise self.fail
        (new,) = set(holder.ids()) - before     # as Device.add_holder finds it
        self.ids.append(new)
        return new

    def remove_holder(self, i):
        self.calls.append('remove')
        self.ids.remove(i)

    def get_everyday_branches(self, generation, wallet):
        self.calls.append(('everyday', generation))
        return [(b'c' * 32, b'k' * 32)]


class LookAlike(FakeDevice):
    """Cannot prove itself, so that the real Device sends it nothing else either (tests/test_holder.py)."""
    false = True
    list_holders = get_list = put_list = key_set_info = seed_marks = add_holder = remove_holder = get_everyday_branches = not_ours


class Files(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp, self.path = tmp.name, os.path.join(tmp.name, 'x.pairing')
        self.homes = [os.path.join(tmp.name, n) for n in 'ab']
        self.stores = [FileStore(h) for h in self.homes]
        StoreHolder(self.stores[0]).save(bytes.fromhex(A), b'a' * 32)

    def add(self, dev, name='Laptop'):
        return computers.add(dev, self.path, name, self.stores[0], computers.Book(self.homes[0]))

    def test_from_one_computer_to_another(self):
        book = computers.Book(self.homes[0])
        book.names, book.generation = {B: 'Desk'}, 3
        book.save()
        dev = FakeDevice([A, B])
        self.assertEqual(self.add(dev, '  My   laptop '), C)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, FILE)
        self.assertEqual(StoreHolder(self.stores[0]).ids(), [bytes.fromhex(A)])     # it keeps nothing of the other's
        self.assertTrue(computers.accept(self.path, self.stores[1], computers.Book(self.homes[1]), dev))
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(StoreHolder(self.stores[1]).get(bytes.fromhex(C)), b's' * 32)
        self.assertEqual((computers.Book(self.homes[1]).known, computers.Book(self.homes[1]).generation), (3, 0))
        names = [[c['name'] for c in computers.listed(dev.ids, s, computers.Book(h))]
                 for s, h in zip(self.stores, self.homes)]
        self.assertEqual(names, [['This computer', 'Desk', 'My laptop'], ['This computer', computers.FIRST, 'Desk']])

    def test_nothing_is_left_when_the_device_does_not_take_it(self):
        dev = FakeDevice([A])
        dev.fail = DeviceError(-1, 'no')
        with self.assertRaises(DeviceError):
            self.add(dev)
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(computers.Book(self.homes[0]).names, {})

    def test_never_over_another_file_and_asks_for_a_name_first(self):
        dev = FakeDevice([A])
        for name in ('', '   ', 'x' * 41, 'a\x07b'):
            with self.assertRaises(setup.SetupError):
                self.add(dev, name)
        with open(self.path, 'w') as f:
            f.write('mine')
        with self.assertRaisesRegex(setup.SetupError, 'already'):
            self.add(dev)
        with open(self.path) as f:
            self.assertEqual(f.read(), 'mine')
        self.assertEqual(dev.calls, [])

    def test_other_and_damaged_files_are_refused_and_kept(self):
        self.add(FakeDevice([A]))
        with open(self.path) as f:
            good = json.load(f)
        bad = [b'', b'[]', b'null', b'\xff\xfe', b'[' * 9000, b'{"kind": 1}' + b' ' * 20000]
        for k, v in (('kind', 'x'), ('id', 'zz'), ('id', '0a'), ('secret', '00' * 31), ('secret', None), ('names', []),
                     ('names', {'x': 'y'}), ('names', {A: 'a\nb'}), ('names', {A: 5}), ('generation', -1),
                     ('generation', True), ('generation', 1024)):
            bad.append(json.dumps(dict(good, **{k: v})).encode())
        bad += [json.dumps({k: v for k, v in good.items() if k != gone}).encode() for gone in good]
        for raw in bad:
            with open(self.path, 'wb') as f:
                f.write(raw)
            with self.assertRaisesRegex(setup.SetupError, 'not a pairing file'):
                computers.accept(self.path, self.stores[1], computers.Book(self.homes[1]), FakeDevice([A]))
            self.assertTrue(os.path.exists(self.path))
        self.assertEqual(StoreHolder(self.stores[1]).ids(), [])

    def test_a_made_up_file_changes_nothing_here(self):
        self.add(FakeDevice([A]))
        with open(self.path) as f:
            good = json.load(f)
        store, book = self.stores[0], computers.Book(self.homes[0])
        book.names, book.generation = {B: 'Desk'}, 3

        def accept(**change):
            with open(self.path, 'w') as f:
                json.dump(dict(good, **change), f)
            return computers.accept(self.path, store, book, FakeDevice([A]))
        with self.assertRaisesRegex(setup.SetupError, 'Nothing was changed'):       # another secret for a device it has
            accept(id=A, secret='11' * 32)
        self.assertEqual(StoreHolder(store).get(bytes.fromhex(A)), b'a' * 32)
        accept(names={B: 'Not the desk', C: 'New'}, generation=1023)
        self.assertEqual((book.names[B], book.names[C], book.generation), ('Desk', 'New', 3))

    def test_a_file_the_device_in_front_does_not_know(self):
        self.add(FakeDevice([A]))
        dev = LookAlike([A])
        with self.assertRaisesRegex(setup.SetupError, 'Do not enter a PIN'):
            computers.accept(self.path, self.stores[1], computers.Book(self.homes[1]), dev)
        self.assertTrue(os.path.exists(self.path))
        self.assertEqual(StoreHolder(self.stores[1]).ids(), [])

    def test_a_damaged_name_book_is_an_empty_one(self):
        os.makedirs(self.homes[1])
        for raw in ('', '{}', '[]', '{"names": {"x": "y"}, "generation": 0}'):
            with open(os.path.join(self.homes[1], computers.NAME), 'w') as f:
                f.write(raw)
            self.assertEqual(computers.Book(self.homes[1]).names, {})


@unittest.skipUnless(pty, 'no such ports to make up on Windows')
class PortLock(unittest.TestCase):
    def test_a_second_program_is_told(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        path = os.ttyname(slave)
        with Device.serial(path):
            start = time.monotonic()
            with self.assertRaises(DeviceBusy):
                Device.serial(path)
            self.assertGreater(time.monotonic() - start, 2)
        Device.serial(path).close()     # free again


@unittest.skipUnless(W.window, 'PySide6-Essentials is not installed')
class Page(W.Window):
    # the setup's own tests run in their own file
    test_every_definition_opens_above_its_word = test_the_question_mark = None
    test_a_whole_setup = test_pictures_in_the_dark = None

    def show(self, dev, ids=(A,)):
        self.dev = dev
        for i in ids:
            StoreHolder(FileStore(self.home)).save(bytes.fromhex(i), b'a' * 32)
        self.found = ['/dev/ttyACM0']
        self.open(open_device=lambda path: dev)
        self.key.show()
        self.settle()

    def settle(self, state=None, seconds=30):
        end = time.monotonic() + seconds
        W.wait(50)
        while self.key.busy or (state and self.key.state != state):
            self.assertLess(time.monotonic(), end, (self.key.state, self.key.phase, self.key.error))
            W.wait(20)
        W.wait(80)

    def url(self, path):
        return W.QUrl.fromLocalFile(path)

    def test_an_error_at_the_first_look(self):
        """It may have been only for a moment, so the way on is to look again"""
        dev = FakeDevice([A])
        self.show(dev)
        real = dev.list_holders
        dev.list_holders = mock.Mock(side_effect=DeviceError(-32603, 'busy just now'))
        self.found = []
        self.key._cable()
        self.settle('none')
        self.found = ['/dev/ttyACM0']
        self.key._cable()
        self.settle()
        self.assertEqual(self.key.state, 'stuck')
        dev.list_holders = real
        self.click('Look again')
        self.settle()
        self.assertNotIn(self.key.state, ('stuck', 'silent'))

    def test_nothing_is_sent_while_nobody_does_anything(self):
        self.show(FakeDevice([A]))
        self.assertEqual(self.key.state, 'unlocked')
        before = list(self.dev.calls)
        W.wait(2500)
        self.assertEqual(self.dev.calls, before)

    def test_states(self):
        self.show(FakeDevice([A], 'LOCKED'))
        self.assertEqual(self.key.state, 'locked')
        self.picture('key-locked')
        self.click('Unlock')
        self.settle('unlocked')
        self.click('Lock')
        self.settle('locked')
        self.assertEqual(self.key._note, '')
        self.dev.state = 'UNINIT'
        self.key.look()
        self.settle('blank')
        self.click('Set it up')
        self.assertFalse(self.key.shown)
        self.found = []
        self.key.show()
        self.assertEqual(self.key.state, 'none')
        self.picture('key-none')
        self.found = ['/dev/ttyACM0', '/dev/ttyACM1']
        self.until(lambda: self.key.state == 'choose')
        self.key.choose('/dev/ttyACM1')
        self.settle('blank')

    @unittest.skipUnless(sys.platform in PLACES, 'on Windows it would write to the registry of whoever runs this')
    def test_connecting_the_browser(self):
        you = os.path.join(self.home, 'you')
        env = {k: v for k, v in os.environ.items() if not k.startswith('XDG_')} | {'HOME': you}
        put_everyday(FileStore(self.home), 0, everyday_record(0, 0, [K.everyday_branch(bytes(64), 0, 0)]))
        with mock.patch.dict(os.environ, env, clear=True):
            self.show(FakeDevice([A]))
            self.click('Connect the browser')
            W.wait(80)
            self.assertIn('No browser', self.key.browsers.error)
            for d in PLACES[sys.platform][0]:
                os.makedirs(os.path.join(you, d))
            self.click('Connect the browser')
            W.wait(80)
            self.assertEqual((self.key.browsers.error, self.key.browsers.names), ('', ['Chromium', 'Brave', 'Firefox']))
            self.bring(self.shown('text', 'Show the folder')[0])
            self.picture('key-browser')
            self.bring(self.shown('text', 'How to add it')[0])
            self.click('How to add it')         # the one for passkeys
            W.wait(80)
            self.assertTrue(self.shown('text', install.PASSKEYS))
            self.assertEqual(self.key.browsers.passkeysFor, ['Chromium', 'Brave'])
            self.picture('key-passkeys')
            self.reachable()
            files = [os.path.join(you, d, 'org.avilalabs.allodial_key.json') for d in PLACES[sys.platform][1]]
            self.assertTrue(all(map(os.path.exists, files)))
            self.assertEqual(install.installed(self.home, 'files', self.home), self.key.browsers.names)
            self.assertEqual(install.installed(self.home, 'keyring', self.home), [])     # another program is wanted
            self.click('Disconnect')
            W.wait(80)
            self.assertFalse(self.key.browsers.names or any(map(os.path.exists, files)))
            self.assertTrue(self.shown('text', 'Connect the browser'))

    def test_asked_while_the_device_is_being_looked_at(self):
        dev = FakeDevice(['aa' * 16])
        self.show(dev)
        go, call, done = threading.Event(), dev.call, []
        dev.call = lambda *a, **kw: go.wait(10) and call(*a, **kw)
        self.key.look()
        self.assertEqual((self.key.busy, self.key.working), (True, False))
        self.key.ask('password', done.append)
        self.assertTrue(self.key.working)       # it waits its turn, and the page says so
        go.set()
        self.until(lambda: not self.key.working)
        self.assertEqual(done, [dev])

    def test_a_computer_that_is_not_connected(self):
        self.show(FakeDevice([A], 'LOCKED'), ids=())
        self.assertEqual(self.key.state, 'strange')
        self.picture('key-strange')
        self.key.unlock()
        self.settle('strange')
        self.assertNotIn('auth_user', self.dev.calls)       # nobody is asked for a PIN in vain

    def look_alike(self, state):
        """It is not believed, and nobody is asked for a PIN."""
        dev, said = LookAlike([A], state), []
        put_everyday(FileStore(self.home), 0, everyday_record(0, 0, [(bytes(32), bytes(32))]))
        self.show(dev)
        self.assertEqual(self.key.state, 'strange')
        self.assertIn('Do not enter a PIN', words.DEVICE['strange'][1])
        self.key.changed.connect(lambda: said.append(self.key.phase))
        for act in (self.key.unlock, self.key.sync, self.key.addEveryday, lambda: self.key.ask('site', lambda d: d.key_set_info())):
            act()
            self.settle('strange')
            self.assertIn('Do not enter a PIN', self.key.error)
        self.assertNotIn('unlock', said)
        self.assertEqual(set(map(str, dev.calls)) - {'prove', 'get_version_info'}, set())

    def test_a_look_alike_that_is_locked(self):
        self.look_alike('LOCKED')

    def test_a_look_alike_that_is_not(self):
        self.look_alike('READY')

    def test_errors_in_words(self):
        self.show(FakeDevice([A]))
        for error, said in ((DeviceError(-32000, 'x'), 'Stopped on the device'),
                            (DeviceError(-32002, 'x'), 'locked itself'), (DeviceError(-1, 'Wrong PIN'), 'Wrong PIN.'),
                            (TimeoutError(), 'unplugged'), (PermissionError(), 'dialout')):
            self.dev.fail = error
            self.key.add('Laptop', self.url(os.path.join(self.home, 'x.pairing')))
            self.settle()
            self.assertIn(said, self.key.error)

    def test_add_remove_and_the_everyday_key(self):
        self.show(FakeDevice([A, B]))
        self.click('Add a computer')
        W.wait(80)
        (field,) = self.shown('placeholderText')
        self.assertFalse(self.shown('text', 'Choose where')[0].isEnabled())
        field.setProperty('text', 'Laptop')
        self.assertTrue(self.shown('text', 'Choose where')[0].isEnabled())
        self.picture('key-adding')
        path = os.path.join(self.home, 'Laptop.pairing')
        self.key.look()         # the window is looked at again as the file dialog closes: the request must not be lost
        self.key.add('Laptop', self.url(path))
        self.until(lambda: self.key.note)
        self.settle()
        self.assertTrue(os.path.exists(path))
        self.assertEqual([c['name'] for c in self.key.computers],
                         ['This computer', 'A computer without a name here', 'Laptop'])
        self.assertFalse(self.shown('placeholderText'))
        self.picture('key-unlocked')
        self.key.remove(C)
        self.settle()
        self.assertEqual(len(self.key.computers), 2)
        self.assertIn('everyday key works until', self.key.note)
        self.assertFalse(self.key.everyday)
        self.key.addEveryday()
        self.settle()
        self.assertTrue(self.key.everyday)
        self.assertIn(('everyday', 0), self.dev.calls)

    @unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
    def test_two_computers_with_one_device(self):
        first = os.path.join(self.home, 'first')
        with connect() as dev:
            dev.call('debug_clean_reset')
            dev.debug_set_mnemonic(MNEMONIC)
            dev.auth_user(holder=StoreHolder(FileStore(first)))
            dev.call('logout')
        path = os.path.join(self.home, 'stick.pairing')
        self.found = ['/dev/ttyACM0']
        self.open(open_device=lambda p: connect())
        one = self.key
        one._home = first
        one.show()
        self.settle('locked', 30)
        one.unlock()
        self.settle('unlocked', 60)
        one.add('Laptop', self.url(path))
        self.settle(seconds=60)
        self.assertEqual(one.error, '')
        self.assertEqual([c['name'] for c in one.computers], ['This computer', 'Laptop'])
        one.addEveryday()
        self.settle(seconds=60)
        one.lock()
        self.settle('locked')

        second = os.path.join(self.home, 'second')
        self.key = two = W.window.Key(second, 'files', open_device=lambda p: connect(), ports=lambda: ['/dev/ttyACM0'])
        self.assertFalse(two.connected_before())
        two.show()
        self.settle('strange', 30)
        two.openPairing(self.url(path))
        self.settle('unlocked', 60)
        self.assertEqual((two.error, os.path.exists(path)), ('', False))
        self.assertEqual([c['name'] for c in two.computers], ['This computer', computers.FIRST])
        two.addEveryday()
        self.settle(seconds=60)
        self.assertEqual(get_everyday(FileStore(first), 0), get_everyday(FileStore(second), 0))
        two.remove(two.computers[1]['id'])      # the first is lost
        self.settle(seconds=60)
        self.assertEqual(len(two.computers), 1)
        two.lock()
        self.settle('locked')
        two.hide()

        self.key = one
        one.look()
        self.settle('strange')      # the device does not know it any more
        one.unlock()
        self.settle('strange', 60)
        with connect() as dev:
            dev.call('debug_clean_reset')

    def test_page_words(self):
        self.show(FakeDevice([A], 'LOCKED'))
        marked = {t.property('meaning') for t in self.shown('meaning')}
        self.assertEqual(marked, {m for _, m in words.pieces(words.DEVICE['locked'][1]) if m})


if __name__ == '__main__':
    unittest.main()
