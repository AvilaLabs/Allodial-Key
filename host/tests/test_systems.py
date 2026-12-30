"""What is done in another way on macOS and Windows.  What needs one of them runs there only; the rest runs anywhere,
with a kernel32 and a registry made up for it.

  python3 -m unittest tests.test_systems

With CI set, as GitHub sets it, also what leaves a trace while it runs, and so is not for a person's own computer: a new
keychain on macOS, and the browsers' keys in the Windows registry."""

import contextlib
import ctypes
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from authority import dpapi, keychain, sites, system, winserial, winuser
from authority import secret_store as S
from authority.app import another_user
from authority.browser import Server
from authority.device import Device, DeviceBusy
from browser import helper, install
from desktop import flash, setup
from tests.test_secret_store import EVERYDAY, HID, SECRET

WINDOWS = sys.platform == 'win32'
CI = bool(os.environ.get('CI'))


class Folder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name


class Files(Folder):
    def test_data_folder(self):
        with mock.patch.dict(os.environ, {'HOME': '/h', 'USERPROFILE': '/h', 'XDG_DATA_HOME': '', 'APPDATA': 'C:\\R'}):
            got = [system.data_folder(s).replace(os.sep, '/') for s in ('linux', 'darwin', 'win32')]
        self.assertEqual([g.replace('\\', '/') for g in got], [
            '/h/.local/share/allodial-key', '/h/Library/Application Support/allodial-key', 'C:/R/allodial-key'])
        with mock.patch.dict(os.environ, {'XDG_DATA_HOME': '/x'}):
            self.assertEqual(system.data_folder('linux').replace('\\', '/'), '/x/allodial-key')

    def test_the_lock_of_the_list(self):
        """Another program waits for as long as the list is held, and not much longer."""
        code = ('import sys, time; sys.path.insert(0, sys.argv[1])\nfrom authority import sites\n'
                'print("up", flush=True)\nwith sites.locked(sys.argv[2]): print("in", flush=True)')
        with sites.locked(self.tmp):
            p = subprocess.Popen([sys.executable, '-c', code, install.HOST, self.tmp], stdout=subprocess.PIPE,
                                 text=True)
            self.addCleanup(p.stdout.close)
            self.assertEqual(p.stdout.readline().strip(), 'up')
            time.sleep(0.5)
            self.assertIsNone(p.poll())
        self.assertEqual(p.stdout.readline().strip(), 'in')
        self.assertEqual(p.wait(10), 0)

    def test_a_file_somebody_is_reading_is_replaced(self):
        path = os.path.join(self.tmp, 'f')
        sites.write(path, b'one')
        with open(path, 'rb') as f:
            t = threading.Timer(0.3, f.close)
            t.start()
            sites.write(path, b'two')
            t.join()
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), b'two')

    def test_one_server_on_a_port(self):
        with Server(('127.0.0.1', 0), None) as first:
            for kind in (Server, type('Other', (Server,), {'allow_reuse_address': True, 'server_bind':
                                                           Server.__mro__[1].server_bind})):
                with self.assertRaises(OSError):
                    kind(first.server_address, None)


class Kernel:
    """kernel32 with one port, COM7: what was asked of it, and what comes in."""
    def __init__(self, error=0):
        self.calls, self.error, self.coming, self.gone, self.takes = [], error, [], False, 9999

    def CreateFileW(self, name, *a):
        self.calls.append(('open', name))
        return winserial.NO_HANDLE if self.error else 77

    def GetCommState(self, h, s):
        return 1

    def SetCommState(self, h, s):
        s = s._obj
        self.calls.append(('state', s.baud, s.flags, s.bits, s.parity, s.stop))
        return 1

    def SetCommTimeouts(self, h, t):
        self.calls.append(('timeouts', *t))
        return 1

    def EscapeCommFunction(self, h, what):
        self.calls.append(('line', what))
        return not self.gone

    def SetupComm(self, *a):
        return 1

    def PurgeComm(self, *a):
        return 1

    def ClearCommError(self, *a):
        return not self.gone

    def ReadFile(self, h, buf, size, n, _):
        data = self.coming.pop(0) if self.coming else b''
        ctypes.memmove(buf, data, len(data))
        n._obj.value = len(data)
        return 1

    def WriteFile(self, h, data, size, n, _):
        self.calls.append(('write', data[:self.takes]))
        n._obj.value = min(size, self.takes)
        return not self.gone

    def CloseHandle(self, h):
        self.calls.append(('close', h))
        return 1


class SerialOnWindows(unittest.TestCase):
    RTS_OFF, DTR_OFF, RTS_ON, DTR_ON = [('line', n) for n in (4, 6, 3, 5)]

    def port(self, k, **kw):
        for name, value in (('kernel32', lambda: k), ('last_error', lambda: k.error)):
            p = mock.patch.object(winserial, name, value)
            p.start()
            self.addCleanup(p.stop)
        return winserial.Port('COM7', **kw)

    def test_opening_never_holds_reset_alone(self):
        k = Kernel()
        p = self.port(k)
        self.assertEqual(k.calls, [('open', r'\\.\COM7'), self.RTS_OFF, self.DTR_OFF, ('state', 115200, 1, 8, 0, 0)])
        k.calls.clear()
        p.close()
        self.assertEqual(k.calls, [self.RTS_OFF, self.DTR_OFF, ('close', 77)])

    def test_restarting_the_chip(self):
        k = Kernel()
        p = self.port(k)
        k.calls.clear()
        for boot, reset in ((False, True), (True, False), (False, False)):
            p.lines(boot, reset)
        self.assertEqual(k.calls, [self.DTR_OFF, self.RTS_ON, self.DTR_OFF, self.RTS_OFF, self.DTR_ON,
                                   self.RTS_OFF, self.DTR_OFF])

    def test_reading_and_writing(self):
        k = Kernel()
        p = self.port(k)
        k.calls.clear()
        k.coming, k.takes = [b'ab', b'', b'c'], 3000
        self.assertEqual([p.read(t) for t in (0.5, 0.5, 0)], [b'ab', b'', b'c'])
        self.assertEqual([c[3] for c in k.calls], [500, 1])
        k.calls.clear()
        p.write(b'x' * 7000)
        self.assertEqual([len(c[1]) for c in k.calls], [3000, 3000, 1000])
        k.takes = 0
        with self.assertRaises(TimeoutError):
            p.write(b'x')

    def test_unplugged_is_not_a_matter_of_permission(self):
        k = Kernel()
        p = self.port(k)
        k.gone, k.error = True, 5
        for do in (lambda: p.read(0.1), lambda: p.write(b'x')):
            with self.assertRaises(OSError) as cm:
                do()
            self.assertNotIsInstance(cm.exception, PermissionError)
        p.close()
        self.assertEqual(k.calls[-1], ('close', 77))

    def test_in_use_and_not_there(self):
        for code in winserial.IN_USE:
            with self.assertRaises(DeviceBusy):
                self.port(Kernel(code), wait=0.1)
        with self.assertRaises(OSError):
            self.port(Kernel(2))

    def test_the_structure(self):
        self.assertEqual(ctypes.sizeof(winserial.Settings), 28)

    @unittest.skipUnless(WINDOWS, 'not Windows')
    def test_windows_itself(self):
        for open_it in (Device.serial, flash.Port):
            with self.assertRaisesRegex(OSError, r'Windows error 2\)'):
                open_it('COM231')


class SpeedOnMac(unittest.TestCase):
    @unittest.skipIf(WINDOWS, 'no termios')
    def test_a_speed_without_a_name(self):
        import termios
        asked, port = [], flash.Port.__new__(flash.Port)
        names = {n: getattr(termios, n) for n in ('B115200', 'CLOCAL', 'CREAD', 'HUPCL', 'TCSADRAIN')}
        port.fd, port._ioctl = 5, lambda *a: asked.append(a)
        port._t = types.SimpleNamespace(**names, tcgetattr=lambda fd: [0] * 7,
                                        tcsetattr=lambda fd, when, a: asked.append(a[4:6]))
        port.speed(115200)
        self.assertEqual(asked, [[termios.B115200] * 2])
        port.speed(460800)
        self.assertEqual(asked[1:], [[termios.B115200] * 2, (5, 0x80045402, struct.pack('I', 460800))])


class Registry(types.ModuleType):
    """winreg, over {path: {name: value}}."""
    HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, REG_SZ = 'M', 'U', 1

    def __init__(self, keys):
        super().__init__('winreg')
        self.keys = keys

    def OpenKey(self, root, path):
        if not any(k == path or k.startswith(path + '\\') for k in self.keys):
            raise FileNotFoundError(path)
        return contextlib.nullcontext(path)

    def EnumKey(self, path, i):
        below = dict.fromkeys(k[len(path) + 1:].split('\\')[0] for k in self.keys if k.startswith(path + '\\'))
        return self._nth(below, i)

    def EnumValue(self, path, i):
        return self._nth([(n, v, 1) for n, v in self.keys.get(path, {}).items()], i)

    @staticmethod
    def _nth(found, i):
        if i >= len(found):
            raise OSError(259, 'no more')
        return list(found)[i]

    def CreateKey(self, root, path):
        self.keys.setdefault(path, {})
        return contextlib.nullcontext(path)

    def SetValueEx(self, path, name, _, kind, value):
        self.keys[path][name] = value

    def DeleteKey(self, root, path):
        try:
            del self.keys[path]
        except KeyError:
            raise FileNotFoundError(path) from None


class Ports(Folder):
    def test_mac(self):
        for name in ('cu.usbserial-0001', 'tty.usbserial-0001', 'cu.Bluetooth-Incoming-Port', 'cu.usbmodem5301',
                     'cu.wchusbserial5301', 'cu.wchusbserial77', 'cu.SLAB_USBtoUART', 'cu.debug-console'):
            open(os.path.join(self.tmp, name), 'w').close()
        self.assertEqual([os.path.basename(p) for p in setup._mac_ports(self.tmp)],
                         ['cu.SLAB_USBtoUART', 'cu.usbserial-0001', 'cu.wchusbserial5301', 'cu.wchusbserial77'])

    def test_windows(self):
        usb = r'SYSTEM\CurrentControlSet\Enum\USB'
        fake = Registry({
            r'HARDWARE\DEVICEMAP\SERIALCOMM': {r'\Device\Serial0': 'COM1', r'\Device\USBSER000': 'COM12',
                                               r'\Device\Silabser0': 'COM3', r'\Device\USBSER001': 'COM5'},
            usb + r'\VID_1A86&PID_55D4\5&1\Device Parameters': {'Other': 'COM1', 'PortName': 'COM12'},
            usb + r'\VID_10C4&PID_EA60\0001\Device Parameters': {'PortName': 'COM3'},
            usb + r'\VID_10C4&PID_EA60\0002\Device Parameters': {'PortName': 'COM9'},       # unplugged
            usb + r'\VID_1A86&PID_7523\6&2': {},
            usb + r'\VID_2341&PID_0043\7&3\Device Parameters': {'PortName': 'COM5'},        # another chip
            usb + r'\ROOT_HUB30\4&1': {}})
        with mock.patch.dict(sys.modules, winreg=fake):
            self.assertEqual(setup._windows_ports(), ['COM3', 'COM12'])
        with mock.patch.dict(sys.modules, winreg=Registry({})):
            self.assertEqual(setup._windows_ports(), [])

    def test_this_system(self):
        self.assertIsInstance(setup.ports(), list)


class Store:
    """What every store does, for one in self.store."""
    def test_round_trip(self):
        s, big = self.store, os.urandom(6000)
        self.assertIsNone(s.get('holder', HID))
        self.assertEqual(s.names('holder'), [])
        s.put('holder', HID, SECRET)
        s.put('everyday', '0', EVERYDAY)
        s.put('everyday', '0', big)         # over the one before
        s.put('everyday', '0-3', b'{}')
        s.put('earlier', '0-1-0123456789ab', b'\0\xff')
        s.put('seed', '0', b'{"sealed"')
        s.put('given', HID, b'[]')
        s.put('issued', HID, b'[1]')
        for kind, name, data in (('holder', HID, SECRET), ('everyday', '0', big), ('everyday', '0-3', b'{}'),
                                 ('earlier', '0-1-0123456789ab', b'\0\xff'), ('seed', '0', b'{"sealed"'), ('given', HID, b'[]'),
                                 ('issued', HID, b'[1]')):
            self.assertEqual(s.get(kind, name), data)
        self.assertEqual([s.names(k) for k in S.KINDS], [['0', '0-3'], [HID], ['0-1-0123456789ab'], ['0'], [HID], [HID]])
        s.delete('seed', '0')
        self.assertIsNone(s.get('seed', '0'))
        s.delete('everyday', '0')
        s.delete('everyday', '0')           # deleting nothing is fine
        self.assertEqual((s.get('everyday', '0'), s.names('everyday')), (None, ['0-3']))
        for kind, name in (('other', '0'), ('holder', '../x'), ('earlier', '0-1'), ('given', '0'), ('issued', '0')):
            with self.assertRaises(S.SecretStoreError):
                s.get(kind, name)
        with self.assertRaises(S.SecretStoreError):
            s.names('other')

    def test_put_reads_back(self):
        with mock.patch.object(type(self.store), 'get', lambda *a: b'other'), self.assertRaisesRegex(
                S.SecretStoreError, 'read-back differs'):
            self.store.put('holder', HID, SECRET)

    def test_moved_from_files(self):
        files = S.FileStore(self.tmp)
        files.put('holder', HID, SECRET)
        files.put('everyday', '5', EVERYDAY)
        self.assertEqual(S.move_to_keyring(files, self.store, lambda m: None), 2)
        self.assertEqual((files.names('holder'), files.names('everyday')), ([], []))
        self.assertEqual((self.store.get('holder', HID), self.store.get('everyday', '5')), (SECRET, EVERYDAY))


class FilesOnWindows(Folder, Store):
    """With Windows' encryption there, and elsewhere with something in its place."""
    def setUp(self):
        super().setUp()
        self.store = dpapi.DpapiStore(self.tmp)
        if not WINDOWS:
            def crypt(what, data, label):
                head = b'sealed for ' + label.encode() + b':'
                if what == 'CryptProtectData':
                    return head + data[::-1]
                if not data.startswith(head):
                    raise S.SecretStoreError('refused')
                return data[len(head):][::-1]
            p = mock.patch.object(dpapi, 'crypt', crypt)
            p.start()
            self.addCleanup(p.stop)

    def test_what_is_on_the_disk(self):
        self.store.put('holder', HID, SECRET)
        (name,) = os.listdir(self.tmp)
        path = os.path.join(self.tmp, name)
        with open(path, 'rb') as f:
            raw = f.read()
        self.assertNotIn(SECRET, raw)
        other = 'ff' * 16
        with open(path.replace(HID, other), 'wb') as f:
            f.write(raw)
        for change in (None, b'x' + raw[1:], b''):
            if change is not None:
                with open(path.replace(HID, other), 'wb') as f:
                    f.write(change)
            with self.assertRaises(S.SecretStoreError):
                self.store.get('holder', other)


@unittest.skipUnless(sys.platform == 'darwin' and CI, 'macOS with CI set: it makes a keychain')
class KeychainOnMac(Folder, Store):
    def setUp(self):
        super().setUp()
        with keychain._Request() as r:
            sec = r.sec
        ref, password = ctypes.c_void_p(), b'test'
        sec.SecKeychainSetUserInteractionAllowed(0)         # an error, not a window that nobody answers
        sec.SecKeychainCreate.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_ubyte,
                                          ctypes.c_void_p, ctypes.c_void_p]
        sec.SecKeychainDelete.argtypes = [ctypes.c_void_p]
        path = os.path.join(os.path.realpath(self.tmp), 'test.keychain').encode()
        self.assertEqual(sec.SecKeychainCreate(path, len(password), password, 0, None, ctypes.byref(ref)), 0)
        self.addCleanup(sec.SecKeychainDelete, ref)
        self.store = keychain.KeychainStore(keychain=ref.value)

    def test_other_items_are_left_alone(self):
        other = keychain.KeychainStore('something-else', self.store.keychain)
        other.put('holder', HID, b'theirs')
        self.store.put('holder', HID, b'ours')
        self.store.delete('holder', HID)
        self.assertEqual((self.store.names('holder'), other.get('holder', HID)), ([], b'theirs'))


class Choice(Folder):
    def test_the_keyring_of_each_system(self):
        for name, kind in (('linux', S.KeyringStore), ('darwin', keychain.KeychainStore), ('win32', dpapi.DpapiStore)):
            with mock.patch.object(sys, 'platform', name), mock.patch.object(keychain.KeychainStore, '__init__',
                                                                             lambda self: None):
                self.assertIs(type(S.make_store('keyring', self.tmp)), kind)
                self.assertIs(type(S.make_store('files', self.tmp)), S.FileStore)


@unittest.skipUnless(WINDOWS, 'not Windows')
class Users(unittest.TestCase):
    def test_whose_connection(self):
        with socket.create_server(('127.0.0.1', 0)) as s, socket.create_connection(s.getsockname()) as c:
            here, port = c.getsockname(), s.getsockname()[1]
            self.assertEqual(winuser._program(here, s.getsockname()), os.getpid())
            self.assertTrue(winuser.user(os.getpid()).startswith(b'\1'))
            self.assertFalse(another_user(here, port))
            self.assertTrue(another_user(('127.0.0.1', 1), port))       # nobody's, as far as it can tell
            real = winuser.user
            for theirs, refused in ((b'', True), (b'\1other', True), (None, False)):
                with mock.patch.object(winuser, 'user', lambda p, got=[theirs]: got.pop() if got else real(p)):
                    self.assertEqual(another_user(here, port), refused)


@unittest.skipUnless(WINDOWS or os.path.exists('/proc/net/tcp6'), 'macOS cannot tell')
class ByWayOfIPv6(unittest.TestCase):
    def test_whose_connection(self):
        with socket.create_server(('127.0.0.1', 0)) as s, socket.socket(socket.AF_INET6) as c:
            c.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            c.connect(('::ffff:127.0.0.1', s.getsockname()[1]))
            conn, here = s.accept()
            port = s.getsockname()[1]
            self.assertFalse(another_user(here, port))
            self.assertTrue(another_user((here[0], here[1] ^ 1), port))
            if not WINDOWS:
                with mock.patch.object(os, 'getuid', lambda: 12345):
                    self.assertTrue(another_user(here, port))
            conn.close()


class BrowsersOnWindows(Folder):
    """The names have what a shell would take apart, and letters that are not English."""
    def setUp(self):
        super().setUp()
        self.folder = os.path.join(self.tmp, "Zoë & Çelik's 100% ^x")
        self.env = {'LOCALAPPDATA': os.path.join(self.tmp, 'Local'), 'APPDATA': os.path.join(self.tmp, 'Roaming')}
        for d in ('Local/BraveSoftware/Brave-Browser', 'Local/Microsoft/Edge', 'Roaming/Mozilla/Firefox'):
            os.makedirs(os.path.join(self.tmp, *d.split('/')))

    def test_install_talk_uninstall(self):
        reg = Registry({r'Software\Google\Chrome\NativeMessagingHosts\another': {'': 'x'}})
        with mock.patch.dict(sys.modules, winreg=reg), mock.patch.dict(os.environ, self.env):
            out = install.install(os.path.join(self.folder, 'home'), 'files', self.folder, 'win32')
            keys = {k: v[''] for k, v in reg.keys.items() if k.endswith(helper.NAME)}
            self.assertEqual(keys, {rf'Software\{k}\NativeMessagingHosts\{helper.NAME}': out[name] for k, name in (
                (r'Google\Chrome', 'Brave'), (r'Microsoft\Edge', 'Edge'), ('Mozilla', 'Firefox'))})
            with open(out['Edge']) as f, open(out['Firefox']) as g:
                edge, firefox = json.load(f), json.load(g)
            self.assertEqual((edge['allowed_origins'], firefox['allowed_extensions']),
                             ([f'chrome-extension://{i}/' for i in (helper.CHROMIUM_ID, helper.PASSKEYS_ID)], [helper.FIREFOX_ID]))
            self.assertEqual(edge['path'], firefox['path'])
            if WINDOWS:
                self.talk(edge['path'], out['Firefox'])
            else:
                with open(edge['path'], encoding='utf-8') as f:
                    self.assertIn("Zoë & Çelik's 100%% ^x", f.read())
            gone = install.uninstall(self.folder, 'win32')
            self.assertEqual(sorted(gone), sorted({edge['path'], *out.values()}))
            self.assertEqual(list(reg.keys), [r'Software\Google\Chrome\NativeMessagingHosts\another'])
            self.assertEqual(install.uninstall(self.folder, 'win32'), [])

    def talk(self, program, manifest):
        m = json.dumps({'ask': 'look', 'address': 'https://shop.example'}).encode()
        origin = f'chrome-extension://{helper.CHROMIUM_ID}/'
        for args, answers in (([origin, '--parent-window=0'], True), ([manifest, helper.FIREFOX_ID], True), ([], False),
                              ([origin + 'x'], False)):
            # as Chromium starts it, with cmd between them
            line = f'{os.environ["COMSPEC"]} /d /s /c "{subprocess.list2cmdline([program, *args])}"'
            for start in (line, [program, *args]):
                out = subprocess.run(start, input=struct.pack('=I', len(m)) + m, capture_output=True, timeout=30)
                self.assertEqual((bool(out.stdout), out.stderr), (answers, b''), (args, start))
                if answers:
                    self.assertEqual(struct.unpack('=I', out.stdout[:4])[0], len(out.stdout) - 4)
                    self.assertIn('everyday key is not on this computer', json.loads(out.stdout[4:])['text'])

    @unittest.skipUnless(WINDOWS and CI, "Windows with CI set: it writes the browsers' keys")
    def test_the_registry_itself(self):
        import winreg
        path = rf'Software\Mozilla\NativeMessagingHosts\{helper.NAME}'
        with mock.patch.dict(os.environ, self.env):
            out = install.install(self.folder, 'files', self.folder)
            self.assertEqual(winreg.QueryValue(winreg.HKEY_CURRENT_USER, path), out['Firefox'])
            install.uninstall(self.folder)
        with self.assertRaises(FileNotFoundError):
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, path)


if __name__ == '__main__':
    unittest.main()
