"""The browser extension's helper: which addresses belong to a site, what it answers, and the install command.  With a
device and a home folder made up for it.  tests/test_browser_real.py runs the extension itself."""

import io
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

from authority import keys as K
from authority.holder_store import NotOurDevice
from authority import passwords as W
from authority import protocol as P
from authority import sites as S
from authority.cli import Home
from authority.device import DeviceBusy, DeviceError
from authority.holder import DeviceHolder, SoftwareHolder
from authority.recognizer import Recognizer
from authority.secret_store import FileStore, everyday_record, get_everyday, put_everyday
from browser import address, helper, install, vault
from desktop import signing
from tests.test_device import MNEMONIC

SEED = K.bip39_seed(MNEMONIC)
BRANCH = K.everyday_branch(SEED, 0, 0)
CHROMIUM = f'chrome-extension://{helper.CHROMIUM_ID}/'


def everyday(site, number=0, generation=0, style=W.LONG):
    return W.write(W.everyday_key([K.everyday_branch(SEED, 0, generation)], site, number), style)


def device(site, number=0, style=W.LONG):
    return W.write(W.device_key([SEED], 0, site, number), style)


class FileDevice:
    """A device that is told what to do by files in a folder: LOCKED, busy, refuse, slow (until it is gone)."""
    def __init__(self, folder):
        self.folder, self.calls = folder, []
        self.locked = self._has('LOCKED')
        if self._has('busy'):
            raise DeviceBusy(0, 'another program is using the device')

    def _has(self, name):
        return os.path.exists(os.path.join(self.folder, name))

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def call(self, method, params=None, timeout=0):
        self.calls.append(method)
        return {'JADE_STATE': 'LOCKED' if self.locked else 'READY'}

    def expect(self, holder):
        return self

    def auth_user(self, holder=None, asking=lambda: None):
        if self._has('false'):
            raise NotOurDevice
        asking()
        self.calls.append('auth_user')
        self.locked = False
        return not self._has('wrong')

    def _approved(self):
        while self._has('slow'):
            time.sleep(0.02)
        if self.locked or self._has('refuse'):
            raise DeviceError(-32000, 'x')

    def get_everyday_branches(self, generation, wallet=0):
        self._approved()
        self.calls.append(('everyday', generation))
        return [K.everyday_branch(SEED, wallet, generation)]

    def seed_marks(self):
        return ['22' * 8], {1: '11' * 8}

    def get_password_key(self, site, number, wallet, old, seeds):
        self._approved()
        self.calls.append(('password', site, number, old))
        return W.device_key([SEED], wallet, site, number)


class Address(unittest.TestCase):
    def test_what_is_an_address(self):
        for text, host in (('https://shop.example', 'shop.example'), ('https://shop.example:8443', 'shop.example'),
                           ('https://shop.example.', 'shop.example'),
                           ('https://xn--bcher-kva.example', 'xn--bcher-kva.example'),
                           ('http://localhost:3000', 'localhost'), ('http://127.0.0.1:80', '127.0.0.1'),
                           ('https://192.168.1.1', '192.168.1.1')):
            self.assertEqual(address.host(text), host)
        for text in ('http://shop.example', 'http://localhost.evil.example', 'https://shop.example/',
                     'https://shop.example/login',
                     'https://shop.example@evil.example', 'https://shop.example:pw@evil.example',
                     'https://shop.example\n',
                     ' https://shop.example', 'https://shop.example..', 'https://.shop.example', 'https://',
                     'https://[::1]',
                     'https://bücher.example', 'https://SHOP.example', 'HTTPS://shop.example',
                     'https://shop.example:123456',
                     'https://shop.example\\@evil.example', 'https://shop.example#', 'file:///etc/passwd', 'null', '',
                     None, 5,
                     'https://' + 'a.' * 200 + 'example', 'https://shop.example\0', 'https://shop%2eexample',
                     'ftp://shop.example',
                     'view-source:https://shop.example', 'blob:https://shop.example', 'https://shоp.example'):
            with self.assertRaises(address.NoAddress, msg=repr(text)):
                address.host(text)

    def test_which_site_it_is(self):
        yes = (('github.com', 'github.com'), ('github.com', 'gist.github.com'), ('github.com', 'a.b.github.com'),
               ('github.com', 'www.github.com'), ('localhost', 'localhost'), ('192.168.1.1', '192.168.1.1'),
               ('tumblr.com', 'www.tumblr.com'), ('me.github.io', 'me.github.io'), ('shop.co.uk', 'www.shop.co.uk'),
               ('me.github.io', 'x.me.github.io'), ('linode.com', 'cloud.linode.com'),
               ('render.com', 'dashboard.render.com'))
        no = (('mail.example.com', 'example.com'), ('github.com', 'evilgithub.com'),
              ('github.com', 'github.com.evil.example'),
              ('github.com', 'github.co'), ('github.com', 'github-com.example'), ('com', 'github.com'),
              ('localhost', 'x.localhost'),
              ('1.1', '192.168.1.1'), ('168.1.1', '192.168.1.1'), ('github.io', 'evil.github.io'),
              ('co.uk', 'shop.co.uk'),
              ('neocities.org', 'evil.neocities.org'), ('tumblr.com', 'evil.tumblr.com'),
              ('tumblr.com', 'www.evil.tumblr.com'),
              ('shop.example', 'xn--shp-ted.example'), ('', 'github.com'), ('.com', 'github.com'),
              # what strangers have further down
              ('linode.com', 'li1-2.members.linode.com'), ('linode.com', 'x.y.nodebalancer.linode.com'),
              ('typeform.com', 'evil.pro.typeform.com'), ('azure.com', 'evil.eastus.cloudapp.azure.com'),
              ('render.com', 'evil.app.render.com'))
        for site, host in yes:
            self.assertTrue(address.covers(site, host), (site, host))
        for site, host in no:
            self.assertFalse(address.covers(site, host), (site, host))

    def test_the_browsers_list_of_shared_names(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'list.dat')
            with open(path, 'w') as f:
                f.write('// words\nhosted.example\n*.wide.example\n!mine.wide.example\n')
            address._rules.cache_clear()
            self.addCleanup(address._rules.cache_clear)
            with mock.patch.object(address, 'SHARED_FILE', path):
                self.assertEqual([address.shared(s) for s in ('hosted.example', 'a.wide.example', 'mine.wide.example',
                                                              'other.example',
                                                              'words')], [True, True, False, False, False])
        address._rules.cache_clear()
        self.assertGreater(len(address._rules()), 5000)

    def test_the_closest(self):
        sites = [{'site': s, 'n': n} for n, s in enumerate(('github.com', 'gist.github.com', 'github.com', 'com'))]
        self.assertEqual([e['n'] for e in address.closest(sites, 'x.gist.github.com')], [1])
        self.assertEqual([e['n'] for e in address.closest(sites, 'api.github.com')], [0, 2])
        self.assertEqual(address.closest(sites, 'shop.example'), [])


class Helper(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.found, self.devices = tmp.name, ['x'], []
        self.store = FileStore(self.home)
        put_everyday(self.store, 0, everyday_record(0, 0, [BRANCH]))
        self.sites = S.Sites()

    def save(self, generation=0):
        S.write(os.path.join(self.home, S.NAME), self.sites.seal([K.everyday_branch(SEED, 0, generation)], 0,
                                                                 generation))

    def flag(self, name):
        with open(os.path.join(self.home, name), 'w'):
            pass

    def open_device(self, port):
        self.devices.append(FileDevice(self.home))
        return self.devices[-1]

    def vault(self, say=lambda phase: None):
        return vault.Vault(self.home, 'files', say, lambda: list(self.found), self.open_device)

    def talk(self, *messages, raw=b''):
        """What comes back for these requests, by a line that closes after them."""
        source = io.BytesIO(b''.join(struct.pack('=I',
                                                 len(m)) + m for m in (json.dumps(d).encode() for d in messages)) + raw)
        sink = io.BytesIO()
        helper.serve(source, sink, self.vault)
        out, data = [], sink.getvalue()
        while data:
            n, = struct.unpack('=I', data[:4])
            out.append(json.loads(data[4:4 + n]))
            data = data[4 + n:]
        return out

    def ask(self, ask, host='shop.example', **fields):
        return self.talk({'ask': ask, 'address': f'https://{host}', **fields})[-1]

    def password(self, e, host='shop.example', which='now'):
        return self.ask('password', host, id=e, which=which)

    def test_look_and_password(self):
        a = self.sites.add('shop.example', 0, 'me')['id']
        b = self.sites.add('bank.example', 0, 'me')['id']
        self.save()
        self.assertEqual(self.ask('look', 'www.shop.example'), {'is': 'accounts', 'name': 'shop.example', 'accounts': [
            {'id': a, 'site': 'shop.example', 'login': 'me', 'kind': 'everyday', 'changing': False}]})
        self.assertEqual(self.password(a), {'is': 'password', 'password': everyday('shop.example')})
        self.assertEqual(self.ask('look', 'evil.example'), {'is': 'accounts', 'name': 'evil.example', 'accounts': []})
        for entry, host in ((b, 'shop.example'), (a, 'evil.example'), ('0' * 16, 'shop.example')):
            out = self.password(entry, host)
            self.assertEqual(out['is'], 'error')
            self.assertNotIn('bank', json.dumps(out))
        self.assertEqual(self.password(a, which='before')['is'], 'error')

    def test_changing(self):
        a = self.sites.add('shop.example', 0)['id']
        self.sites.change(a, 0, style=W.SYMBOL)
        self.save()
        self.assertTrue(self.ask('look')['accounts'][0]['changing'])
        self.assertEqual(self.password(a, which='before')['password'], everyday('shop.example'))
        self.assertEqual(self.password(a)['password'], everyday('shop.example', 1, style=W.SYMBOL))

    def test_device_only(self):
        a = self.sites.add('bank.example', 0, kind=S.DEVICE)['id']
        self.save()
        self.flag('LOCKED')
        out = self.talk({'ask': 'password', 'address': 'https://bank.example', 'id': a, 'which': 'now'})
        self.assertEqual(out, [{'is': 'device', 'phase': 'unlock'}, {'is': 'device', 'phase': 'password'},
                               {'is': 'password', 'password': device('bank.example')}])
        self.assertIn(('password', 'bank.example', 0, False), self.devices[-1].calls)
        for flag, said in (('wrong', 'did not unlock'), ('refuse', 'Stopped on the device'),
                           ('busy', 'Another program')):
            self.flag(flag)
            self.assertIn(said, self.password(a, 'bank.example')['text'])
            os.unlink(os.path.join(self.home, flag))
        self.flag('false')      # a look-alike: nobody is asked for a PIN
        out = self.talk({'ask': 'password', 'address': 'https://bank.example', 'id': a, 'which': 'now'})
        self.assertEqual([m['is'] for m in out], ['error'])
        self.assertIn('Do not enter a PIN', out[0]['text'])
        for found, said in (([], 'Plug it in'), (['a', 'b'], 'Leave only one')):
            self.found = found
            self.assertIn(said, self.password(a, 'bank.example')['text'])

    def test_after_the_everyday_key_was_replaced(self):
        a = self.sites.add('shop.example', 0)['id']
        self.save()
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        out = self.talk({'ask': 'look', 'address': 'https://shop.example'})
        self.assertEqual([m['is'] for m in out], ['device', 'accounts'])
        self.assertEqual(self.password(a)['password'], everyday('shop.example'))        # what the site still has
        self.assertEqual(len(self.devices), 1)      # asked once, and kept
        self.assertEqual(get_everyday(self.store, '0-0', 'earlier')['generation'], 0)
        self.assertIsNone(get_everyday(self.store, '0-0'))      # that name is the command line's
        self.assertEqual(S.Sites.head(S.read(self.home))['generation'], 0)      # looking writes nothing
        self.ask('add', 'new.example', login='', device=False)
        self.assertEqual(S.Sites.head(S.read(self.home))['generation'], 1)

    def test_keys_the_device_cannot_give(self):
        a, b = self.sites.add('shop.example', 0)['id'], self.sites.add('bank.example', 0, kind=S.DEVICE)['id']
        self.sites.seed_replaced(1)
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        self.save(1)
        self.assertIn('seed that has since been replaced', self.password(a)['text'])
        self.assertEqual(self.devices, [])
        self.assertEqual(self.password(b, 'bank.example')['password'], device('bank.example'))
        self.assertIn(('password', 'bank.example', 0, True), self.devices[-1].calls)       # from the old seed
        self.ask('add', 'new.example', login='', device=False)
        self.assertEqual(S.Sites.open(S.read(self.home), [K.everyday_branch(SEED, 0, 1)], 0, 1).replaced, {1: 1})
        self.save(2)            # sealed where the key is newer already
        self.assertIn('newer everyday key', self.ask('look')['text'])
        self.assertEqual((len(self.devices), self.store.names('earlier')), (1, []))

    def test_adding(self):
        out = self.ask('add', 'www.new.example', login=' me ', device=True)
        self.assertEqual([(e['site'], e['login'], e['kind']) for e in out['accounts']],
                         [('new.example', 'me', 'device')])
        self.assertIn('in the list already', self.ask('add', 'new.example', login='me', device=False)['text'])
        self.assertIn('too long', self.ask('add', 'a.' * 40 + 'example', login='', device=False)['text'])
        self.assertEqual(self.ask('look', 'a.' * 40 + 'example')['name'], '')
        self.assertIn('at most', self.ask('add', 'b.example', login='x' * 101, device=False)['text'])
        self.assertIn('https', self.talk({'ask': 'add', 'address': 'http://b.example', 'login': '',
                                          'device': False})[-1]['text'])

    def test_no_key_and_damage(self):
        with open(os.path.join(self.home, S.NAME), 'wb') as f:
            f.write(b'nonsense')
        self.assertIn('not a list of sites', self.ask('look')['text'])
        self.store.delete('everyday', '0')
        self.assertIn('Open Passwords in the app', self.ask('look')['text'])

    def link(self, context='shop.example', action='signin', app='http://127.0.0.1:47110/authorize', **more):
        q = {'context': context, 'challenge': '07' * P.CHALLENGE_LEN, 'action': action,
             'return': f'https://{context}/authority/v0/return/{action}', **more}
        return app + '?' + urllib.parse.urlencode(q)

    def account(self, context='shop.example'):
        """An account made before, which this computer knows."""
        holder, rec = SoftwareHolder([SEED]), Recognizer(context)
        self.assertTrue(rec.signup(holder.signup(rec.info(), context))['ok'])
        Home(self.home).save('protocol-0.json', {'chains': {}, 'recognizers': holder.known})
        return rec

    def test_signing_in_with_the_key(self):
        rec = self.account()
        out = self.ask('sign', link=self.link(challenge=rec.info()['challenge']))
        self.assertEqual((out['is'], out['url']), ('signed', 'https://shop.example/authority/v0/return/signin'))
        self.assertTrue(rec.signin(json.loads(out['body']))['ok'])
        self.assertEqual(self.devices, [])

    def test_sign_in_to_an_account_made_elsewhere(self):
        self.account()
        out = self.ask('sign', 'new.example', link=self.link('new.example'))
        self.assertEqual(sorted(json.loads(out['body'])), ['challenge', 'everyday', 'sig'])
        self.assertEqual(self.devices, [])

    def test_a_page_asks_for_itself_only(self):
        self.account()
        with mock.patch.object(signing, 'sign', side_effect=AssertionError):
            for host in 'evil.example', 'www.shop.example', 'shop.example:8443', 'shop.example.':
                self.assertIn('another site', self.ask('sign', host, link=self.link())['text'], host)
            for link in (self.link(app='https://127.0.0.1:47110/authorize'), self.link(app='http://evil.example/authorize'),
                         self.link(app='http://127.0.0.1:47110/approve'), self.link(action='replace'), 'x', 'http://[',
                         self.link() + '&context=evil.example', self.link(challenge='07'),
                         self.link(**{'return': 'https://shop.example/x'}), self.link(action='contact', address='a b'),
                         self.link(**{'return': 'https://evil.example/authority/v0/return/signin'})):
                self.assertIn('not understood', self.ask('sign', link=link)['text'], link)
            self.assertIn('https', self.talk({'ask': 'sign', 'address': 'http://shop.example', 'link': self.link()})[0]['text'])

    def test_what_needs_the_device(self):
        self.account()
        other = {'chains': {}, 'recognizers': {'other.example': {'generation': 0}}}

        def refused(dev, *a, **kw):
            raise DeviceError(-32000, 'x')
        for host, action, more in (('shop.example', 'signup', {}), ('shop.example', 'contact', {'address': 'me@mail.example', 'sequence': '1'})):
            self.found = []
            link = self.link(host, action, **more)
            self.assertIn('Plug it in', self.ask('sign', host, link=link)['text'])
            self.found = ['x']
            with mock.patch.object(FileDevice, 'key_set_info', lambda dev: (1, 1, 1, [1]), create=True), \
                    mock.patch.object(FileDevice, 'get_owner_keys', refused, create=True), \
                    mock.patch.object(FileDevice, 'contact', refused, create=True), \
                    mock.patch.object(DeviceHolder, 'signup', lambda holder, *a: refused(holder.device)):
                out = self.talk({'ask': 'sign', 'address': f'https://{host}', 'link': link})
            self.assertEqual(out[0], {'is': 'device', 'phase': 'site'})
            self.assertEqual(out[1], {'is': 'error', 'text': 'Stopped on the device.'})

        def signup(holder, info, context):
            Home(self.home).save('protocol-0.json', other)      # as the app does meanwhile
            holder.known[context] = {'generation': 0}
            return {}
        with mock.patch.object(DeviceHolder, 'signup', signup):
            self.assertEqual(self.ask('sign', link=self.link(action='signup'))['body'], '{}')
        self.assertEqual(Home(self.home).load('protocol-0.json')['recognizers'], other['recognizers'] | {
            'shop.example': {'generation': 0, 'url': 'https://shop.example'}})

    def test_anything_else_ends_it(self):
        good = {'ask': 'look', 'address': 'https://shop.example'}
        for bad in ({}, [], 'look', 5, None, {'ask': 'list', 'address': 'x'}, {'ask': 'look'}, {**good, 'more': 1},
                    {**good, 'address': 5},
                    {'ask': ['look'], 'address': 'x'}, {**good, 'ask': 'password', 'id': 'x', 'which': 'both'},
                    {**good, 'ask': 'add', 'login': '', 'device': 1}, {**good, 'address': 'x' * helper.REQUEST_MAX}):
            self.assertEqual(self.talk(bad, good), [], bad)
        for raw in (struct.pack('=I', 0), struct.pack('=I', 1 << 31) + b'{}', b'\x05\0', struct.pack('=I', 9) + b'{',
                    struct.pack('=I', 3) + b'\xff{}',
                    struct.pack('=I', 2000) + b'[' * 2000):
            self.assertEqual([m['is'] for m in self.talk(good, raw=raw)], ['accounts'])

    def test_an_error_nobody_thought_of_gives_nothing_away(self):
        with mock.patch.object(vault.Vault, 'accounts', side_effect=RuntimeError('a secret')):
            self.assertEqual(self.ask('look'), {'is': 'error',
                                                'text': 'Something went wrong in the helper: RuntimeError.'})

    def test_two_programs_change_the_list(self):
        """Without the lock some of these would be written over."""
        def add(n):
            for i in range(8):
                self.vault().add(f's{i}.p{n}.example', '', False)
        threads = [threading.Thread(target=add, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(S.Sites.open(S.read(self.home), [BRANCH], 0, 0).shown()), 32)


MAC = 'Library/Application Support/'
PLACES = {      # by system: what shows that a browser is used, and the file for each
    'linux': (('.config/chromium', '.config/BraveSoftware/Brave-Browser', 'snap/firefox'),
              ('.config/chromium/NativeMessagingHosts', '.config/BraveSoftware/Brave-Browser/NativeMessagingHosts',
               '.mozilla/native-messaging-hosts')),
    'darwin': ((MAC + 'Chromium', MAC + 'BraveSoftware/Brave-Browser', MAC + 'Firefox'),
               (MAC + 'Chromium/NativeMessagingHosts', MAC + 'BraveSoftware/Brave-Browser/NativeMessagingHosts',
                MAC + 'Mozilla/NativeMessagingHosts')),
}


class Program(unittest.TestCase):
    """The program itself, as a browser starts it, after the install command."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('XDG_')} | {'HOME': self.tmp}

    def command(self, *args):
        return subprocess.run([sys.executable, '-m', 'browser', *args], cwd=install.HOST, env=self.env,
                              capture_output=True, text=True)

    @unittest.skipUnless(sys.platform in PLACES, 'Windows is in tests/test_systems.py')
    def test_install_talk_uninstall(self):
        self.assertIn('No browser', self.command('install').stderr)
        signs, folders = PLACES[sys.platform]
        for d in signs:
            os.makedirs(os.path.join(self.tmp, d))
        home = os.path.join(self.tmp, "a home's")
        out = self.command('install', '--store', 'files', '--home', home)
        self.assertEqual((out.returncode, out.stderr), (0, ''))
        files = re.findall(r'^\w+: (/.*)$', out.stdout, re.M)
        self.assertEqual([os.path.relpath(f, self.tmp) for f in files],
                         [f'{d}/org.avilalabs.allodial_key.json' for d in folders])
        with open(files[0]) as f, open(files[2]) as g:
            chromium, firefox = json.load(f), json.load(g)
        self.assertEqual((chromium['allowed_origins'], firefox['allowed_extensions']),
                         ([CHROMIUM], [helper.FIREFOX_ID]))
        program = chromium['path']
        self.assertEqual(stat.S_IMODE(os.stat(program).st_mode), 0o700)
        put_everyday(FileStore(home), 0, everyday_record(0, 0, [BRANCH]))
        m = json.dumps({'ask': 'add', 'address': 'https://shop.example', 'login': '', 'device': False}).encode()
        for args, answers in (([CHROMIUM], True), ([files[2], helper.FIREFOX_ID], True), ([], False),
                              (['chrome-extension://' + 'a' * 32 + '/'], False),
                              ([files[2], 'other@example'], False), ([CHROMIUM + 'x'], False)):
            out = subprocess.run([program, *args], input=struct.pack('=I', len(m)) + m, env=self.env, cwd='/',
                                 capture_output=True, timeout=20)
            self.assertEqual((bool(out.stdout), out.stderr, out.returncode), (answers, b'', 0), args)
            if answers and args == [CHROMIUM]:
                self.assertEqual(json.loads(out.stdout[4:])['accounts'][0]['site'], 'shop.example')
        self.assertIn(program, self.command('uninstall').stdout)
        self.assertFalse([f for f in [*files, program] if os.path.exists(f)])
        self.assertTrue(os.path.exists(os.path.join(home, S.NAME)))
        self.assertIn('nothing to remove', self.command('uninstall').stdout)

    @unittest.skipUnless(sys.platform == 'linux', 'Tor Browser is found on Linux only')
    def test_tor_browser(self):
        def tor(where):
            d = os.path.join(self.tmp, where)
            os.makedirs(os.path.join(d, install.TOR_INSIDE))
            return d
        far = tor('far off/tor-browser')
        self.assertIn('No browser', self.command('install').stderr)
        self.assertIn('not a folder of Tor Browser', self.command('install', '--tor-browser', self.tmp).stderr)
        inside = 'Browser/TorBrowser/Data/Browser/.mozilla/native-messaging-hosts/org.avilalabs.allodial_key.json'
        out = self.command('install', '--store', 'files', '--tor-browser', far).stdout
        self.assertIn(f'Tor Browser: {far}/{inside}\n', out)
        self.assertIn('advises against', out)
        with open(os.path.join(far, inside)) as f:
            self.assertEqual(json.load(f)['allowed_extensions'], [helper.FIREFOX_ID])
        self.assertIn(far, self.command('uninstall', '--tor-browser', far).stdout)
        self.assertFalse(os.path.exists(os.path.join(far, inside)))
        near, entry = tor('tor-browser'), os.path.join(self.tmp, '.local/share/applications')
        os.makedirs(entry)
        with open(os.path.join(entry, 'start-tor-browser.desktop'), 'w') as f:
            f.write(f'[Desktop Entry]\nExec=sh -c \'"{far}/Browser/start-tor-browser" --detach\'\n')
        out = self.command('install', '--store', 'files').stdout
        self.assertIn(f'Tor Browser: {near}/{inside}\nTor Browser 2: {far}/{inside}\n', out)
        self.command('uninstall')
        self.assertFalse([d for d in (near, far) if os.path.exists(os.path.join(d, inside))])

    def test_the_line_closes_while_the_device_is_asked(self):
        home = os.path.join(self.tmp, 'home')
        put_everyday(FileStore(home), 0, everyday_record(0, 0, [BRANCH]))
        sites = S.Sites()
        e = sites.add('bank.example', 0, kind=S.DEVICE)['id']
        S.write(os.path.join(home, S.NAME), sites.seal([BRANCH], 0, 0))
        with open(os.path.join(home, 'slow'), 'w'):
            pass
        code = ('import sys; sys.path.insert(0, sys.argv[1]); from browser import helper; '
                'from tests.test_browser import FileDevice; helper.main(sys.argv[3:], sys.argv[2], "files", '
                'ports=lambda: ["x"], open_device=lambda p: FileDevice(sys.argv[2]))')
        p = subprocess.Popen([sys.executable, '-c', code, install.HOST, home, CHROMIUM], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE)
        m = json.dumps({'ask': 'password', 'address': 'https://bank.example', 'id': e, 'which': 'now'}).encode()
        p.stdin.write(struct.pack('=I', len(m)) + m)
        p.stdin.flush()
        self.assertIn(b'"phase": "password"', p.stdout.read(4 + 37))
        p.stdin.close()
        self.assertEqual(p.wait(10), 0)
        p.stdout.close()

    def test_the_manifest(self):
        import base64
        import hashlib
        with open(os.path.join(install.EXTENSION, 'manifest.json')) as f:
            m = json.load(f)
        digest = hashlib.sha256(base64.b64decode(m['key'])).hexdigest()[:32]
        self.assertEqual(''.join(chr(97 + int(c, 16)) for c in digest), helper.CHROMIUM_ID)
        self.assertEqual(m['browser_specific_settings']['gecko']['id'], helper.FIREFOX_ID)
        self.assertEqual(m['permissions'], ['activeTab', 'scripting', 'nativeMessaging'])
        self.assertFalse({'host_permissions', 'optional_permissions', 'optional_host_permissions', 'content_scripts',
                          'background',
                          'web_accessible_resources', 'externally_connectable'} & set(m))

    def test_other_systems(self):
        with self.assertRaises(install.InstallError):
            install.install(self.tmp, 'files', self.tmp, 'freebsd15')
        for table in install.BROWSERS.values():
            self.assertLessEqual({'Chrome', 'Chromium', 'Brave', 'Firefox'}, set(table))


if __name__ == '__main__':
    unittest.main()
