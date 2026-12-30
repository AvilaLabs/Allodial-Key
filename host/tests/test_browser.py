"""The browser extension's helper: which addresses belong to a site, what it answers, and the install command.  With a
device and a home folder made up for it.  tests/test_browser_real.py runs the extension itself."""

import hashlib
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
from authority import passkeys as PK
from authority import passwords as W
from authority import protocol as P
from authority import sites as S
from authority.cli import Home
from authority.device import DeviceBusy, DeviceError
from authority.holder import DeviceHolder, SoftwareHolder
from authority.recognizer import Recognizer
from authority.secret_store import FileStore, everyday_record, get_everyday, put_everyday
from browser import address, helper, install, vault
from desktop import asking, hot, replace, setup, signing
from tests import p256
from tests.listed import now, seen
from tests.test_device import MNEMONIC
from tests import test_examples as E
from tests.test_examples import LEGAL

SEED = K.bip39_seed(MNEMONIC)
OLD = K.bip39_seed(LEGAL)       # which the device had before
BRANCH = K.everyday_branch(SEED, 0, 0)
WORDS = 'four rather plain words'        # the password of a seed on this computer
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
        return now().marks, {1: hot.mark_of(OLD)}

    def get_password_key(self, site, number, wallet, old, seeds):
        self._approved()
        self.calls.append(('password', site, number, old))
        return W.device_key([OLD if old else SEED], wallet, site, number)

    def get_list(self, unless=None):
        if self._has('nolist'):
            raise DeviceError(S.UNKNOWN_METHOD, 'x')
        raw = b''
        if self._has('carried'):
            with open(os.path.join(self.folder, 'carried'), 'rb') as f:
                raw = f.read()
        digest = hashlib.sha256(raw).digest() if raw else bytes(32)
        return digest, None if digest == unless else raw

    def put_list(self, raw, was):
        with open(os.path.join(self.folder, 'carried'), 'wb') as f:
            f.write(raw)
        return hashlib.sha256(raw).digest()

    def new_passkey(self, site, exclude=(), wallet=0):
        b = PK.secret([SEED], wallet, site)
        for i in exclude:
            if PK.id_of(b, i[:PK.SALT]) == i:
                return i, None
        self._approved()
        self.calls.append(('make', site))
        passkey_id = PK.id_of(b, os.urandom(PK.SALT))
        return passkey_id, p256.public(PK.key_of(b, passkey_id))

    def use_passkey(self, site, ids, client_hash, wallet=0):
        b = PK.secret([SEED], wallet, site)
        ours = [i for i in ids if PK.id_of(b, i[:PK.SALT]) == i]
        if not ours:
            raise DeviceError(-32602, 'No passkey of this device')
        self._approved()
        self.calls.append(('use', site))
        data = hashlib.sha256(site.encode()).digest() + bytes([PK.FLAGS]) + bytes(4)
        return ours[0], data, p256.sign(PK.key_of(b, ours[0]), hashlib.sha256(data + client_hash).digest())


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


class Talking(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.found, self.devices = tmp.name, ['x'], []
        self.store = FileStore(self.home)
        put_everyday(self.store, 0, everyday_record(0, 0, [BRANCH]))
        seen(self.home)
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

    def talk(self, *messages, raw=b'', asks=helper.FIELDS):
        """What comes back for these requests, by a line that closes after them."""
        source = io.BytesIO(b''.join(struct.pack('=I',
                                                 len(m)) + m for m in (json.dumps(d).encode() for d in messages)) + raw)
        sink = io.BytesIO()
        helper.serve(source, sink, self.vault, asks)
        out, data = [], sink.getvalue()
        while data:
            n, = struct.unpack('=I', data[:4])
            out.append(json.loads(data[4:4 + n]))
            data = data[4 + n:]
        return out


class Helper(Talking):
    def ask(self, ask, host='shop.example', **fields):
        return self.talk({'ask': ask, 'address': f'https://{host}', **fields})[-1]

    def password(self, e, host='shop.example', which='now'):
        return self.ask('password', host, id=e, which=which)

    def test_look_and_password(self):
        a = self.sites.add('shop.example', now(), 'me')['id']
        b = self.sites.add('bank.example', now(), 'me')['id']
        self.save()
        self.assertEqual(self.ask('look', 'www.shop.example'), {'is': 'accounts', 'name': 'shop.example', 'accounts': [
            {'id': a, 'site': 'shop.example', 'login': 'me', 'signs_in': 'me', 'kind': 'everyday', 'changing': False}]})
        self.assertEqual(self.password(a), {'is': 'password', 'password': everyday('shop.example')})
        self.assertEqual(self.ask('look', 'evil.example'), {'is': 'accounts', 'name': 'evil.example', 'accounts': []})
        for entry, host in ((b, 'shop.example'), (a, 'evil.example'), ('0' * 16, 'shop.example')):
            out = self.password(entry, host)
            self.assertEqual(out['is'], 'error')
            self.assertNotIn('bank', json.dumps(out))
        self.assertEqual(self.password(a, which='before')['is'], 'error')

    def test_changing(self):
        a = self.sites.add('shop.example', now())['id']
        self.sites.change(a, now(), style=W.SYMBOL)
        self.save()
        self.assertTrue(self.ask('look')['accounts'][0]['changing'])
        self.assertEqual(self.password(a, which='before')['password'], everyday('shop.example'))
        self.assertEqual(self.password(a)['password'], everyday('shop.example', 1, style=W.SYMBOL))

    def test_device_only(self):
        a = self.sites.add('bank.example', now(), kind=S.DEVICE)['id']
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

    def test_a_device_with_other_seeds_makes_nothing(self):
        a = self.sites.add('bank.example', now(), kind=S.DEVICE)['id']
        self.save()
        for seen, says in ((['33' * 8], 'another seed'), (now(0, OLD).marks, 'have changed'), (now().marks, None)):
            with open(os.path.join(self.home, 'computers.json'), 'w') as f:
                json.dump({'names': {}, 'generation': 0, 'seeds': seen}, f)
            out = self.password(a, 'bank.example')
            self.assertEqual(out['is'], 'error' if says else 'password')
            self.assertIn(says or '', out.get('text', ''))

    def test_after_the_everyday_key_was_replaced(self):
        a = self.sites.add('shop.example', now())['id']
        self.save()
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        out = self.talk({'ask': 'look', 'address': 'https://shop.example'})
        self.assertEqual([m['is'] for m in out], ['device', 'accounts'])
        self.assertEqual(self.password(a)['password'], everyday('shop.example'))        # what the site still has
        self.assertEqual(len(self.devices), 1)      # asked once, and kept
        self.assertEqual(self.store.names('earlier'), ['0-0-' + W.key_id([BRANCH])])
        self.assertIsNone(get_everyday(self.store, '0-0'))      # that name is the command line's
        self.assertEqual(S.Sites.head(S.read(self.home))['generation'], 0)      # looking writes nothing
        self.ask('add', 'new.example', login='', device=False)
        self.assertEqual(S.Sites.head(S.read(self.home))['generation'], 1)

    def test_keys_the_device_cannot_give(self):
        before = now(0, OLD)
        a, b = self.sites.add('shop.example', before)['id'], self.sites.add('bank.example', before, kind=S.DEVICE)['id']
        c = self.sites.add('news.example', now(0, SEED, OLD), kind=S.DEVICE)['id']
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        self.save(1)
        self.assertIn('seed that has since been replaced', self.password(a)['text'])
        self.assertIn('does not have', self.password(c, 'news.example')['text'])
        self.assertFalse([1 for d in self.devices for x in d.calls if x[0] == 'password'])     # never one that is wrong
        self.assertEqual(self.password(b, 'bank.example')['password'], W.write(W.device_key([OLD], 0, 'bank.example', 0)))
        self.assertIn(('password', 'bank.example', 0, True), self.devices[-1].calls)       # from the old seed
        self.ask('add', 'new.example', login='', device=False)
        asked = len(self.devices)
        self.save(2)            # sealed where the key is newer already
        self.assertIn('newer everyday key', self.ask('look')['text'])
        self.assertEqual((len(self.devices), self.store.names('earlier')), (asked, []))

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
        Home(self.home).save('protocol-0.json', {'recognizers': holder.known})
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
        self.assertEqual(sorted(json.loads(out['body'])), ['challenge', 'everyday', 'hash_sig', 'sig'])
        self.assertEqual(self.devices, [])

    def test_a_page_asks_for_itself_only(self):
        self.account()
        with mock.patch.object(signing, 'sign', side_effect=AssertionError):
            for host in 'evil.example', 'www.shop.example', 'shop.example:8443', 'shop.example.':
                self.assertIn('another site', self.ask('sign', host, link=self.link())['text'], host)
            for link in (self.link(app='https://127.0.0.1:47110/authorize'), self.link(app='http://evil.example/authorize'),
                         self.link(app='http://127.0.0.1:47110/approve'), self.link(action='replace'), self.link(action='key', to='02' + '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'), 'x', 'http://[',
                         self.link() + '&context=evil.example', self.link(challenge='07'),
                         self.link(**{'return': 'https://shop.example/x'}), self.link(action='contact', address='a b'),
                         self.link(**{'return': 'https://evil.example/authority/v0/return/signin'})):
                self.assertIn('not understood', self.ask('sign', link=link)['text'], link)
            self.assertIn('https', self.talk({'ask': 'sign', 'address': 'http://shop.example', 'link': self.link()})[0]['text'])

    def test_what_needs_the_device(self):
        self.account()
        other = {'recognizers': {'other.example': {'generation': 0}}}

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


class Site:
    """A site that takes passkeys, as strict as the standard."""
    def __init__(self, origin='https://shop.example', name='shop.example'):
        self.origin, self.name, self.keys = origin, name, {}

    def challenge(self):
        self.asked = PK.b64(os.urandom(32))
        return self.asked

    def client(self, answer, kind, crossed=False):
        raw = PK.unb64(answer['response']['clientDataJSON'])
        assert json.loads(raw) == {'type': kind, 'challenge': self.asked, 'origin': self.origin, 'crossOrigin': crossed}
        return raw

    def made(self, answer, **kw):
        self.client(answer, PK.CREATE, **kw)
        data = PK.unb64(answer['response']['authenticatorData'])
        assert PK.unb64(answer['response']['attestationObject']) == \
            b'\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58' + bytes([len(data)]) + data
        assert data[:32] == hashlib.sha256(self.name.encode()).digest() and data[32] == 0x5d and data[53:55] == b'\0\x20'
        passkey_id, key = data[55:87], data[97:129] + data[132:]
        assert PK.unb64(answer['id']) == PK.unb64(answer['rawId']) == passkey_id
        assert PK.unb64(answer['response']['publicKey'])[-64:] == key
        self.keys[answer['id']] = key

    def signs_in(self, answer, **kw):
        raw, data = self.client(answer, PK.GET, **kw), PK.unb64(answer['response']['authenticatorData'])
        assert data == hashlib.sha256(self.name.encode()).digest() + b'\x1d\0\0\0\0'
        assert p256.verify(self.keys[answer['id']], hashlib.sha256(data + hashlib.sha256(raw).digest()).digest(),
                           PK.unb64(answer['response']['signature']))
        return PK.unb64(answer['response'].get('userHandle', ''))


class Passkeys(Talking):
    def talk(self, *messages, raw=b'', asks=helper.PASSKEY_FIELDS):
        return super().talk(*messages, raw=raw, asks=asks)

    def make(self, site, user=b'\x01\xff', login='me', address=None, **more):
        return self.talk({'ask': 'make', 'address': address or site.origin, 'site': site.name, 'challenge': site.challenge(),
                          'crossed': False, 'user': PK.b64(user), 'login': login, 'exclude': [], 'usb': False, 'props': False,
                          **more})

    def use(self, site, ids=(), address=None, sure=False, crossed=False, check=False):
        return self.talk({'ask': 'use', 'address': address or site.origin, 'site': site.name, 'challenge': site.challenge(),
                          'crossed': crossed, 'ids': list(ids), 'sure': sure, 'check': check})

    def list(self):
        return S.Sites.open(S.read(self.home), [BRANCH], 0, 0)

    def test_one_is_made_and_signs_in(self):
        site = Site()
        self.flag('LOCKED')
        out = self.make(site, login='  me\u202e\ud800\n@mail.example ' + 'x' * 200)
        self.assertEqual(out[:2], [{'is': 'device', 'phase': 'unlock'}, {'is': 'device', 'phase': 'make'}])
        site.made(out[2]['passkey'])
        self.assertEqual((out[2]['passkey']['clientExtensionResults'], out[2]['passkey']['response']['transports']), ({}, ['internal']))
        (e,) = self.list().shown_passkeys()
        self.assertEqual((e['site'], e['user'], len(e['login']), e['generation'], e['seeds']), ('shop.example', '01ff', 100, 0, 1))
        self.assertTrue(e['login'].startswith('me @mail.example x'))
        with open(os.path.join(self.home, 'carried'), 'rb') as f:       # and the device has it too
            self.assertEqual(S.Sites.carried(f.read(), [BRANCH]).passkeys, self.list().passkeys)
        for ids in ([], [out[2]['passkey']['id']], ['AA', PK.b64(bytes(32)), out[2]['passkey']['id']]):
            got = self.use(site, ids)
            self.assertEqual(got[0], {'is': 'device', 'phase': 'unlock'})
            self.assertEqual(site.signs_in(got[-1]['passkey']), b'\x01\xff')
        got = self.use(site, crossed=True)[-1]
        self.assertEqual(site.signs_in(got['passkey'], crossed=True), b'\x01\xff')

    def test_one_made_without_the_device(self):
        site, sites = Site(), self.list() if S.read(self.home) else S.Sites()
        b = PK.everyday_secret([BRANCH], site.name)
        passkey_id = PK.id_of(b, bytes(16), PK.EVERYDAY)
        sites.add_passkey(passkey_id, site.name, b'\x07', 'me', S.Now(0, [BRANCH], []), S.EVERYDAY)
        S.write(os.path.join(self.home, S.NAME), sites.seal([BRANCH], 0, 0))
        key = p256.public(PK.key_of(b, passkey_id, PK.EVERYDAY))
        self.assertRaises(ValueError, PK.key_of, b, passkey_id)
        text, n = PK.b64(passkey_id), len(self.devices)
        ask = [{'is': 'which', 'accounts': [{'id': text, 'login': 'me', 'weak': True}]}]
        self.assertEqual(self.use(site), ask)               # never by itself
        self.assertEqual(self.use(site, [text]), ask)
        self.assertEqual([m['is'] for m in self.use(site, [text], sure=True, check=True)], ['error'])
        (out,) = self.use(site, [text], sure=True)
        r = {k: PK.unb64(v) for k, v in out['passkey']['response'].items()}
        self.assertEqual((r['userHandle'], r['authenticatorData']), (b'\x07', PK.use_data(site.name, 0x19)))
        signed = r['authenticatorData'] + hashlib.sha256(r['clientDataJSON']).digest()
        self.assertTrue(p256.verify(key, hashlib.sha256(signed).digest(), r['signature']))
        self.assertEqual(len(self.devices), n)              # and the device had no part in it
        made = self.make(site, b'\x07', exclude=[text])[-1]['passkey']      # one of the device beside it
        site.made(made)
        self.assertEqual([a['weak'] for a in self.use(site)[0]['accounts']].count(True), 1)

    def test_below_the_site_and_on_this_computer(self):
        for origin, name in (('https://login.shop.example:8443', 'shop.example'), ('http://localhost:3000', 'localhost')):
            site = Site(origin, name)
            site.made(self.make(site)[-1]['passkey'])
            site.signs_in(self.use(site)[-1]['passkey'])

    def test_a_page_asks_for_its_own_site_only(self):
        self.make(Site())
        n = len(self.devices)
        for origin, name in (('https://evil.example', 'shop.example'), ('https://shop.example', 'login.shop.example'),
                             ('https://shop.example.evil.example', 'shop.example'), ('https://a.github.io', 'github.io'),
                             ('https://shop.example', 'example'), ('https://shop.example', ''), ('http://shop.example', 'shop.example'),
                             ('https://evilshop.example', 'shop.example'), ('null', 'shop.example'), ('', '')):
            for out in (self.make(Site(origin, name)), self.use(Site(origin, name)),
                        self.use(Site(origin, name), [PK.b64(bytes(32))], sure=True)):
                self.assertEqual([m['is'] for m in out], ['error'], origin)
        self.assertEqual(len(self.devices), n)

    def test_a_device_that_carries_no_list(self):
        self.flag('nolist')
        site = Site()
        site.made(self.make(site)[-1]['passkey'])

    def test_several_accounts(self):
        site = Site()
        one, two = (self.make(site, user, login)[-1]['passkey'] for user, login in ((b'1', 'b'), (b'2', 'a')))
        for made in one, two:
            site.asked = json.loads(PK.unb64(made['response']['clientDataJSON']))['challenge']
            site.made(made)
        self.assertEqual(self.use(site), [{'is': 'which', 'accounts': [{'id': two['id'], 'login': 'a', 'weak': False}, {'id': one['id'], 'login': 'b', 'weak': False}]}])
        for made, user in ((one, b'1'), (two, b'2')):
            self.assertEqual(site.signs_in(self.use(site, [made['id']], sure=True)[-1]['passkey']), user)
        self.make(site, b'1', 'b again')        # takes the place of the first in the list
        self.assertEqual([e['login'] for e in self.list().shown_passkeys()], ['a', 'b again'])
        self.assertEqual(self.make(site, b'2', exclude=[two['id'], 'AAAA']), [{'is': 'have'}])

    def test_one_the_list_does_not_know(self):
        site = Site()
        made = self.make(site)[-1]['passkey']
        site.made(made)
        os.unlink(os.path.join(self.home, S.NAME))
        n = len(self.devices)
        self.assertEqual(self.use(site), [{'is': 'none', 'maybe': False}])
        self.assertEqual(self.use(site, [made['id']]), [{'is': 'none', 'maybe': True}])
        self.assertEqual(self.use(site, ['AAAA']), [{'is': 'none', 'maybe': False}])
        self.assertEqual(len(self.devices), n)
        # with the seed alone: the site named it, and does not hear the account's number, which is in the list only
        self.assertEqual(site.signs_in(self.use(site, [made['id']], sure=True)[-1]['passkey']), b'')
        self.assertIn('No passkey of this device', self.use(site, [PK.b64(bytes(32))], sure=True)[-1]['text'])
        self.assertEqual(self.make(site, exclude=[made['id']])[-1], {'is': 'have'})
        self.store.delete('everyday', '0')
        self.assertEqual(site.signs_in(self.use(site, [made['id']], sure=True)[-1]['passkey']), b'')
        for out in (self.use(site), self.make(site)):
            self.assertIn('Open Passwords in the app', out[-1]['text'])

    def test_more_than_the_device_looks_at(self):
        site = Site()
        made = self.make(site)[-1]['passkey']
        site.made(made)
        site.signs_in(self.use(site, [PK.b64(os.urandom(32)) for _ in range(150)] + [made['id']])[-1]['passkey'])

    def test_what_the_page_wants_to_hear(self):
        out = self.make(Site(), usb=True, props=True)[-1]['passkey']
        self.assertEqual((out['authenticatorAttachment'], out['response']['transports'], out['clientExtensionResults']),
                         ('cross-platform', ['usb'], {'credProps': {'rk': True}}))

    def test_a_no_leaves_nothing(self):
        self.flag('refuse')
        self.assertIn('Stopped on the device', self.make(Site())[-1]['text'])
        self.assertIsNone(S.read(self.home))
        for challenge in 'a+b=', 'a"b', 'a\n':
            site = Site()
            site.challenge = lambda: challenge
            self.assertEqual([m['is'] for m in self.make(site) + self.use(site)], ['error', 'error'])

    # -- with a seed on this computer

    def hot(self, typed=None):
        """The device's place is taken by the seed here, and its window by somebody who types `typed`."""
        self.asked = []

        def window(home, store, request):
            self.asked.append(request)
            if typed == '':
                return {'no': asking.STOPPED}
            return asking.do(hot.open_it(FileStore(home), typed or WORDS), json.loads(json.dumps(request)))
        self.home = tempfile.mkdtemp(dir=self.home)
        self.store = FileStore(self.home)
        with mock.patch.object(hot, 'ROUNDS', hot.ROUNDS // 100):
            seed = hot.keep(self.home, self.store, E.ZOO.split(), WORDS)
        replace.move(seed, self.home, self.store)
        self.vault = lambda say=lambda phase: None: vault.Vault(self.home, 'files', say, lambda: list(self.found), self.open_device, window)
        return seed

    def kept(self):
        return replace.open_list(self.store, S.read(self.home)).shown_passkeys()

    def test_the_seed_here_makes_them_too(self):
        seed, site = self.hot(), Site()
        out = self.make(site)
        self.assertEqual(out[0], {'is': 'device', 'phase': 'seed'})
        site.made(out[1]['passkey'])
        self.assertEqual(site.signs_in(self.use(site)[-1]['passkey']), b'\x01\xff')
        self.assertEqual(site.signs_in(self.use(site, ['AA', out[1]['passkey']['id']])[-1]['passkey']), b'\x01\xff')
        self.assertEqual([(a['do'], a['site'], a['login']) for a in self.asked],
                         [('make', 'shop.example', 'me'), ('use', 'shop.example', 'me'), ('use', 'shop.example', 'me')])   # asked each time
        self.assertEqual(self.make(site, exclude=[out[1]['passkey']['id']]), [{'is': 'have'}])
        self.assertEqual(self.devices, [])
        # the words on a device give the same passkey
        passkey_id = PK.unb64(out[1]['passkey']['id'])
        b = PK.secret([seed.seed], 0, 'shop.example')
        self.assertEqual(site.keys[out[1]['passkey']['id']], p256.public(PK.key_of(b, passkey_id)))
        with open(os.path.join(self.home, S.NAME), 'rb') as f:
            self.assertNotIn(passkey_id.hex().encode(), f.read())
        self.assertEqual({e['id'] for e in self.kept()}, {passkey_id.hex()})
        for origin, name in (('https://evil.example', 'shop.example'), ('https://a.github.io', 'github.io')):
            self.assertEqual([m['is'] for m in self.make(Site(origin, name)) + self.use(Site(origin, name))], ['error', 'error'])
        self.assertEqual(len(self.asked), 3)

    def test_a_no_or_another_seed(self):
        self.hot('')
        self.assertIn('Nothing was signed', self.make(Site())[-1]['text'])
        self.assertIsNone(S.read(self.home))
        self.hot('not the right password')
        self.assertIn('not the password', self.make(Site())[-1]['text'])
        self.hot()
        self.assertIn('was made with the seed on this computer', self.use(Site(), [PK.b64(bytes(32))], sure=True)[-1]['text'])

    def test_after_a_move_the_old_ones_still_need_the_seed(self):
        seed, site, other = self.hot(), Site(), Site('https://bank.example', 'bank.example')
        site.made(first := self.make(site)[-1]['passkey'])
        other.made(self.make(other)[-1]['passkey'])
        hot.begin(self.home)
        self.assertIn('not finished', self.make(Site('https://x.example', 'x.example'))[-1]['text'])
        site.signs_in(self.use(site)[-1]['passkey'])
        # the device's key is here, and the list goes over to it
        sites = replace.open_list(self.store, S.read(self.home))
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(SEED, 0, 1)]))
        seen(self.home)
        S.write(os.path.join(self.home, S.NAME), sites.seal([K.everyday_branch(SEED, 0, 1)], 0, 1))
        self.assertEqual(hot.state(self.home, self.store)[0], hot.LEAVING)
        self.assertEqual([e['site'] for e in hot.passkeys_left(self.home, self.store)], ['bank.example', 'shop.example'])
        self.assertFalse(hot.may_erase(self.home, self.store))
        n = len(self.asked)
        site.signs_in(self.use(site, [first['id']])[-1]['passkey'])
        self.assertEqual((len(self.asked), self.devices), (n + 1, []))
        site.made(new := self.make(site, exclude=[first['id']])[-1]['passkey'])         # by the device, in the place of the old one
        site.signs_in(self.use(site, [first['id'], new['id']])[-1]['passkey'])
        self.assertEqual((len(self.asked), len(self.devices)), (n + 1, 2))
        (left,) = hot.passkeys_left(self.home, self.store)
        self.assertRaises(setup.SetupError, hot.erase, self.home, self.store)
        sites = replace.open_list(self.store, S.read(self.home))
        sites.remove_passkey(left['id'])                                                # given up
        S.write(os.path.join(self.home, S.NAME), sites.seal([K.everyday_branch(SEED, 0, 1)], 0, 1))
        self.assertTrue(hot.may_erase(self.home, self.store))
        S.write(os.path.join(self.home, S.NAME), b'{}')
        self.assertFalse(hot.may_erase(self.home, self.store))                          # nobody can tell
        self.assertEqual(seed.seed_marks()[0], [hot.mark_of(seed.seed)])

    def test_each_extension_asks_its_own(self):
        look = {'ask': 'look', 'address': 'https://shop.example'}
        use = {'ask': 'use', 'address': 'https://shop.example', 'site': 'shop.example', 'challenge': 'AA', 'crossed': False,
               'ids': [], 'sure': False, 'check': False}
        self.assertEqual(self.talk(look), [])
        self.assertEqual(self.talk(use, asks=helper.FIELDS), [])
        self.assertEqual(len(self.talk(use)), 1)
        for change in ({'ids': [1]}, {'ids': 'AA'}, {'ids': [['a']]}, {'sure': 1}, {'crossed': None}, {'x': 1}):
            self.assertEqual(self.talk({**use, **change}), [], change)
        self.assertIs(helper.known([f'chrome-extension://{helper.PASSKEYS_ID}/']), helper.PASSKEY_FIELDS)
        self.assertIs(helper.known([CHROMIUM]), helper.FIELDS)
        self.assertIs(helper.known(['/x/file.json', helper.FIREFOX_ID]), helper.FIELDS)
        for args in ([], ['chrome-extension://' + 'a' * 32 + '/'], ['x', helper.PASSKEYS_ID], [helper.PASSKEYS_ID]):
            self.assertIsNone(helper.known(args))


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
                         ([CHROMIUM, f"chrome-extension://{helper.PASSKEYS_ID}/"], [helper.FIREFOX_ID]))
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
        e = sites.add('bank.example', now(), kind=S.DEVICE)['id']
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
        with open(os.path.join(install.EXTENSION, 'manifest.json')) as f:
            m = json.load(f)
        digest = hashlib.sha256(base64.b64decode(m['key'])).hexdigest()[:32]
        self.assertEqual(''.join(chr(97 + int(c, 16)) for c in digest), helper.CHROMIUM_ID)
        self.assertEqual(m['browser_specific_settings']['gecko']['id'], helper.FIREFOX_ID)
        self.assertEqual(m['permissions'], ['activeTab', 'scripting', 'nativeMessaging'])
        self.assertFalse({'host_permissions', 'optional_permissions', 'optional_host_permissions', 'content_scripts',
                          'background',
                          'web_accessible_resources', 'externally_connectable'} & set(m))
        with open(os.path.join(install.PASSKEYS, 'manifest.json')) as f:
            m = json.load(f)
        digest = hashlib.sha256(base64.b64decode(m['key'])).hexdigest()[:32]
        self.assertEqual(''.join(chr(97 + int(c, 16)) for c in digest), helper.PASSKEYS_ID)
        self.assertEqual(m['permissions'], ['webAuthenticationProxy', 'nativeMessaging', 'storage', 'alarms'])
        self.assertFalse({'host_permissions', 'optional_permissions', 'optional_host_permissions', 'content_scripts',
                          'web_accessible_resources', 'externally_connectable'} & set(m))

    def test_other_systems(self):
        with self.assertRaises(install.InstallError):
            install.install(self.tmp, 'files', self.tmp, 'freebsd15')
        for table in install.BROWSERS.values():
            self.assertLessEqual({'Chrome', 'Chromium', 'Brave', 'Firefox'}, set(table))


if __name__ == '__main__':
    unittest.main()
