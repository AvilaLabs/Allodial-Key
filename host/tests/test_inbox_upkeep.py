"""The inbox's upkeep: what runs out (inbox/upkeep.py), and the copies a lost server is made again from.

  python3 -m unittest tests.test_inbox_upkeep
"""

import io
import json
import os
import ssl
import subprocess
import tempfile
import time
import unittest
import urllib.error

from inbox import app, client, rules, seal, upkeep
from inbox.server import Inbox
from tests import FILE
from tests.test_inbox import DOMAIN, Running, quiet

DAY = 86400
NOW = 1_800_000_000


class Registry:
    """Stands in for transport.opener(): urls -> what is there, a dict, a number for an http error, or an exception"""

    def __init__(self, **names):
        self.asked = []
        self.pages = {upkeep.BOOTSTRAP: {'services': [[['com', 'net'], ['http://old.example/',
                                                                        'https://rdap.example/v1/']],
                                                      [['uk'], ['https://uk.example']],
                                                      [['old'], ['http://old.example/']]]}}
        for name, page in names.items():
            self.put(name.replace('_', '.'), page)

    def put(self, name, page):
        base = 'https://uk.example' if name.endswith('.uk') else 'https://rdap.example/v1'
        self.pages[f'{base}/domain/{name}'] = page

    def open(self, req, timeout):
        self.asked.append(req.full_url)
        page = self.pages.get(req.full_url, 404)
        if isinstance(page, Exception):
            raise page
        if isinstance(page, int):
            raise urllib.error.HTTPError(req.full_url, page, 'x', {}, io.BytesIO(b''))
        return io.BytesIO(page if isinstance(page, bytes) else json.dumps(page).encode())


def entry(name, ends='2027-06-01T00:00:00Z', *status):
    return {'objectClassName': 'domain', 'ldhName': name.upper(), 'status': ['active', *status],
            'events': [{'eventAction': 'registration', 'eventDate': '2020-06-01T00:00:00Z'},
                       {'eventAction': 'expiration', 'eventDate': ends}]}


class Registration(unittest.TestCase):
    ENDS = 1811808000       # 2027-06-01

    def test_the_name_or_the_one_above_it(self):
        reg = Registry(shop_com=entry('shop.com'), foo_co_uk=entry('foo.co.uk', '2027-06-01T02:00:00.5+02:00'))
        for domain, name in (('shop.com', 'shop.com'), ('mail.shop.com', 'shop.com'), ('a.b.foo.co.uk', 'foo.co.uk')):
            self.assertEqual(upkeep.registration(reg, domain), {'name': name, 'ends': self.ENDS, 'losing': []})
        reg.put('mail.shop.com', 400)           # what some registries say to a longer name
        self.assertEqual(upkeep.registration(reg, 'mail.shop.com')['name'], 'shop.com')
        self.assertIsNone(upkeep.registration(reg, 'other.com'))

    def test_it_asks_about_nothing_else(self):
        reg = Registry(shop_com=entry('shop.com'))
        upkeep.registration(reg, 'mail.shop.com')
        self.assertEqual(reg.asked, [upkeep.BOOTSTRAP, 'https://rdap.example/v1/domain/mail.shop.com',
                                     'https://rdap.example/v1/domain/shop.com'])

    def test_a_domain_on_its_way_out(self):
        reg = Registry(shop_com=entry('shop.com', '2027-06-01T00:00:00Z', 'redemptionPeriod', 'client hold',
                                      'auto renew period'))
        self.assertEqual(upkeep.registration(reg, 'shop.com')['losing'], ['client hold', 'redemption period'])

    def test_answers_that_are_none(self):
        for page in (500, 302, 429, OSError('down'), b'<html>', b'[]', b'', {}, entry('other.com'),
                     entry('shop.com', 'soon'), {'ldhName': 'shop.com'}, {'ldhName': 'shop.com', 'events': [7]},
                     b'{"a": ' + b'1' * upkeep.ANSWER_MAX + b'}', b'[' * 100000):
            with self.subTest(page=str(page)[:40]):
                with tempfile.TemporaryDirectory() as d:
                    u = upkeep.Upkeep('shop.com', os.path.join(d, 'u.json'), Registry(shop_com=page), now=lambda: NOW)
                    u.ask()
                    self.assertTrue(u.kept['error'])
                    self.assertEqual(upkeep.warnings(u.seen(), NOW), [])         # not knowing is no alarm
                    self.assertEqual(len(upkeep.notes(u.seen())), 1)
        for domain in ('shop.example', 'shop.old'):         # no such registry, or none with https
            with self.assertRaises(ValueError):
                upkeep.registration(Registry(), domain)

    def test_once_a_day_and_not_again_after_a_restart(self):
        reg, self.t = Registry(shop_com=entry('shop.com', '2027-02-01T00:00:00Z')), NOW
        with tempfile.TemporaryDirectory() as d:
            def start():
                return upkeep.Upkeep('shop.com', os.path.join(d, 'u.json'), reg, now=lambda: self.t)
            u = start()
            self.assertTrue(u.due())
            u.ask()
            self.assertFalse(u.due())
            self.assertFalse(start().due())
            self.assertEqual(start().seen(), u.seen())
            self.t += DAY + 1
            self.assertTrue(start().due())
            reg.put('shop.com', OSError('down'))        # the registry goes quiet: what it said last still counts
            u = start()
            u.ask()
            self.assertEqual([w for w, _ in upkeep.warnings(u.seen(), self.t)], ['domain'])
            self.assertIn('Could not check', upkeep.notes(u.seen())[1])
            self.t += upkeep.AGAIN + 1
            self.assertTrue(u.due())
            reg.put('shop.com', 404)                    # it was there, and now it is not
            u.ask()
            self.assertIn('no longer registered', upkeep.warnings(start().seen(), self.t)[0][1])
            reg.put('shop.com', entry('shop.com', '2028-02-01T00:00:00Z'))
            u.ask()
            self.assertEqual(upkeep.warnings(u.seen(), self.t), [])
            for damage in ('', '[]', '{}', '{"tried": "x"}'):
                with open(os.path.join(d, 'u.json'), 'w') as f:
                    f.write(damage)
                self.assertTrue(start().due())

    def test_a_name_above_that_answers_is_not_ours(self):
        """foo.co.uk lapses, and the registry still answers for co.uk."""
        reg = Registry(foo_co_uk=entry('foo.co.uk'), co_uk=entry('co.uk', '2099-01-01T00:00:00Z'))
        with tempfile.TemporaryDirectory() as d:
            u = upkeep.Upkeep('foo.co.uk', os.path.join(d, 'u.json'), reg, now=lambda: NOW)
            u.ask()
            reg.put('foo.co.uk', 404)
            u.ask()
            self.assertIn('foo.co.uk is no longer registered', upkeep.warnings(u.seen(), NOW)[0][1])


class Warnings(unittest.TestCase):
    def seen(self, domain=None, certificate=None, **more):
        return {'domain': {'name': 'shop.com', 'ends': domain, 'losing': [], 'gone': False, 'error': None} | more,
                'certificate': {'ends': certificate, 'error': None} if certificate else None}

    def what(self, *a, **kw):
        return [w for w, _ in upkeep.warnings(self.seen(*a, **kw), NOW)]

    def test_when(self):
        for days, warned in ((45.1, False), (44.9, True), (1, True), (0, True), (-400, True)):
            self.assertEqual(self.what(NOW + int(days * DAY)), ['domain'] if warned else [], days)
        for days, warned in ((10.1, False), (9.9, True), (0, True), (-3, True)):
            self.assertEqual(self.what(NOW + 400 * DAY, NOW + int(days * DAY)), ['certificate'] if warned else [], days)
        self.assertEqual(self.what(NOW + 400 * DAY, losing=['client hold']), ['domain'])
        self.assertEqual(self.what(), [])

    def test_the_words(self):
        w = upkeep.warnings(self.seen(NOW + 12 * DAY + 5), NOW)[0][1]
        self.assertIn('shop.com', w)
        self.assertIn('in 12 days', w)
        self.assertIn('ended on', upkeep.warnings(self.seen(NOW - 5), NOW)[0][1])

    def test_whatever_a_server_says(self):
        for seen in (None, {}, [], 7, {'domain': 7}, {'domain': {'ends': 'x'}}, {'domain': {'ends': 10**30}},
                     {'domain': {'ends': -5}}, {'domain': {'ends': True}}, {'domain': None, 'certificate': []},
                     {'certificate': {'ends': 1.5}}, {'domain': {'losing': 'x'}}):
            self.assertEqual(upkeep.warnings(seen, NOW), [], seen)
            self.assertIsInstance(upkeep.notes(seen), list)


class CertificateEnd(unittest.TestCase):
    PEM = ('-----BEGIN CERTIFICATE-----\n'
           '%s\n-----END CERTIFICATE-----\n')

    def test_what_openssl_makes(self):
        for days in (5, 20000):             # the second ends after 2049, which is written another way
            with tempfile.TemporaryDirectory() as d:
                cert = os.path.join(d, 'c')
                try:
                    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', cert + 'k',
                                    '-out', cert, '-days', str(days), '-subj', '/CN=x'], check=True,
                                   capture_output=True)
                    said = subprocess.run(['openssl', 'x509', '-in', cert, '-noout', '-enddate'], check=True,
                                          capture_output=True, text=True).stdout
                except (OSError, subprocess.CalledProcessError) as e:
                    self.skipTest(f'no openssl: {e}')
                self.assertAlmostEqual(upkeep.certificate_end(cert), time.time() + days * DAY, delta=60)
                self.assertEqual(upkeep.certificate_end(cert), ssl.cert_time_to_seconds(said.strip().partition('=')[2]))
                with open(cert) as f, open(cert + '2', 'w') as g:       # the server's own comes first in the file
                    g.write('text before\n' + f.read() * 2)
                self.assertEqual(upkeep.certificate_end(cert + '2'), upkeep.certificate_end(cert))

    def test_a_file_that_is_none(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'c')
            for text in ('', 'x', self.PEM % '', self.PEM % 'MAA=', self.PEM % 'MIIC', self.PEM % '!!'):
                with open(path, 'w') as f:
                    f.write(text)
                u = upkeep.Upkeep('shop.com', os.path.join(d, 'u.json'), None, path)
                self.assertTrue(u.seen()['certificate']['error'], text)
                self.assertEqual(upkeep.warnings(u.seen(), NOW), [])
            u.certificate = path + 'gone'
            self.assertTrue(u.seen()['certificate']['error'])


class Seen(Running):
    """The warnings where the holder looks."""

    def test_command_line_and_page(self):
        home = os.path.join(self.tmp.name, 'home')
        args = ['--home', home, '--store', 'files', '--software-seed', 'abandon ' * 11 + 'about']

        def cli(*a):
            r, out = quiet(client.main, args + list(a))
            self.assertEqual(r, 0, out)
            return out
        cli('claim', DOMAIN, self.code, '--url', self.url)
        self.assertIn('Could not check', cli('status'))         # a server that says nothing of it
        self.assertNotIn('RENEW', cli('fetch'))
        a = app.parser().parse_args(args)
        page = app.App(lambda: client.Account(a, client.cli.Home(home), None), True)
        self.assertEqual((page.state()['warnings'], page.state()['notes']), ([], []))
        reg = Registry()
        reg.pages[upkeep.BOOTSTRAP]['services'].append([['example'], ['https://rdap.example/v1/']])
        soon = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 12.5 * DAY))
        reg.put(DOMAIN, entry(DOMAIN, soon))
        self.inbox.upkeep = upkeep.Upkeep(DOMAIN, os.path.join(self.dir, 'upkeep.json'), reg)
        self.inbox.upkeep.ask()
        for cmd in ('fetch', 'list', 'status'):
            self.assertIn(f'RENEW  The registration of {DOMAIN} ends on ', cli(cmd))
        s = page.fetch()
        self.assertEqual([w for w, _ in s['warnings']], ['domain'])
        self.assertIn('in 12 days', s['warnings'][0][1])
        self.assertIn('is registered until', s['notes'][0])


class Copies(Running):
    def new_server(self):
        """An empty server, somewhere else"""
        self.dir = os.path.join(self.tmp.name, f'server{len(os.listdir(self.tmp.name))}')
        code = Inbox.init(self.dir, DOMAIN)
        self.start()
        return code

    def copies(self):
        return [c for _, c in self.local.copies()]

    def test_a_copy_is_made_when_something_changed(self):
        self.claimed(me='open', keys='held')
        client.fetch(self.conn, self.local)
        client.fetch(self.conn, self.local)
        self.assertEqual(len(self.copies()), 1)
        self.conn.set_address('me', 'off')
        client.fetch(self.conn, self.local)
        now, before = self.copies()
        self.assertEqual((now['addresses'], before['addresses']), ({'keys': 'held'}, {'me': 'open', 'keys': 'held'}))
        self.assertEqual({k: (a['policy'], a['sequence']) for k, a in now['approvals'].items()},
                         {'me': ('off', 3), 'keys': ('held', 2)})
        for name in os.listdir(self.local.path):        # the addresses are nobody's business
            with open(os.path.join(self.local.path, name), 'rb') as f:
                self.assertNotIn(b'keys', f.read())
            self.assertEqual(os.stat(os.path.join(self.local.path, name)).st_mode & 0o777, FILE)

    def test_old_ones_go(self):
        self.conn.claim(self.code)
        for i in range(client.COPIES_KEPT + 3):
            self.local.keep_copy({'addresses': {}, 'sequence': i, 'approvals': {}})
        self.assertEqual([c['sequence'] for c in self.copies()], list(range(client.COPIES_KEPT + 2, 2, -1)))
        name = self.local.copies()[0][0]
        with open(os.path.join(self.local.path, name), 'r+b') as f:     # one is damaged: the others still open
            f.seek(60)
            f.write(b'\0\1\2')
        self.assertEqual(len(self.copies()), client.COPIES_KEPT - 1)
        self.assertEqual(self.local.ids(), [])          # and none of them is mail

    def test_a_half_written_one_is_not_a_copy(self):
        self.claimed(me='open')
        client.fetch(self.conn, self.local)
        with open(os.path.join(self.local.path, self.local.copies()[0][0] + '.tmp'), 'wb') as f:
            f.write(b'half')
        self.assertEqual(len(self.copies()), 1)

    def test_a_new_server_without_the_device(self):
        """The owner's old signatures are enough: only the claim is signed again."""
        self.claimed(me='open', keys='held')
        self.conn.set_address('shop', 'open')
        self.conn.set_address('shop', 'off')
        self.send('me', 'from before')
        client.fetch(self.conn, self.local)
        copy = self.copies()[0]
        old_approval = self.holder.approve(self.conn.info(), DOMAIN, rules.address_statement('keys', 'open', 3))
        code = self.new_server()
        self.conn = client.Connection(self.holder, DOMAIN, self.url)
        self.conn.claim(code)
        asked, approve = [], self.holder.approve
        self.holder.approve = lambda *a: asked.append(a) or approve(*a)
        self.conn.restore(copy)
        self.assertEqual(asked, [])
        r = self.conn.call('list')
        self.assertEqual((r['addresses'], r['sequence']), ({'me': 'open', 'keys': 'held'}, 4))
        with self.assertRaisesRegex(client.InboxError, 'sequence must be above'):       # one the old server had passed
            self.conn.call('address', signed_in=False, name='keys', policy='open', sequence=3, **old_approval)
        self.send('me', 'after')
        client.fetch(self.conn, self.local)
        self.assertEqual(len(self.local.ids()), 2)
        self.assertEqual(self.copies()[0]['approvals'], copy['approvals'])
        self.assertEqual(len(self.copies()), 1)         # the same again needs no new copy
        self.conn.restore(copy)                         # nothing left to do
        self.assertEqual(asked, [])

    def test_a_copy_that_was_changed_opens_nothing(self):
        """Someone at the laptop makes a held address open in the copy: the server takes only what the owner signed, and
        the device shows the rest."""
        self.claimed(me='open', keys='held')
        client.fetch(self.conn, self.local)
        copy = self.copies()[0]
        copy['addresses']['keys'] = copy['approvals']['keys']['policy'] = 'open'
        code = self.new_server()
        self.conn = client.Connection(self.holder, DOMAIN, self.url)
        self.conn.claim(code)

        def shown(info, expect, statement):
            raise RuntimeError(statement)
        self.holder.approve = shown
        with self.assertRaisesRegex(RuntimeError, 'inbox address keys open sequence 3'):
            self.conn.restore(copy)
        self.assertEqual(self.conn.call('list')['addresses'], {'me': 'open'})

    def test_without_the_signatures_the_device_is_asked(self):
        """A copy from an older server, or signatures by keys that were replaced since."""
        self.claimed(me='open', keys='held')
        del self.inbox.config['approvals']                      # as an older server's file is
        client.fetch(self.conn, self.local)
        copy = self.copies()[0]
        self.assertEqual(copy['approvals'], {})
        code = self.new_server()
        self.conn = client.Connection(self.holder, DOMAIN, self.url)
        self.conn.claim(code)
        self.conn.restore(dict(copy, approvals={'me': {'policy': 'open', 'sequence': 1, 'sigs': []},
                                                'keys': {'policy': 'x', 'sequence': 2, 'sigs': 7}}))
        r = self.conn.call('list')
        self.assertEqual((r['addresses'], r['sequence']), (copy['addresses'], 4))         # above every old approval

    def test_an_older_server(self):
        self.claimed(me='open')
        real = self.inbox.request       # it knows no such request
        self.inbox.request = lambda name, body: real('nothing' if name == 'copy' else name, body)
        client.fetch(self.conn, self.local)
        self.assertEqual(self.copies(), [{'addresses': {'me': 'open'}, 'sequence': 1, 'approvals': {}}])

    def test_what_a_false_server_gives(self):
        good = {'addresses': {'me': 'open'}, 'sequence': 1, 'approvals': {'me': {'policy': 'open', 'sequence': 1,
                                                                                 'sigs': [], 'account': 'x'}}}
        self.assertEqual(client.checked_copy(good)['approvals'], {'me': {'policy': 'open', 'sequence': 1, 'sigs': []}})
        for bad in ({}, dict(good, sequence=10**9), dict(good, sequence=-1), dict(good, sequence='1'),
                    dict(good, sequence=True), dict(good, addresses=['me']), dict(good, addresses={'\x1b[31m': 'open'}),
                    dict(good, addresses={'me': 'x'}), dict(good, approvals=7), dict(good, approvals={'me': {}}),
                    dict(good, approvals={'me': {'policy': 'open', 'sequence': 0, 'sigs': []}})):
            with self.assertRaises(client.InboxError):
                client.checked_copy(bad)

    def test_renewed_with_the_key(self):
        self.claimed(me='open')
        client.fetch(self.conn, self.local)
        self.conn.replace(1)
        self.local.renew()
        name = self.local.copies()[0][0]
        with open(os.path.join(self.local.path, name), 'rb') as f:
            self.assertEqual(seal.generation_of(f.read()), 1)

    def test_only_the_everyday_key_is_given_one(self):
        self.claimed(me='open')
        with self.assertRaisesRegex(client.InboxError, 'sign in first'):
            self.conn.call('copy', signed_in=False)


class RestoreFromTheTerminal(Running):
    def cli(self, *args, ok=True):
        r, out = quiet(client.main, ['--home', os.path.join(self.tmp.name, 'home'), '--store', 'files',
                                     '--software-seed', 'abandon ' * 11 + 'about', *args])
        self.assertEqual(r, 0 if ok else 1, out)
        return out

    def test_a_server_lost_and_made_again(self):
        self.cli('claim', DOMAIN, self.code, '--url', self.url)
        self.assertIn('no copy', self.cli('restore-server', 'x', ok=False))
        for name, policy in (('me', 'open'), ('keys', 'held'), ('old', 'open'), ('old', 'off')):
            self.cli('address', name, policy)
        self.send('me', 'the words', subject='lunch')
        self.cli('fetch')
        self.cli('replace', '1')                    # the new server starts at the everyday key in use
        self.assertRegex(self.cli('copies'), r'copy 1, .*\n  keys  held\n  me  open\n')
        self.http.shutdown()
        self.dir = os.path.join(self.tmp.name, 'server2')
        code = Inbox.init(self.dir, DOMAIN)
        self.start()
        with self.assertRaises(AssertionError):     # still the old, dead address
            self.cli('status')
        self.assertIn('wrong claim code', self.cli('restore-server', 'nope', '--url', self.url, ok=False))
        self.assertIn('lunch', self.cli_offline_list())
        self.assertIn('no such copy', self.cli('restore-server', code, '--url', self.url, '--copy', '7', ok=False))
        self.assertIn('is on the new server', self.cli('restore-server', code, '--url', self.url))
        out = self.cli('status')
        self.assertIn(f'keys@{DOMAIN}  held', out)
        self.assertIn(f'me@{DOMAIN}  open', out)
        self.assertNotIn('old@', out)
        self.assertEqual(self.inbox.holder['generation'], 1)
        self.send('me', 'more words', subject='dinner')
        self.cli('fetch')
        out = self.cli('list')
        self.assertIn('lunch', out)
        self.assertIn('dinner', out)
        self.assertIn('is on the new server', self.cli('restore-server'))       # again, with nothing to do

    def cli_offline_list(self):
        """What is here, though the server is gone"""
        a = app.parser().parse_args(['--home', os.path.join(self.tmp.name, 'home'), '--store', 'files',
                                     '--software-seed', 'abandon ' * 11 + 'about'])
        account = client.Account(a, client.cli.Home(a.home), None)
        return json.dumps(account.local.index())

    def test_stopped_half_way(self):
        self.cli('claim', DOMAIN, self.code, '--url', self.url)
        for name in ('a', 'b', 'c'):
            self.cli('address', name, 'open')
        self.cli('fetch')
        self.dir = os.path.join(self.tmp.name, 'server2')
        code = Inbox.init(self.dir, DOMAIN)
        self.start()
        real, n = self.inbox.request, []

        def dying(name, body):
            n.append(name)
            return {'ok': False, 'error': 'down'} if n.count('address') > 1 else real(name, body)
        self.inbox.request = dying
        self.cli('restore-server', code, '--url', self.url, ok=False)
        self.inbox.request = real
        self.assertEqual(self.inbox.config['addresses'], {'a': 'open'})
        self.cli('restore-server')          # the claim is done, and the new address is remembered
        self.assertEqual(self.inbox.config['addresses'], {'a': 'open', 'b': 'open', 'c': 'open'})


if __name__ == '__main__':
    unittest.main()
