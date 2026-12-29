"""The list of sites for the program that shows it (docs/PROTOCOL.md section 13).

  python3 -m unittest tests.test_listing          the page of the app and its window need PySide6-Essentials, else skip
PICTURES=dir saves the pages."""

import json
import os
import re
import tempfile
import time
import unittest
import urllib.parse
from unittest import mock

from authority import asking as Q
from authority import encryption as N
from authority import keys as K
from authority import protocol as P
from authority import secp
from authority import sites as S
from authority.secret_store import FileStore, everyday_record, put_everyday
from desktop import carry, listing, moving, replace
from tests import test_desktop_approvals as V
from tests import test_desktop_window as W
from tests import test_encryption as E
from tests import test_web as T
from tests.listed import SEED, now, seen
from tests.test_two_computers import Device

KEY = E.own_key(Q.NAME, 0, (SEED,))
HERE = E.HERE


def ask(key=KEY, at=None, lists=(), **more) -> str:
    """The part of the address behind the question mark, as the program makes it"""
    q = {'action': 'sites', 'context': Q.NAME, 'to': E.TO, 'return': HERE, 'list': ','.join(Q.to_text(x) for x in lists),
         'time': int(time.time() if at is None else at), 'random': os.urandom(16).hex(), **more}
    return Q.prove(urllib.parse.urlencode({k: v for k, v in q.items() if v is not None}), key)


class Home(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = os.path.join(tmp.name, 'home')
        os.mkdir(self.home)
        self.store = FileStore(self.home)
        self.everyday(0)

    def everyday(self, generation):
        put_everyday(self.store, 0, everyday_record(0, generation, now(generation).branches))
        seen(self.home)

    def asked(self, query, at=None):
        return listing.asked(self.home, self.store, query, (lambda: at) if at is not None else time.time)

    def keep(self, sites, generation=0):
        S.write(os.path.join(self.home, S.NAME), sites.seal(now(generation).branches, 0, generation))

    def kept(self) -> S.Sites:
        return replace.open_list(self.store, S.read(self.home))

    def answer(self, **kw) -> tuple:
        return Q.open_answer(E.SECRET, listing.answer(self.home, self.store, self.asked(ask(**kw)))['answer'])


class Asking(Home):
    def test_as_the_document_has_it(self):
        tag = lambda name, m: secp.tagged_hash('authority/v0/' + name, m)
        q = 'action=sites&context=program%3Aallodial-suite'
        import hmac
        self.assertEqual(Q.prove(q, KEY), q + '&proof=' + hmac.new(tag('sites-ask', KEY), q.encode(), 'sha256').hexdigest())
        self.assertNotEqual(tag('sites-ask', KEY), tag('sites-about', KEY))

    def test_who_gets_it(self):
        self.assertEqual(self.asked(ask())['return'], HERE)
        good = ask(do='remove', entry='ab')
        asked, _, proof = good.rpartition('&proof=')
        other = secp.ser_compressed(secp.point_mul(secp.G, 10)).hex()
        bad = [asked, asked + '&proof=', asked + '&proof=' + '0' * 64, good + '0', good + '&x=1', asked + f'&proof={proof}&proof={proof}',
               good.replace('7391', '7392'), good.replace(E.TO, other), good.replace('remove', 'change'), good.replace('entry=ab', 'entry=ac'),
               good.replace('list=', 'list=AAAA'), 'proof=' + proof + '&' + asked, asked + '&proof=\udc80', '',
               ask(E.own_key('program:other', 0, (SEED,))), ask(E.own_key(Q.NAME, 1, (SEED,))), ask(E.own_key('shop.example', 0, (SEED,))), ask(bytes(32))]
        for query in bad:
            with self.subTest(query=query[-90:]):
                self.assertIsNone(self.asked(query))
        self.assertEqual(self.asked(good)['entry'], 'ab')       # and none of those used it up
        self.assertIsNone(self.asked(good))

    def test_two_minutes_and_once(self):
        t = 1_800_000_000
        for late in (-121, 121, 10**6, -10**6):
            self.assertIsNone(self.asked(ask(at=t), t + late))
        q = ask(at=t)
        self.assertTrue(self.asked(q, t + 119))
        for back in (0, 60, 119, -60):      # whatever the clock says then
            self.assertIsNone(self.asked(q, t + back))
        self.assertTrue(self.asked(ask(at=t - 5000), t - 5000))         # a clock that was wrong locks nobody out
        self.assertTrue(self.asked(ask(at=t + 10**7), t + 10**7))
        self.assertTrue(self.asked(ask(at=t), t))
        self.assertIsNone(self.asked(q, t))

    def test_the_file_stays_small_and_nothing_comes_back(self):
        with mock.patch.object(Q, 'USED_MAX', 5):
            queries = [ask(at=1000 + i) for i in range(12)]
            for i, q in enumerate(queries):
                self.assertTrue(self.asked(q, 1000 + i))
            self.assertLessEqual(len(json.load(open(os.path.join(self.home, listing.NAME)))['used']['seen']), 5)
            for i, q in enumerate(queries):
                self.assertIsNone(self.asked(q, 1000 + i))

    def test_a_damaged_file_brings_no_request_back(self):
        t = 1_800_000_000
        q = ask(at=t)
        self.assertTrue(self.asked(q, t))
        listing.allow(self.home, self.store, True)
        for bad in ('', '{}', '[]', '{"used": {"seen": [], "floor": 0}, "allowed": 0}', '{"used": {"seen": {}, "floor": "0"}, "allowed": 0}'):
            with open(os.path.join(self.home, listing.NAME), 'w') as f:
                f.write(bad)
            self.assertIsNone(self.asked(q, t))
            self.assertFalse(listing.allowed(self.home, self.store))
        self.assertTrue(self.asked(ask(at=t + 121), t + 121))

    def test_what_may_be_asked(self):
        for more in ({'do': 'get', 'entry': 'ab' * 8}, {'do': 'add'}, {'do': 'add', 'about': Q.about({'site': 'a.example', 'login': 'me'}, KEY)}, {}):
            self.assertEqual(self.asked(ask(**more))['do'], more.get('do'))
        wrong = [{'do': 'show', 'entry': 'ab'}, {'do': 'get'}, {'entry': 'ab'}, {'do': 'add', 'entry': 'ab'}, {'do': 'get', 'entry': 'x'},
                 {'x': 'y'}, {'return': 'https://evil.example/'}, {'to': '02' + 'ff' * 32}, {'context': 'program:other'}, {'time': 'now'}, {'random': 'ab'},
                 {'list': 'A' * (Q.LISTS_MAX + 1)}, {'list': 'a b'}, {'about': Q.about({'site': 'a', 'login': ''}, KEY)},
                 {'do': 'add', 'about': 'AAAA'}, {'do': 'add', 'about': Q.about({'site': 'a', 'login': ''}, bytes(32))},
                 {'do': 'add', 'about': Q.about({'site': 'a\n', 'login': ''}, KEY)}, {'do': 'add', 'about': Q.about({'site': 1, 'login': ''}, KEY)}]
        for more in wrong:
            with self.subTest(more=str(more)[:80]), self.assertRaises(P.ProtocolError):
                self.asked(ask(**more))
        with self.assertRaises(P.ProtocolError):
            self.asked(Q.prove(ask().rpartition('&proof=')[0] + '&time=1', KEY))

    def test_what_somebody_typed_is_not_in_the_address(self):
        long = {len(Q.about({'site': 'a' * n, 'login': 'me'}, KEY)) for n in range(1, 60)}
        self.assertLessEqual(len(long), 4)          # and its length says little
        q = ask(do='add', about=Q.about({'site': 'clinic.example', 'login': 'me'}, KEY))
        self.assertNotIn('clinic', q)
        r = self.asked(q)
        self.assertEqual((r['site'], r['login']), ('clinic.example', 'me'))


class Answer(Home):
    def test_the_list(self):
        self.assertEqual(self.answer()[1], {'entries': [], 'waiting': 0, 'unread': 0, 'damaged': 0})
        sites = S.Sites()
        a = sites.add('b.example', now(), 'me')['id']
        b = sites.add('a.example', now(), kind=S.DEVICE)['id']
        sites.done(sites.change(a, now())['id'])
        sites.change(b, now())
        sites.add_passkey(b'\5' * 32, 'c.example', b'7', 'me', now())
        self.keep(sites)
        moving.keep(self.home, [{'site': 'old.example', 'login': '', 'host': 'old.example', 'id': ''}], now().branches, 0)
        raw, shown = self.answer()
        self.assertEqual(S.Sites.carried(raw, now().branches).inside(), sites.inside())
        self.assertEqual([(e['site'], e['login'], e['kind'], e['changing'], e['old'], e['passkey']) for e in shown['entries']],
                         [('a.example', '', 'device', True, False, False), ('b.example', 'me', 'everyday', False, False, False),
                          ('c.example', 'me', 'device', False, False, True)])
        self.assertEqual(shown['waiting'], 1)
        for e in shown['entries']:
            self.assertEqual(set(e), {'id', 'site', 'login', 'kind', 'changed', 'changing', 'old', 'passkey'})
            self.assertLess(abs(e['changed'] - time.time()), 100)
        self.everyday(1)
        replace.keep(self.store, 0, now().branches)
        self.assertEqual([e['old'] for e in self.answer(key=E.own_key(Q.NAME, 1, (SEED,)))[1]['entries']], [False, True, False])

    def test_only_the_one_who_asked_opens_it(self):
        out = listing.answer(self.home, self.store, self.asked(ask()))['answer']
        with self.assertRaises(Exception):
            Q.open_answer(bytes(31) + b'\x0a', out)
        with self.assertRaises(Exception):
            N.open_answer(E.SECRET, Q.NAME, Q.from_text(out))       # nor does it pass for a key

    def test_the_copies_of_the_program_come_into_the_list_here(self):
        mine, theirs, stranger, later = (S.Sites() for _ in range(4))
        mine.add('a.example', now())
        theirs.add('b.example', now())
        later.add('c.example', now(1))
        stranger.add('d.example', now())
        self.keep(mine)
        good, unread = theirs.carry(now().branches, 0), later.carry(now(1).branches, 1)
        other = stranger.carry([K.everyday_branch(b'\7' * 64, 0, 0)], 0)
        raw, shown = self.answer(lists=[good, unread, other, good[:-1] + b'x', b'no list'])
        self.assertEqual([e['site'] for e in shown['entries']], ['a.example', 'b.example'])
        self.assertEqual((shown['unread'], shown['damaged']), (1, 3))
        self.assertEqual([e['site'] for e in self.kept().shown()], ['a.example', 'b.example'])
        before = os.stat(os.path.join(self.home, S.NAME)).st_mtime_ns
        self.answer(lists=[raw])
        self.assertEqual(os.stat(os.path.join(self.home, S.NAME)).st_mtime_ns, before)      # nothing new, nothing written

    def full(self, n, start=0) -> S.Sites:
        sites = S.Sites()
        for i in range(start, start + n):
            sites.add(f'{K.key_set([(bytes(32), i.to_bytes(32, "big"))], 1).hex()[:12]}.example', now(), f'me{i}')
        return sites

    def test_as_long_as_it_may_be_and_a_byte_more(self):
        self.keep(self.full(30))
        length = len(self.answer()[0])
        with mock.patch.object(Q, 'LIST_MAX', length):
            raw, shown = self.answer()
            self.assertEqual((len(raw), 'unpacked' in shown), (length, False))
            self.assertEqual(self.answer(lists=[raw])[1]['damaged'], 0)
        with mock.patch.object(Q, 'LIST_MAX', length - 1):
            raw_now, shown = self.answer()
            self.assertEqual((raw_now, shown['unpacked'], len(shown['entries'])), (b'', 'too long', 30))
            self.assertEqual(self.answer(lists=[raw])[1]['damaged'], 1)
        self.assertEqual(len(self.kept().shown()), 30)
        self.assertGreater(Q.LIST_MAX, S.CARRIED_MAX)
        self.assertLess(Q.LIST_MAX * 4 // 3 + 2, Q.LISTS_MAX)

    def test_two_that_fit_and_do_not_fit_together(self):
        mine, theirs = self.full(30), self.full(30, 30)
        self.keep(mine)
        raw = theirs.carry(now().branches, 0)
        with mock.patch.object(Q, 'LIST_MAX', len(raw) + 600):
            packed, shown = self.answer(lists=[raw])
        self.assertEqual((packed, shown['unpacked'], len(shown['entries'])), (b'', 'too long', 60))
        self.assertEqual(len(self.kept().shown()), 60)          # nothing of either is lost

    def test_the_device_says_when_it_has_no_room(self):
        self.keep(self.full(30))
        length = len(self.kept().carry(now().branches, 0))
        dev = Device()
        with mock.patch.object(S, 'CARRIED_MAX', length):
            carry.sync(dev, self.home, self.store)
            self.assertEqual(carry.state(self.home), (carry.SAME, 0))
        sites = self.kept()
        sites.add('one-more.example', now())
        self.keep(sites)
        self.assertEqual(carry.state(self.home)[0], carry.CHANGED)
        on_it = dev.get_list()[1]
        grown = len(sites.carry(now().branches, 0))
        for most, state in ((grown - 1, carry.TOO_LONG), (grown, carry.SAME)):
            with mock.patch.object(S, 'CARRIED_MAX', most):
                carry.sync(dev, self.home, self.store)
                self.assertEqual(carry.state(self.home)[0], state)
            if state == carry.TOO_LONG:
                self.assertEqual(dev.get_list()[1], on_it)      # an older one, and the page says so for as long as that is so
                self.assertIn(carry.state(self.home)[1], (30, 31))
        self.assertEqual(len(self.kept().shown()), 31)


@unittest.skipUnless(W.window, 'PySide6-Essentials is not installed')
class Page(V.Page):
    """Through the page the browser sees and the app's window"""
    locals().update({k: None for k in dir(V.Page) if k.startswith('test_')})

    def start(self, *sites):
        self.show(V.D.FakeDevice([V.D.A]))
        self.app_url = f'http://127.0.0.1:{self.approvals._server.server_address[1]}'
        self.browser, self.store, self.page = T.Browser(), FileStore(self.home), self.passwords
        put_everyday(self.store, 0, everyday_record(0, 0, now().branches))
        seen(self.home)
        book = S.Sites()
        self.ids = [book.add(s, now(), 'me')['id'] for s in sites]
        S.write(os.path.join(self.home, S.NAME), book.seal(now().branches, 0, 0))

    def url(self, **kw) -> str:
        return f'{self.app_url}/authorize?{ask(**kw)}'

    def read(self, r) -> dict:
        self.assertEqual(r.status, 200, r.body)
        back, answer = re.search(r'content="0;url=([^"]+)"', r.body)[1].split('#allodial-key=')
        self.assertEqual(back, HERE)
        return Q.open_answer(E.SECRET, answer)[1]

    def still_quiet(self):
        W.wait(150)
        self.assertEqual((self.approvals.asking, self.approvals.errand), (False, ''))

    def begun(self, **kw) -> list:
        """An errand, and what the browser gets in the end"""
        out = self.waits(self.ask(self.url(**kw))[1])
        self.until(lambda: self.approvals.errand)
        self.until(lambda: not self.page.busy and self.page.state == 'list')
        self.assertFalse(self.approvals.asking)
        self.assertEqual(self.win.property('tab'), 'passwords')
        return out

    def back(self, out) -> dict:
        self.until(lambda: not self.page.busy)
        self.click('Go back there')
        self.until(lambda: out)
        self.until(lambda: not self.approvals.errand)
        return self.read(out[0])

    def test_whoever_is_not_the_program_is_told_nothing(self):
        self.start('a.example')
        good = self.url()
        first = self.browser.get(good.replace('7391', '7392'))
        self.assertEqual(first.status, 403)
        other = secp.ser_compressed(secp.point_mul(secp.G, 10)).hex()
        for yes in (False, True):
            listing.allow(self.home, self.store, yes)
            for url, headers in ((good.replace(E.TO, other), {}), (self.url(at=time.time() - 200), {}), (good.partition('&proof')[0], {}),
                                 (self.url(key=E.own_key('program:other', 0, (SEED,))), {}), (self.url(do='get', entry=self.ids[0], key=bytes(32)), {}),
                                 (self.url(), {'Sec-Fetch-Site': 'cross-site'})):
                r = self.browser.get(url, headers=headers)
                self.assertEqual((r.status, r.body), (403, first.body))
                self.still_quiet()
        self.assertEqual([e['site'] for e in self.read(self.browser.get(good))['entries']], ['a.example'])
        r = self.browser.get(good)
        self.assertEqual((r.status, r.body), (403, first.body))         # a second time
        S.write(os.path.join(self.home, S.NAME), b'')
        self.assertEqual(self.browser.get(good.replace('7391', '7392')).body, first.body)       # nor that the list is damaged

    def test_a_question_once(self):
        self.start('a.example')
        out = self.waits(self.ask(self.url())[1])
        self.until(lambda: self.approvals.asking)
        self.assertIn('allodial-suite', self.approvals.title)
        W.wait(900)
        self.picture('approve-list')
        self.assertEqual(out, [])
        self.click('Deny')
        self.until(lambda: out)
        self.assertIn(f'content="0;url={HERE}#allodial-key=denied"', out[0].body)
        self.until(lambda: not self.approvals.asking)
        self.assertFalse(self.approvals.shows)
        out = self.waits(self.ask(self.url())[1])
        self.until(lambda: self.approvals.asking)
        self.click('Approve')
        self.until(lambda: out)
        self.assertEqual([e['site'] for e in self.read(out[0])['entries']], ['a.example'])
        self.until(lambda: not self.approvals.asking)
        self.assertEqual(len(self.read(self.browser.get(self.url()))['entries']), 1)     # from now on at once
        self.still_quiet()
        self.assertTrue(self.approvals.shows)
        self.approvals.showNoMore()
        self.ask(self.url())
        self.until(lambda: self.approvals.asking)
        self.approvals.deny(self.approvals.question)
        self.assertEqual(self.dev.calls.count(('everyday', 0)), 0)

    def test_the_yes_ends_with_the_everyday_key(self):
        self.start('a.example')
        listing.allow(self.home, self.store, True)
        put_everyday(self.store, 0, everyday_record(0, 1, now(1).branches))
        replace.keep(self.store, 0, now().branches)
        self.assertEqual(self.browser.get(self.url()).status, 403)          # with the key from before
        self.ask(self.url(key=E.own_key(Q.NAME, 1, (SEED,))))
        self.until(lambda: self.approvals.asking)
        self.approvals.deny(self.approvals.question)

    def test_one_entry(self):
        self.start('a.example', 'b.example')
        listing.allow(self.home, self.store, True)
        a, b = self.ids
        before = S.read(self.home)
        for do in ('get', 'change', 'other', 'rename', 'remove'):
            with self.subTest(do=do):
                out = self.begun(do=do, entry=b)
                self.assertEqual((self.page.chosen, S.read(self.home)), (b, before))         # nothing happens by itself
                self.assertEqual((self.page.revealed.strip(), self.page.copied.strip(), self.page.tries), ('', '', []))
                self.assertIn('allodial-suite', self.approvals.errandText)
                self.picture('errand-' + do)
                self.assertEqual(out, [])
                self.assertEqual(len(self.back(out)['entries']), 2)
        out = self.begun(do='rename', entry=b)
        self.click('Change the name')
        self.page.rename(b, 'somebody else')
        self.until(lambda: not self.page.busy)
        entry, = [e for e in self.back(out)['entries'] if e['id'] == b]
        self.assertEqual(entry['login'], 'somebody else')
        out = self.begun(do='remove', entry=b)
        self.page.remove(b)
        self.until(lambda: not self.page.busy)
        self.assertEqual([e['id'] for e in self.back(out)['entries']], [a])
        # one that is not there any more: the list, and no window
        self.assertEqual(self.read(self.browser.get(self.url(do='get', entry=b)))['gone'], True)
        self.still_quiet()

    def test_adding_one(self):
        self.start()
        listing.allow(self.home, self.store, True)
        out = self.begun(do='add', about=Q.about({'site': 'https://www.new.example/login', 'login': 'me'}, KEY))
        self.assertEqual(len(self.page.sites), 0)
        self.assertTrue(self.shown('text', 'https://www.new.example/login'))
        self.picture('errand-add')
        self.click('Add')
        self.until(lambda: self.page.chosen)
        self.assertEqual([(e['site'], e['login']) for e in self.back(out)['entries']], [('new.example', 'me')])

    def test_a_question_is_not_held_up_by_an_errand(self):
        self.start('a.example')
        listing.allow(self.home, self.store, True)
        out = self.begun(do='get', entry=self.ids[0])
        self.ask(self.key_link('program:other', HERE))
        self.until(lambda: self.approvals.asking)
        self.assertEqual(self.approvals.errand, '')
        self.approvals.deny(self.approvals.question)
        self.until(lambda: self.approvals.errand)
        self.back(out)

    def test_the_browsers_page_was_closed(self):
        self.start('a.example')
        listing.allow(self.home, self.store, True)
        self.ask(self.url(do='get', entry=self.ids[0]))
        self.until(lambda: self.approvals.errand)
        self.until(lambda: not self.approvals.errand)
        self.assertEqual(self.shown('text', 'Go back there'), [])


if __name__ == '__main__':
    unittest.main()
