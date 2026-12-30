"""Starting without a device: the seed on this computer, and moving from it to a device, or to more seeds.

  python3 -m unittest tests.test_desktop_hot                               the device is played by software
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_desktop_hot    and with one that approves by itself
PICTURES=dir saves the pages."""

import base64
import contextlib
import hashlib
import json
import os
import tempfile
import time
import types
import unittest
from unittest import mock

from authority import aead, cli
from authority import keys as K
from authority import passwords as W
from authority import protocol as P
from authority import secp
from authority import sites as S
from authority.device import USER_CANCELLED, DeviceError, OwnerSignature, SignupResult
from authority.holder import SoftwareHolder
from authority.secret_store import FileStore, StoreHolder, get_everyday
from authority.server import Client
from browser import vault
from desktop import computers, hot, phone, qr, replace, setup, signing, telling
from tests import test_desktop_approvals as A
from tests import test_desktop_inbox as N
from tests import test_desktop_key as D
from tests import test_desktop_telling as T
from tests import test_desktop_window as V
from tests import test_examples as E
from tests import test_inbox as I
from tests import test_web
from tests.test_device import connect

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'components', 'libwally-core', 'upstream', 'src',
                       'data', 'wordlists', 'vectors.json')
PASSWORD = 'four rather plain words'
OLD = E.ZOO.split()                                     # the words on this computer
NEW = [K.bip39_seed(E.LEGAL), K.bip39_seed(E.ABANDON), K.bip39_seed(E.LONG)]      # what the device makes, or gets added
NAMES = 'a.example', 'b.example', 'c.example'


def setUpModule():
    quick = mock.patch.object(hot, 'ROUNDS', hot.ROUNDS // 100)      # what it really costs is measured below
    quick.start()
    unittest.addModuleCleanup(quick.stop)


class Target(D.FakeDevice):
    """A device with seeds of its own, which signs what the real one does."""

    def __init__(self, ids=(D.A,), seeds=NEW[:1], threshold=1):
        super().__init__(ids)
        self.seeds, self.m, self.approved, self.no = list(seeds), threshold, [], None

    marks = property(lambda self: [hot.mark_of(s) for s in self.seeds])

    def key_set_info(self):
        return len(self.seeds), self.m, [], []

    def _asked(self, *what):
        if self.no:
            raise self.no
        self.approved.append(what)

    def _holder(self, generation=0):
        return SoftwareHolder(self.seeds, 0, generation, self.m)

    @staticmethod
    def _out(sigs):
        return [OwnerSignature(*s[1:]) for s in sigs]

    def get_everyday_branches(self, generation, wallet=0):
        self._asked('everyday', generation)
        return [K.everyday_branch(s, 0, generation) for s in self.seeds]

    def get_password_key(self, site, number, wallet, old, seeds):
        return W.device_key(self.seeds[:seeds], 0, site, number)

    def get_owner_keys(self, context, wallet=0, slot=1, old=False):
        return self._holder()._slot_keys(context, slot)

    def signup(self, context, generation, challenge, wallet, **kw):
        self._asked('signup', context)
        pairs, everyday, sigs = self._holder(generation)._signup_signed(context, challenge, kw['slots'])
        return SignupResult(pairs, self.m, K.key_set(pairs, self.m), everyday, self._out(sigs))

    def contact(self, context, address, sequence, wallet, **kw):
        self._asked('contact', context)
        return self._out(self._holder()._contact_signed(context, address, sequence, kw['slots']))

    def sign(self, context, message, wallet, **kw):
        self._asked('text', context)
        return self._out(self._holder()._text_signed(context, message, kw['slots']))

    def replace(self, context, generation, wallet, **kw):
        self._asked('replace', context)
        new, sigs = self._holder()._owner_replace(context, generation, kw['slots'])
        return new, self._out(sigs)

    def move(self, context, old_key_set, generation, sequence, wallet=0, slots=None, old_slots=(), key_set_info=None, old_keys=None):
        self._asked('move', context)
        h = self._holder(generation)
        pairs, everyday, sigs = h._move_signed(context, old_key_set, generation, sequence, slots)
        old = h._owner_sign(context, old_slots, P.move_statement(old_key_set, K.key_set(pairs, self.m), everyday, generation,
                                                                  sequence))
        return types.SimpleNamespace(keys=pairs, everyday=everyday, signatures=self._out(sigs), old_signatures=self._out(old))


class TheWords(unittest.TestCase):
    @unittest.skipUnless(os.path.exists(VECTORS), 'libwally is not here')
    def test_the_published_vectors(self):
        with open(VECTORS) as f:
            vectors = json.load(f)['english']
        self.assertGreaterEqual(len(vectors), 24)
        for entropy, words, seed, *_ in vectors:
            self.assertEqual(' '.join(K._entropy_to_words(bytes.fromhex(entropy))), words)
            self.assertEqual(hot.typed_words(words), words.split())
            self.assertEqual(K.bip39_seed(words, 'TREZOR').hex(), seed)

    def test_the_words_give_the_keys_in_the_examples(self):
        """docs/examples.json, which the firmware is held to as well."""
        with open(E.PATH) as f:
            seeds = [s for s in json.load(f)['one_seed'] if not s['passphrase'] and s['identity'] == 0]
        self.assertTrue(seeds)
        for e in seeds:
            seed = K.bip39_seed(' '.join(hot.typed_words(e['words'])))
            h = SoftwareHolder([seed], 0, e['generation'])
            self.assertEqual((h._owner_pubkey(e['context']).hex(), h._slot_keys(e['context'], 1)[1].hex()),
                             (e['owner_key'], e['owner_hash_key']))
            ((c, k),) = hot.Seed(seed).get_everyday_branches(e['generation'])
            self.assertEqual({'chain_code': c.hex(), 'private_key': k.hex()}, e['everyday_branch'])

    def test_new_ones(self):
        seen = {' '.join(hot.new_words()) for _ in range(20)}
        self.assertEqual((len(seen), {len(w.split()) for w in seen}), (20, {24}))
        self.assertTrue(all(K.mnemonic_valid(w) for w in seen))
        with mock.patch('os.urandom', return_value=bytes(32)) as random:        # from there and nowhere else
            self.assertEqual(hot.new_words(), E.LONG.split())
        random.assert_called_once_with(32)
        places = [hot.some_places() for _ in range(200)]
        self.assertTrue(all(len(set(p)) == 4 and 0 <= p[0] and p[-1] < 24 for p in places))
        self.assertEqual({x for p in places for x in p}, set(range(24)))

    def test_typed_ones(self):
        self.assertEqual(hot.typed_words(' 1. Zoo, 2. ZOO\n' + 'zoo\t' * 9 + ' wrong '), OLD)
        for text, says in (('', '0 words'), ('zoo ' * 11, '11 words'), ('zoo ' * 12, 'do not belong together'),
                           ('zoo zoox ' + 'zoo ' * 10, 'Word 2 is not'), ('zoo ' * 13, '13 words'), ('\0', 'Word 1 is not')):
            with self.assertRaises(setup.SetupError, msg=text) as e:
                hot.typed_words(text)
            self.assertIn(says, str(e.exception))
        with self.assertRaises(setup.SetupError) as e:
            hot.typed_words('correcthorse ' + 'zoo ' * 11)
        self.assertNotIn('correcthorse', str(e.exception))      # an error may be read out or photographed


class Sealed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.store = tmp.name, FileStore(tmp.name)
        self.seed = K.bip39_seed(E.ZOO)

    def refused(self, says, act, *a):
        with self.assertRaises(setup.SetupError) as e:
            act(*a)
        self.assertIn(says, str(e.exception))

    def test_only_with_the_password(self):
        raw = hot.seal(self.seed, PASSWORD)
        self.assertEqual(hot.unseal(raw, PASSWORD), self.seed)
        for wrong in ('', PASSWORD + ' ', PASSWORD[:-1], PASSWORD.upper()):
            self.refused('That is not the password', hot.unseal, raw, wrong)
        self.assertEqual(hot.unseal(hot.seal(self.seed, 'caf\u00e9 au lait, deux'), 'cafe\u0301 au lait, deux'), self.seed)     # another keyboard
        self.assertNotEqual(json.loads(raw)['salt'], json.loads(hot.seal(self.seed, PASSWORD))['salt'])
        for secret in (self.seed, self.seed[:16], PASSWORD.encode()):
            for form in (secret, secret.hex().encode(), base64.b64encode(secret)):
                self.assertNotIn(form, raw)

    def test_a_record_that_was_changed(self):
        raw = hot.seal(self.seed, PASSWORD)
        d = json.loads(raw)
        flip = lambda h: ('0' if h[0] != '0' else '1') + h[1:]
        ct = bytearray(base64.b64decode(d['sealed']))
        ct[5] ^= 1
        for change in ({'mark': flip(d['mark'])}, {'salt': flip(d['salt'])}, {'nonce': flip(d['nonce'])},
                       {'rounds': d['rounds'] + 1}, {'sealed': base64.b64encode(ct).decode()}, {'sealed': ''},
                       {'sealed': base64.b64encode(ct[:20]).decode()}):
            self.refused('That is not the password', hot.unseal, json.dumps(d | change).encode(), PASSWORD)
        for change in ({'rounds': 1}, {'rounds': 10**12}, {'rounds': True}, {'rounds': '20000'}, {'rounds': -5}, {'kind': 'x'},
                       {'salt': ''}, {'salt': 7}, {'nonce': 'zz' * 12}, {'mark': None}, {'sealed': 3}, {'sealed': '?'}, {'more': 1}):
            start = time.monotonic()
            self.refused('is damaged', hot.unseal, json.dumps(d | change).encode(), PASSWORD)
            self.assertLess(time.monotonic() - start, 1)        # no number in it makes the app hang
        for n in range(0, len(raw), 7):
            self.refused('is damaged', hot.unseal, raw[:n], PASSWORD)
        for odd in (b'[]', b'null', b'\xff', b'[' * 100000, b'{}'):
            self.refused('is damaged', hot.unseal, odd, PASSWORD)

    def test_what_it_costs(self):
        with mock.patch.object(hot, 'ROUNDS', hot.ROUNDS * 100):
            start = time.process_time()
            raw = hot.seal(self.seed, PASSWORD)
            took = time.process_time() - start
        self.assertEqual(json.loads(raw)['rounds'], 1_200_000)
        self.assertGreater(took, 0.1)

    def test_passwords(self):
        for weak in ('', 'short', 'x' * 11, 'x' * 40, 'abababababababab'):
            with self.assertRaises(setup.SetupError):
                hot.keep(self.home, self.store, OLD, weak)
        self.assertIsNone(self.store.get('seed', '0'))
        self.assertEqual(hot.state(self.home, self.store), (hot.NONE, ''))

    def test_kept_and_nowhere_else(self):
        hot.keep(self.home, self.store, OLD, PASSWORD)
        replace.move(hot.open_it(self.store, PASSWORD), self.home, self.store)
        self.assertEqual(hot.state(self.home, self.store), (hot.HERE, hot.mark_of(self.seed)))
        for folder, _, files in os.walk(self.home):
            for f in files:
                with open(os.path.join(folder, f), 'rb') as g:
                    raw = g.read()
                if os.name == 'posix' and not f.endswith('.lock'):      # those are empty
                    self.assertEqual(os.stat(os.path.join(folder, f)).st_mode & 0o077, 0, f)
                for secret in (self.seed, E.ZOO.encode(), PASSWORD.encode(), b'wrong'):
                    for form in (secret, secret.hex().encode(), base64.b64encode(secret)):
                        self.assertNotIn(form, raw, f)

    def test_never_over_another(self):
        hot.keep(self.home, self.store, OLD, PASSWORD)
        raw = self.store.get('seed', '0')
        self.refused('not the words of the seed', hot.keep, self.home, self.store, E.LEGAL.split(), PASSWORD)
        self.refused('has a seed already', hot.check_free, self.home, self.store)
        self.assertEqual(self.store.get('seed', '0'), raw)
        hot.keep(self.home, self.store, OLD, 'another plain password')          # the same words: a new password
        self.refused('That is not the password', hot.open_it, self.store, PASSWORD)
        self.assertEqual(hot.open_it(self.store, 'another plain password').seed, self.seed)

    def test_the_words_bring_back_a_damaged_one(self):
        hot.keep(self.home, self.store, OLD, PASSWORD)
        for book in (True, False):
            with self.subTest(book=book):
                self.store.put('seed', '0', b'{"kind"')
                self.assertEqual(hot.state(self.home, self.store)[0], hot.DAMAGED)
                self.refused('damaged', hot.open_it, self.store, PASSWORD)
                if not book:        # both files are gone, and only the accounts tell whose this is
                    holder, save = replace._holder(hot.Seed(self.seed), self.home, self.store)
                    holder.signup({'context': 'a.example', 'challenge': '00' * P.CHALLENGE_LEN}, 'a.example')
                    save()
                    os.unlink(computers.Book(self.home).path)
                self.refused('not the words', hot.keep, self.home, self.store, E.LEGAL.split(), PASSWORD)
                hot.keep(self.home, self.store, OLD, PASSWORD)
                self.assertEqual(hot.state(self.home, self.store)[0], hot.HERE)
                if book:
                    replace.move(hot.Seed(self.seed), self.home, self.store)

    def test_stopped_while_it_is_kept(self):
        for step in range(3):
            with self.subTest(step=step):
                home, left = os.path.join(self.home, str(step)), [step]
                store, book = FileStore(home), computers.Book(home)
                book.seeds = ['11' * 8]     # of a device this computer had before
                book.save()

                def stops(real, left=left):
                    def f(*a, **k):
                        if not left[0]:
                            raise KeyboardInterrupt
                        left[0] -= 1
                        return real(*a, **k)
                    return f
                with mock.patch.object(computers.Book, 'save', stops(computers.Book.save)), \
                        mock.patch.object(store, 'put', stops(store.put)), self.assertRaises(KeyboardInterrupt):
                    hot.keep(home, store, OLD, PASSWORD)
                self.assertEqual(hot.state(home, store)[0], hot.HERE if step == 2 else hot.NONE)
                hot.keep(home, store, OLD, PASSWORD)
                self.assertEqual(hot.state(home, store)[0], hot.HERE)

    def test_not_beside_a_device(self):
        replace.move(Target(), self.home, self.store)
        self.refused('everyday key of a device', hot.keep, self.home, self.store, OLD, PASSWORD)
        self.store.delete('everyday', '0')      # and not the very seed of a device seen here
        self.refused('are on the device', hot.keep, self.home, self.store, E.LEGAL.split(), PASSWORD)
        self.assertIsNone(self.store.get('seed', '0'))

    def test_erased_from_the_disk(self):
        hot.keep(self.home, self.store, OLD, PASSWORD)
        path = os.path.join(self.home, 'seed-0.json')
        other = path + '.link'
        os.link(path, other)
        self.store.delete('seed', '0')
        with open(other, 'rb') as f:
            self.assertEqual(set(f.read()), {0})
        self.assertFalse(os.path.exists(path))


class Life(unittest.TestCase, T.Sites):
    """Accounts at several places over HTTP, all of them made with the seed on this computer."""

    def setUp(self):
        super().setUp()
        self.begin()

    def begin(self, names=NAMES):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.store = tmp.name, FileStore(tmp.name)
        self.seed = hot.keep(self.home, self.store, OLD, PASSWORD)
        self.seed.approved = []
        replace.move(self.seed, self.home, self.store)
        self.sign_ups(self.home, self.store, self.seed, *names)
        self.dev = Target()

    def state(self):
        return hot.state(self.home, self.store)[0]

    def tell(self, *names, seed=None):
        for name in names or hot.left(self.home)[0]:
            telling.sign(self.dev, self.home, self.store, name, seed or hot.open_it(self.store, PASSWORD))
            telling.send(self.home, self.store, name)

    def account(self, name) -> dict:
        (a,) = self.sites[name].accounts.values()
        return a

    def owner(self, name) -> list:
        return [k['curve'] for k in self.account(name)['keys']]

    def keys(self, name, seeds=NEW[:1]) -> list:
        return [K.owner_pubkey(s, 0, name).hex() for s in seeds]

    def list(self) -> S.Sites:
        return replace.open_list(self.store, S.read(self.home))

    def test_without_a_device(self):
        self.assertTrue(all(self.signs_in(n) for n in NAMES))
        replace.move(self.seed, self.home, self.store)          # a new everyday key
        self.assertEqual(self.state(), hot.HERE)
        for n in NAMES:
            telling.sign(self.seed, self.home, self.store, n)
        telling.send_all(self.home, self.store)
        self.assertEqual([self.generation(n) for n in NAMES], [1, 1, 1])
        self.assertTrue(all(self.signs_in(n) for n in NAMES))
        self.assertEqual(self.owner('a.example'), self.keys('a.example', [self.seed.seed]))

    def test_everything_moves(self):
        sites, now = S.Sites(), replace.current(self.home, self.store)
        e = sites.add('shop.example', now)['id']
        S.write(os.path.join(self.home, S.NAME), sites.seal(now.branches, 0, 0))
        replace.leave_computer(self.dev, self.home, self.store)
        self.assertEqual((self.state(), hot.left(self.home), hot.may_erase(self.home, self.store)), (hot.LEAVING, (list(NAMES), []), False))
        self.assertTrue(all(self.signs_in(n) for n in NAMES))       # with the key each place has
        self.assertEqual(replace.unfinished(self.home, self.store), 1)
        self.assertIn(e, self.list().entries)
        self.came.clear()
        self.tell('a.example')
        self.assertEqual(self.came, [('a.example', 'move')])
        with self.assertRaises(setup.SetupError):
            hot.erase(self.home, self.store)
        self.assertIsNotNone(self.store.get('seed', '0'))
        self.assertTrue(all(self.signs_in(n) for n in NAMES))
        self.tell()
        for n in NAMES:
            a = self.account(n)
            self.assertEqual((self.owner(n), a['generation'], a['swap_sequence']), (self.keys(n), 1, 1))
            self.assertTrue(self.signs_in(n))
            self.assertTrue(replace._holder(None, self.home, self.store)[0].known[n]['url'])
        self.assertTrue(hot.may_erase(self.home, self.store))
        hot.erase(self.home, self.store)
        self.assertEqual((self.state(), self.store.names('seed')), (hot.NONE, []))
        self.assertTrue(all(self.signs_in(n) for n in NAMES))
        # the old seed can do nothing any more, and the device all of it
        thief = SoftwareHolder([self.seed.seed], 0, 0)
        c = Client(replace._holder(None, self.home, self.store)[0].known['a.example']['url'])
        thief.known['a.example'] = replace._holder(None, self.home, self.store)[0].known['a.example'] | {
            'keys': [{'curve': k.hex(), 'hash': h.hex()} for k, h in [thief._slot_keys('a.example', 1)]]}
        self.assertFalse(c.post('replace', thief.replace(c.info(), 'a.example', 2)).get('ok'))
        self.assertFalse(c.post('signin', thief.signin(c.info(), 'a.example')).get('ok'))
        replace.move(self.dev, self.home, self.store)
        telling.sign(self.dev, self.home, self.store, 'a.example')
        telling.send(self.home, self.store, 'a.example')
        self.assertEqual(self.generation('a.example'), 2)

    def test_to_several_seeds(self):
        self.dev = Target(seeds=NEW, threshold=2)
        replace.leave_computer(self.dev, self.home, self.store)
        self.tell()
        self.assertEqual((self.owner('b.example'), self.account('b.example')['threshold']), (self.keys('b.example', NEW), 2))
        self.assertTrue(all(self.signs_in(n) for n in NAMES))

    def test_a_device_with_the_same_seed(self):
        before = {f: open(os.path.join(self.home, f), 'rb').read() for f in os.listdir(self.home)}
        for seeds in ([self.seed.seed], [NEW[0], self.seed.seed], [self.seed.seed, NEW[0]]):
            self.dev = Target(seeds=seeds, threshold=len(seeds))
            for act in (lambda: replace.leave_computer(self.dev, self.home, self.store),
                        lambda: replace.move(self.dev, self.home, self.store)):
                with self.assertRaises(setup.SetupError) as e:
                    act()
                self.assertIn('same seed', str(e.exception))
        gone = Target()         # as the seed that a new one replaced on it
        gone.seed_marks = lambda: (gone.marks, {1: hot.mark_of(self.seed.seed)})
        with self.assertRaises(setup.SetupError):
            replace.leave_computer(gone, self.home, self.store)
        self.assertEqual({f: open(os.path.join(self.home, f), 'rb').read() for f in os.listdir(self.home)}, before)

    def test_a_device_in_use_elsewhere(self):
        self.dev.carried = S.Sites().carry([K.everyday_branch(NEW[0], 0, 5)], 5)
        with self.assertRaises(setup.SetupError) as e:
            replace.leave_computer(self.dev, self.home, self.store)
        self.assertIn('another computer', str(e.exception))
        self.assertEqual(self.state(), hot.HERE)

    def test_refused_on_the_device(self):
        self.dev.no = DeviceError(USER_CANCELLED, 'no')
        with self.assertRaises(DeviceError):
            replace.leave_computer(self.dev, self.home, self.store)
        self.assertEqual((self.state(), get_everyday(self.store, 0)['generation']), (hot.HERE, 0))     # nothing has begun
        self.dev.no = None
        replace.leave_computer(self.dev, self.home, self.store)
        self.dev.no = DeviceError(USER_CANCELLED, 'no')
        with self.assertRaises(DeviceError):
            self.tell('a.example')
        self.assertEqual((telling.waiting(self.home), self.owner('a.example')), ({}, self.keys('a.example', [self.seed.seed])))
        self.assertTrue(self.signs_in('a.example'))

    def test_an_answer_that_was_lost(self):
        replace.leave_computer(self.dev, self.home, self.store)
        self.deaf = {('a.example', 'move'), ('b.example', 'move')}
        for n in 'a.example', 'b.example':
            with self.assertRaises(setup.SetupError):
                self.tell(n)
        self.deaf = set()
        self.assertEqual(self.owner('a.example'), self.keys('a.example'))       # it did move
        self.assertIn('a.example', hot.left(self.home)[0])                      # and nothing is taken for granted
        self.assertFalse(hot.may_erase(self.home, self.store))
        telling.send(self.home, self.store, 'a.example')
        self.assertTrue(self.signs_in('a.example'))
        # the everyday key is replaced before the other is sent again: what waits still tells where the account went
        replace.move(self.dev, self.home, self.store)
        self.assertEqual(telling.waiting(self.home), {'b.example': ''})
        self.tell('b.example')          # signed anew, for the newest key, which the place has to refuse
        self.assertTrue(self.signs_in('b.example'))
        self.assertEqual((self.generation('b.example'), hot.left(self.home)[0]), (1, ['c.example']))
        self.assertEqual({c for c, _, done in replace.told(self.home) if not done}, set(NAMES))
        telling.sign(self.dev, self.home, self.store, 'b.example')
        telling.send(self.home, self.store, 'b.example')
        self.assertEqual((self.generation('b.example'), self.signs_in('b.example')), (2, True))

    def test_a_thief_was_first(self):
        stolen, theirs = hot.open_it(self.store, PASSWORD), SoftwareHolder([NEW[2]], 0, 1)
        h, _ = replace._holder(stolen, self.home, self.store)
        c = Client(h.known['a.example']['url'])
        self.assertTrue(c.post('move', h.move(c.info(), 'a.example', theirs))['ok'])
        replace.leave_computer(self.dev, self.home, self.store)
        with self.assertRaises(setup.SetupError) as e:
            self.tell('a.example')
        self.assertIn('did not take the new key', str(e.exception))
        self.assertTrue(telling.waiting(self.home)['a.example'])
        self.tell('b.example', 'c.example')
        self.assertFalse(hot.may_erase(self.home, self.store))      # it is not taken for moved
        hot.leave_behind(self.home, 'nowhere.example')
        self.assertFalse(hot.may_erase(self.home, self.store))
        hot.leave_behind(self.home, 'a.example')
        self.assertEqual(hot.left(self.home), ([], ['a.example']))
        hot.erase(self.home, self.store)
        self.assertEqual(self.state(), hot.NONE)

    def test_a_place_that_says_it_moved_elsewhere(self):
        """One that lies is not believed about other keys than were signed for."""
        replace.leave_computer(self.dev, self.home, self.store)
        rec, real = self.sites['a.example'], self.sites['a.example'].handle

        def lies(name, body):
            if name == 'find':
                (a,) = rec.accounts.values()
                return {'accounts': [dict(a, account=next(iter(rec.accounts)), generation=5, swap_sequence=1)]}
            return {'ok': False, 'error': 'no'}
        rec.handle = lies
        with self.assertRaises(setup.SetupError):
            self.tell('a.example')
        rec.handle = real
        self.assertIn('a.example', hot.left(self.home)[0])
        self.tell('a.example')
        self.assertTrue(self.signs_in('a.example'))

    def test_contact_waits_for_the_move(self):
        replace.leave_computer(self.dev, self.home, self.store)
        r = {'action': 'contact', 'context': 'a.example', 'challenge': '00' * P.CHALLENGE_LEN, 'address': 'me@mail.example', 'sequence': 1}
        with self.assertRaises(setup.SetupError) as e:
            signing.sign(self.home, self.store, r, self.dev)
        self.assertIn('still has the key', str(e.exception))
        self.tell('a.example')
        self.assertEqual(signing.sign(self.home, self.store, r, self.dev)['sequence'], 1)

    def sign_up(self, name, dev=None):
        return signing.sign(self.home, self.store, {'action': 'signup', 'context': name, 'challenge': '00' * P.CHALLENGE_LEN,
                                                    'return': f'https://{name}/back'}, dev or self.dev)

    def known(self):
        with open(os.path.join(self.home, 'protocol-0.json')) as f:
            return json.load(f)['recognizers']

    def test_a_sign_up_does_not_count_as_a_move(self):
        """A place that has the account refuses another one, and the account is where it was."""
        before = self.known()['a.example']
        self.sign_up('a.example', self.seed)        # the same keys: nothing to lose
        self.assertEqual(self.known()['a.example'], dict(before, url='https://a.example'))
        cli.Home(self.home).save('protocol-0.json', {'recognizers': dict(self.known(), **{'a.example': before})})
        replace.leave_computer(self.dev, self.home, self.store)
        for name in NAMES:
            with self.assertRaises(setup.SetupError) as e:
                self.sign_up(name)
            self.assertIn('earlier keys', str(e.exception))
        self.assertEqual(hot.left(self.home)[0], sorted(NAMES))
        self.assertEqual(self.known()['a.example'], before)
        # given up, or refused: it may start anew
        hot.leave_behind(self.home, 'a.example')
        self.sign_up('a.example')
        self.assertEqual(hot.left(self.home)[0], ['b.example', 'c.example'])
        self.sites['b.example'].accounts.clear()
        with self.assertRaises(setup.SetupError):
            self.tell('b.example')
        body = self.sign_up('b.example')
        self.assertEqual([k['curve'] for k in body['keys']], self.keys('b.example'))
        self.assertEqual(hot.left(self.home)[0], ['c.example'])

    def test_the_accounts_are_not_written_down_any_more(self):
        replace.leave_computer(self.dev, self.home, self.store)
        os.unlink(os.path.join(self.home, 'protocol-0.json'))
        self.assertEqual(hot.left(self.home)[0], sorted(NAMES))
        self.assertFalse(hot.may_erase(self.home, self.store))

    def test_replaced_again_while_a_move_waits(self):
        """The place may take it later, and then its everyday key is the one named there."""
        replace.leave_computer(self.dev, self.home, self.store)
        telling.sign(self.dev, self.home, self.store, 'a.example', self.seed)
        first = get_everyday(self.store, 0)['generation']
        self.tell('b.example', 'c.example')
        replace.move(self.dev, self.home, self.store)
        self.tell('b.example', 'c.example')
        telling.send(self.home, self.store, 'a.example')
        self.assertEqual(self.generation('a.example'), first)
        self.assertTrue(self.signs_in('a.example'))

    def test_what_says_where_it_moved_is_damaged(self):
        replace.leave_computer(self.dev, self.home, self.store)
        self.tell()
        path = os.path.join(self.home, hot.MOVING)
        good = open(path).read()
        for bad in ('', '[]', '{}', 'null', '{"places": 3, "behind": []}', '{"places": [], "behind": []}', '{"places": {}}', '{"places": {}, "behind": [[]]}'):
            with open(path, 'w') as f:
                f.write(bad)
            self.assertFalse(hot.may_erase(self.home, self.store), bad)
            for context in 'a.example', 'b.example', 'c.example':       # none counts as moved, and there is a way on
                self.assertIn(context, hot.left(self.home)[0], bad)
                hot.leave_behind(self.home, context)
            self.assertEqual(hot.left(self.home), ([], ['a.example', 'b.example', 'c.example']), bad)
            self.assertTrue(hot.may_erase(self.home, self.store), bad)
        os.unlink(path)
        self.assertFalse(hot.may_erase(self.home, self.store))
        with open(path, 'w') as f:
            f.write(good)
        self.assertTrue(hot.may_erase(self.home, self.store))

    # -- stopped anywhere

    @contextlib.contextmanager
    def stops(self, at: int, after: bool):
        """The computer goes off at one of the writes, just before it or just after."""
        class Off(BaseException):
            pass
        count = []

        def wrap(real):
            def one(*a, **kw):
                count.append(1)
                if len(count) == at and not after:
                    raise Off
                out = real(*a, **kw)
                if len(count) == at:
                    raise Off
                return out
            return one
        with mock.patch.object(S, 'write', wrap(S.write)), mock.patch.object(computers, 'write', wrap(computers.write)), \
                mock.patch.object(FileStore, 'put', wrap(FileStore.put)), mock.patch.object(FileStore, 'delete', wrap(FileStore.delete)):
            try:
                yield count
            except Off:
                pass

    def go_on(self):
        """What the page offers, one after the other, until there is nothing left."""
        if self.state() in (hot.HERE, hot.BEGUN):
            replace.leave_computer(self.dev, self.home, self.store)
        for n in list(telling.waiting(self.home)):
            telling.send(self.home, self.store, n)
        self.tell()
        for n, _, done in replace.told(self.home):
            if not done:        # a key more was taken on the way
                telling.sign(self.dev, self.home, self.store, n)
                telling.send(self.home, self.store, n)
        if self.state() == hot.LEAVING:
            hot.erase(self.home, self.store)

    def test_stopped_at_every_write(self):
        for after in (False, True):
            at = 0
            while True:
                at += 1
                self.begin(NAMES[:2])
                sites, now = S.Sites(), replace.current(self.home, self.store)
                e = sites.add('shop.example', now)
                S.write(os.path.join(self.home, S.NAME), sites.seal(now.branches, 0, 0))
                with self.stops(at, after) as count:
                    self.go_on()
                with self.subTest(at=at, after=after):
                    if self.store.get('seed', '0') is None:     # never gone before the accounts are safe
                        self.assertEqual(self.owner('a.example') + self.owner('b.example'), self.keys('a.example') + self.keys('b.example'))
                    self.assertTrue(all(self.signs_in(n) for n in NAMES[:2] if self.owner(n) == [k['curve'] for k in telling.known(self.home, n)['keys']]))
                    self.go_on()
                    self.assertEqual(self.state(), hot.NONE)
                    for n in NAMES[:2]:
                        self.assertEqual(self.owner(n), self.keys(n))
                        self.assertTrue(self.signs_in(n))
                    how = self.list().entries[e['id']]['now']       # the password can still be made, and is due
                    self.assertEqual(replace.key_of(self.store, how), now.branches)
                    self.assertEqual(replace.unfinished(self.home, self.store), 1)
                if len(count) < at:
                    break
            self.assertGreater(at, 10)

    # -- more seeds

    def test_more_seeds(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home, store, dev = tmp.name, FileStore(tmp.name), Target()
        replace.move(dev, home, store)
        self.sign_ups(home, store, dev, *NAMES)
        self.dev, dev.seeds, dev.m = dev, NEW[:3], 2
        book = computers.Book(home)
        self.assertEqual(replace.compare(book, *dev.seed_marks()), replace.GROWN)
        self.assertTrue(self.signs_in('a.example'))
        replace.move(dev, home, store)
        self.assertEqual(replace.compare(computers.Book(home), *dev.seed_marks()), replace.SAME)
        self.assertTrue(all(self.signs_in(n) for n in NAMES))
        self.deaf = {('b.example', 'move')}
        for n in NAMES:
            telling.sign(dev, home, store, n)
        self.assertEqual([a for a in dev.approved if a[0] == 'move'], [('move', n) for n in NAMES])      # one approval for each
        with self.assertRaises(setup.SetupError):
            telling.send_all(home, store)
        self.deaf = set()
        telling.send_all(home, store)
        for n in NAMES:
            self.assertEqual((self.owner(n), self.account(n)['threshold'], self.generation(n)), (self.keys(n, NEW), 2, 1))
            self.assertTrue(self.signs_in(n))
        replace.move(dev, home, store)          # and from then on as ever
        telling.sign(dev, home, store, 'a.example')
        telling.send(home, store, 'a.example')
        self.assertEqual(self.generation('a.example'), 2)

    def test_another_everyday_key_than_the_one_here(self):
        """What a place is told is a key this computer can sign in with."""
        replace.leave_computer(self.dev, self.home, self.store)
        real = self.dev.move

        def other(*a, **kw):
            r = real(*a, **kw)
            r.everyday = K.everyday_pubkey(NEW[2], 0, 1, 'a.example')
            return r
        self.dev.move = other
        with self.assertRaises(setup.SetupError):
            self.tell('a.example')
        self.assertEqual(telling.waiting(self.home), {})


class InTheBrowser(unittest.TestCase):
    def test_no_password_is_asked_for_there(self):
        with tempfile.TemporaryDirectory() as home:
            store = FileStore(home)
            replace.move(hot.keep(home, store, OLD, PASSWORD), home, store)
            looked = []
            v = vault.Vault(home, 'files', ports=lambda: looked.append(1) or ['/dev/ttyACM0'], open_device=lambda p: looked.append(p))
            with self.assertRaises(S.SitesError) as e:
                v._ask('site', lambda dev: None)
            self.assertIn('Open the app', str(e.exception))
            self.assertEqual(looked, [])


@unittest.skipUnless(secp.native(), 'the signing library is not built')
class WithAnInbox(N.Program):
    locals().update({k: None for k in dir(N.Program) if k.startswith('test_')})

    def test_an_inbox_moves(self):
        self.dev = hot.keep(self.home, self.store, OLD, PASSWORD)
        p, link = self.mine()
        self.page(link, 'address', name='me', policy='open')
        self.send(subject='before')
        self.assertEqual(self.subjects(link), ['before'])
        seed, self.dev = self.dev, Target()
        replace.leave_computer(self.dev, self.home, self.store)
        self.assertEqual(self.subjects(link), ['before'])
        # the line breaks once after the inbox took it, and it is told again
        real, broke = p.post, []

        def post(name, body):
            out = real(name, body)
            if name == 'move' and not broke:
                broke.append(1)
                raise OSError
            return out
        p.post = post
        with self.assertRaises(setup.SetupError):
            replace.tell(self.dev, self.home, self.store, I.DOMAIN, p, seed)
        self.assertEqual(hot.left(self.home), ([I.DOMAIN], []))
        replace.tell(self.dev, self.home, self.store, I.DOMAIN, p, seed)
        link = p.yours(self.home, self.store, *replace.kept(self.store))
        self.assertEqual(hot.left(self.home), ([], []))
        self.send(subject='after')
        self.assertEqual(self.subjects(link), ['after', 'before'])
        hot.erase(self.home, self.store)
        self.assertEqual(self.page(link, 'address', name='you', policy='held')['addresses'], {'me': 'open', 'you': 'held'})
        self.assertIn(('text', I.DOMAIN), self.dev.approved)


@unittest.skipUnless(V.window and secp.native(), 'PySide6-Essentials or the signing library is not here')
class Page(A.Page):
    locals().update({k: None for k in dir(A.Page) if k.startswith('test_')})
    NAMES = NAMES
    sign_ups, heard, signs_in, generation = T.Sites.sign_ups, T.Sites.heard, T.Sites.signs_in, T.Sites.generation

    def start(self):
        self.device, self.store = Target(), FileStore(self.home)
        self.open(open_device=lambda path: self.device)

    def begin_hot(self, *names):
        """With the seed here already, and accounts at some places."""
        seed = hot.keep(self.home, FileStore(self.home), OLD, PASSWORD)
        seed.approved = []
        replace.move(seed, self.home, FileStore(self.home))
        self.sign_ups(self.home, FileStore(self.home), seed, *names)
        self.start()
        self.key.show()
        self.settle('here')

    def settle(self, state=None, seconds=30):
        V.wait(60)
        self.until(lambda: not self.key.busy and not self.hot.busy and state in (None, self.key.state), seconds)
        V.wait(80)

    hot = property(lambda self: self.key.hot)

    def picture(self, name):
        super().picture(name)
        size = self.win.width(), self.win.height()
        self.win.setProperty('width', 860)
        self.win.setProperty('height', 560)
        V.wait(80)
        for i in self.shown('text'):        # nothing runs out at the sides either
            left, right = (i.mapToScene(V.QPointF(x, 0)).x() for x in (0, i.width()))
            self.assertTrue(-1 <= left and right <= 861, (name, i.property('text'), left, right))
        super().picture(name + '-small')
        self.win.setProperty('width', size[0])
        self.win.setProperty('height', size[1])
        V.wait(80)

    def fields(self):
        return [i for i in self.shown('placeholderTextColor')]

    def type(self, *texts):
        fields = self.fields()
        self.assertEqual(len(fields), len(texts))
        for field, text in zip(fields, texts):
            self.bring(field)
            field.forceActiveFocus()
            for c in text:
                V.QTest.keyClick(self.win, c)

    def says(self) -> str:
        return '\n'.join(str(i.property('text')) for i in self.shown('text')) + '\n'.join(
            i.property('plainText') for i in self.shown('plainText'))

    def password(self, text=PASSWORD):
        self.until(lambda: self.hot.asking)
        self.assertEqual(self.fields(), [])         # first what is signed
        self.assertFalse(self.shown('text', 'Yes, go on')[0].isEnabled())       # not under a click meant for something else
        V.wait(900)
        self.click('Yes, go on')
        self.type(text)
        self.click('Sign')
        self.settle()

    def nowhere_in_the_window(self, *secrets):
        """No text or property of anything in the window or its models has it."""
        for thing in [*V.items(self.win.contentItem()), self.hot, self.key, self.model, self.approvals]:
            m = thing.metaObject()
            for i in range(m.propertyCount()):
                value = str(m.property(i).read(thing)) if m.property(i).typeName() in ('QString', 'QVariantList', 'QVariant') else ''
                for secret in secrets:
                    self.assertNotIn(secret, value, (m.className(), m.property(i).name()))

    def test_starting_without_a_device(self):
        self.start()
        self.picture('hot-welcome')
        self.click('Start without a device')
        self.assertIn('strongly recommended', self.says())
        self.picture('hot-warn')
        self.click('Make the words')
        chosen = list(self.hot.words)
        self.assertEqual((len(chosen), K.mnemonic_valid(' '.join(chosen))), (24, True))
        self.picture('hot-words')
        with mock.patch.object(hot, 'some_places', lambda: [2, 7, 11, 23]):
            self.click('I have written them down')
        self.assertEqual(list(self.hot.words), [])
        self.type(chosen[2], chosen[7], 'zoo' if chosen[11] != 'zoo' else 'abandon', chosen[23])
        self.click('Continue')
        self.assertEqual((self.hot.step, self.hot.error), ('confirm', 'Not the same as on the page before: word 12.'))
        self.picture('hot-confirm')
        self.click('Show the words again')
        self.assertEqual(list(self.hot.words), chosen)      # the same ones
        with mock.patch.object(hot, 'some_places', lambda: [0, 1, 2, 3]):
            self.click('I have written them down')
        self.type(*chosen[:4])
        self.click('Continue')
        self.assertEqual(self.hot.step, 'password')
        self.type('too short', 'too short')
        self.click('Keep the seed here')
        self.assertIn('at least 12', self.hot.error)
        self.type(PASSWORD, PASSWORD + 'x')
        self.click('Keep the seed here')
        self.assertIn('not the same', self.hot.error)
        self.picture('hot-password')
        self.type(PASSWORD, PASSWORD)
        self.click('Keep the seed here')
        self.settle('here')
        self.assertEqual((self.hot.step, self.key.everydayNumber, self.key.error), ('', 1, ''))
        self.assertEqual(hot.open_it(self.store, PASSWORD).seed, K.bip39_seed(' '.join(chosen)))
        self.assertIn('strongly recommended', self.says())
        self.picture('hot-page')
        self.nowhere_in_the_window(PASSWORD, ' '.join(chosen[:3]), chosen[0] + "', '" + chosen[1])
        self.assertEqual(self.device.calls, [])
        # the warning stays while the rest is scrolled
        scroll = [i for i in self.shown('contentHeight') if i.property('contentHeight') > i.height()][0]
        scroll.setProperty('contentY', scroll.property('contentHeight') - scroll.height())
        V.wait(100)
        self.assertTrue(self.shown('text', self.hot.warning))
        self.picture('hot-page-end')

    def test_no_other_way_in(self):
        """The words are typed in here, and the password is asked for as well."""
        self.begin_hot('a.example')
        rec, ways = self.sites['a.example'], self.key.ways
        rec.trial_days = 30
        self.click('Other ways in')
        self.click('Ask the site')
        self.settle()
        self.assertTrue(ways.needsWords)
        self.assertFalse(ways.typed(E.LEGAL))
        self.assertIn('another seed', ways.error)
        self.picture('hot-ways')
        self.assertTrue(ways.typed(E.ZOO))
        self.nowhere_in_the_window(E.ZOO)
        V.wait(80)                                  # the field for the words is gone, and the button is where that was
        self.click('Allow no other way in')
        self.password()
        (account,) = rec.accounts
        self.assertEqual((self.key.error, ways.only, rec.only_keys(account)), ('', True, True))
        self.picture('hot-ways-none')

    def test_the_words_of_an_earlier_one(self):
        self.start()
        self.click('Start without a device')
        self.click('I have words already')
        self.assertFalse(self.shown('text', 'Continue')[0].isEnabled())
        self.hot.entered(E.ZOO, False)          # nobody said that they are used nowhere else
        self.assertEqual(self.hot.step, 'enter')
        self.hot.entered('zoo ' * 12, True)
        self.assertIn('do not belong together', self.hot.error)
        (area,) = [i for i in self.shown('selectedTextColor') if i.height() > 60]
        area.forceActiveFocus()
        for c in E.ZOO:
            V.QTest.keyClick(self.win, c)
        V.QTest.keyClick(self.win, V.Qt.Key_A, V.Qt.ControlModifier)
        self.assertEqual(area.property('selectedText'), '')         # nothing to copy
        self.assertFalse(self.shown('text', 'Continue')[0].isEnabled())
        (box,) = [i for i in self.shown('checkable') if i.isVisible()]
        V.QTest.mouseClick(self.win, V.Qt.LeftButton, V.Qt.NoModifier, self.middle(box))
        self.picture('hot-enter')
        self.click('Continue')
        self.assertEqual(self.hot.step, 'password')
        self.type(PASSWORD, PASSWORD)
        self.click('Keep the seed here')
        self.settle('here')
        self.assertEqual(hot.open_it(self.store, PASSWORD).seed, K.bip39_seed(E.ZOO))
        # a new password, by the words
        self.click('Choose a new password')
        self.hot.entered(E.LEGAL, True)
        self.assertIn('not the words', self.hot.error)
        self.hot.entered(E.ZOO, False)
        self.type('a second plain password', 'a second plain password')
        self.click('Keep the seed here')
        self.settle('here')
        self.assertEqual(hot.open_it(self.store, 'a second plain password').seed, K.bip39_seed(E.ZOO))

    def test_not_beside_a_device(self):
        replace.move(Target(), self.home, FileStore(self.home))
        self.start()
        self.click('Start without a device')
        self.assertIn('everyday key of a device', self.hot.error)
        self.assertFalse(self.shown('text', 'Make the words')[0].isEnabled())
        self.assertFalse(self.shown('text', 'I have words already')[0].isEnabled())
        self.hot.newWords()
        self.hot.enterWords()
        self.assertEqual(self.hot.step, 'warn')
        self.click('Cancel')
        self.assertEqual(self.hot.step, '')

    def test_at_a_site(self):
        """Registering, signing in and giving an address, in the browser and the window."""
        self.begin_hot()
        self.app_url = f'http://127.0.0.1:{self.approvals._server.server_address[1]}'
        self.base, self.browser = self.site(), test_web.Browser()
        out = self.waits(self.ask()[1])
        self.until(lambda: self.approvals.asking)
        self.assertEqual(self.approvals.title, f'Sign in to {self.shop.rec.context}?')
        self.approvals.deny(self.approvals.question)
        self.until(lambda: out)
        ctx = self.shop.rec.context
        request = {'action': 'signup', 'context': ctx, 'challenge': self.shop.rec.info()['challenge'], 'return': self.base + '/x',
                   'address': None, 'sequence': None}
        q = self.approvals._desk.ask(request)
        q.watched = 1
        self.until(lambda: self.approvals.asking)
        self.assertIn('password of the seed', self.says())
        V.wait(900)
        self.picture('hot-approve')
        self.click('Approve')
        self.until(lambda: self.hot.asking)
        for text in ('Create an account at', ctx, 'generation #0', request['challenge']):
            self.assertIn(text, self.says())
        self.picture('hot-sign')
        V.wait(900)
        self.click('Yes, go on')
        self.picture('hot-sign-password')
        self.type('not the password')
        self.click('Sign')
        self.settle()
        self.assertEqual((self.hot.error, self.hot.asking, q.state), ('That is not the password.', True, A.A.WAITING))
        self.type(PASSWORD)
        self.click('Sign')
        self.until(lambda: q.state == A.A.SIGNED)
        self.assertTrue(self.shop.rec.signup(q.body)['ok'])
        self.settle('here')
        self.assertEqual([p['name'] for p in self.key.places], [ctx])
        self.nowhere_in_the_window(PASSWORD)
        # one that is given up: the question stays, and is denied for itself
        q = self.approvals._desk.ask(dict(request, action='contact', address='me@mail.example', sequence=1))
        q.watched = 1           # its page is open, or it would be over after four seconds
        self.until(lambda: self.approvals.asking)
        self.approvals.approve(self.approvals.question)
        self.until(lambda: self.hot.asking)
        self.assertIn('me@mail.example', self.says())
        self.click('Cancel')
        self.settle()
        self.assertEqual((q.state, self.key.working, self.key.error), (A.A.WAITING, False, 'Not approved. Nothing was changed.'))
        # a forgotten password: the words are over the question, which waits
        V.wait(900)
        self.click('Approve')
        self.until(lambda: self.hot.asking)
        V.wait(900)
        self.click('Yes, go on')
        self.click('I forgot it')
        self.assertEqual((self.hot.step, self.hot.asking, self.key.working), ('enter', False, False))
        self.hot.entered(E.ZOO, False)
        self.type('a second plain password', 'a second plain password')
        self.click('Keep the seed here')
        self.settle('here')
        self.assertEqual((self.hot.step, q.state), ('', A.A.WAITING))
        self.until(lambda: self.shown('text', 'Deny'))
        self.click('Deny')
        self.assertEqual(q.state, A.A.DENIED)

    def test_the_password_takes_nothing_else_along(self):
        """What is refused is not done by the password that comes later."""
        self.begin_hot('a.example')
        done = []
        self.key.ask('site', lambda dev: done.append('first'), [('x', 'first')])
        self.assertTrue(self.key.working)
        self.key.ask('site', lambda dev: done.append('second'), [('x', 'second')])      # while the first is on the screen
        self.assertEqual([l['value'] for l in self.hot.shows], ['first'])
        self.hot.refuse()
        self.hot.approve(PASSWORD)
        self.settle()
        self.assertEqual(done, [])
        self.key.ask('site', lambda dev: done.append('third'), [('x', 'third')])
        with mock.patch.object(hot, 'open_it', lambda store, p, real=hot.open_it: (time.sleep(0.3), real(store, p))[1]):
            self.hot.approve(PASSWORD)
            self.hot._asked = None          # it went away while the password was tried
            self.settle()
        self.assertEqual(done, [])

    def test_a_phone(self):
        self.begin_hot()
        store = FileStore(self.home)
        now, sites = replace.current(self.home, store), S.Sites()
        sites.add('shop.example', now, 'me@mail.example')
        S.write(os.path.join(self.home, S.NAME), sites.seal(now.branches, 0, now.generation))
        shown = []
        real = qr.pictures
        with mock.patch.object(qr, 'pictures', lambda text: shown.append(text) or real(text)):
            self.click('Connect a phone')
            self.until(lambda: self.hot.asking)
            self.assertIn('Give a phone\nthe everyday key', self.says())
            self.click('Cancel')                    # nothing comes without the password
            self.settle()
            self.assertEqual((shown, self.hot.codes, self.hot.characters), ([], [], ''))
            self.click('Connect a phone')
            self.password()
            self.until(lambda: self.hot.codes)
            self.assertEqual(self.hot.characters, '')       # not while the code can be seen
            kept = self.hot._code['characters']
            self.nowhere_in_the_window(kept, kept.replace(' ', ''))
            self.picture('hot-phone-code')
            self.click('The phone has read it')
        self.assertEqual(self.hot.codes, [])
        self.assertEqual(self.hot.characters, kept)
        self.assertRegex(kept, '^([A-HJ-NP-Z2-9]{4} ){2}[A-HJ-NP-Z2-9]{4}$')
        self.assertIn(kept, self.says())
        self.picture('hot-phone-characters')
        (text,) = shown
        self.assertNotIn(kept.replace(' ', ''), text)
        d = json.loads(text)
        key = hashlib.pbkdf2_hmac('sha512', kept.replace(' ', '').encode(), bytes.fromhex(d['salt']), d['rounds'], 32)
        carried = base64.b64decode(d['list'])
        head = '|'.join([d['kind'], d['salt'], str(d['rounds']), d['nonce'], hashlib.sha256(carried).hexdigest()]).encode()
        inside = json.loads(aead.decrypt(key, bytes.fromhex(d['nonce']), head, base64.b64decode(d['sealed'])))
        self.assertEqual(inside, {'keys': [[now.generation, [[c.hex(), k.hex()] for c, k in now.branches]]], 'seeds': now.marks})
        self.assertEqual(S.Sites.carried(carried, now.branches).inside(), sites.inside())
        self.click('Make a new key')        # somebody may have seen both
        self.assertEqual(self.hot.characters, '')
        self.shown('text', 'Make a new one')
        self.picture('hot-phone-new-key')
        self.click('Cancel')
        self.click('Connect a phone')       # another code, other characters, and nobody waits for the first
        self.password()
        self.until(lambda: self.hot.codes)
        self.hot._code_ends.setInterval(1)
        self.hot._code_ends.start()
        self.until(lambda: not self.hot.codes)
        self.assertNotIn(self.hot.characters, ('', kept))
        self.click('Done')
        self.assertEqual((self.hot.characters, self.hot._code), ('', {}))

    def test_a_long_list_for_a_phone(self):
        self.begin_hot()
        store = FileStore(self.home)
        now, sites = replace.current(self.home, store), S.Sites()
        for i in range(1500):
            sites.add(f'{hashlib.sha256(bytes([i % 256, i >> 8])).hexdigest()[:30]}.example', now, f'{i}@mail.example')
        S.write(os.path.join(self.home, S.NAME), sites.seal(now.branches, 0, now.generation))
        text, fits = phone.code(self.home, store, phone.characters())
        self.assertEqual((fits, json.loads(text)['list']), (False, ''))
        self.hot._on_coded(json.dumps({'codes': [], 'characters': 'ABCD EFGH 2345', 'fits': fits}))
        V.wait(80)
        self.assertIn('too long for the code', self.says())
        self.picture('hot-phone-long')
        self.hot.closeCharacters()

    def test_passwords_without_a_device(self):
        self.begin_hot()
        self.win.setProperty('tab', 'passwords')
        self.settle()
        self.until(lambda: not self.passwords.busy)
        self.click('Add a site')
        self.assertEqual(self.shown('text', 'Sync'), [])
        self.assertNotIn('device only', self.says())
        self.picture('hot-passwords')
        self.passwords.add('shop.example', '', False)
        self.until(lambda: not self.passwords.busy and self.passwords.sites)
        entry = self.passwords.chosen
        self.passwords.show(entry)
        self.until(lambda: self.passwords.revealedText and not self.passwords.busy)
        self.passwords.setDeviceOnly(entry, True)       # as a copy of a list from elsewhere may have it
        self.until(lambda: not self.passwords.busy)
        self.passwords.copy(entry)
        self.until(lambda: self.key.error)
        self.assertEqual((self.key.error, self.hot.asking), ('This needs a device.', False))

    def test_moving_to_a_device(self):
        self.begin_hot(*NAMES)
        StoreHolder(self.store).save(bytes.fromhex(D.A), b's' * 32)     # it was set up here
        self.device = Target(seeds=[K.bip39_seed(E.ZOO)])
        self.found = ['/dev/ttyACM0']
        V.wait(1000)
        self.assertEqual((self.device.calls, self.key.state), ([], 'here'))     # one that is plugged in is left alone here
        self.click('Move to a device')
        self.settle('unlocked')
        self.assertIn('same seed', self.says().lower())
        self.assertEqual(self.shown('text', 'Move to this device'), [])
        self.picture('hot-twin')
        self.key.replaceEveryday()
        self.settle()
        self.assertIn('same seed', self.key.error)
        self.assertEqual(hot.state(self.home, self.store)[0], hot.HERE)
        self.click('Not now')
        self.settle('here')
        self.found = []
        self.click('Move to a device')
        self.settle('none')
        self.picture('hot-leaving')
        self.click('Set up a new device')
        self.assertEqual(self.model.name, 'welcome')
        self.assertEqual(self.shown('text', 'Start without a device'), [])
        self.click('I already have one')
        self.device, self.found = Target(), ['/dev/ttyACM0']
        self.until(lambda: self.key.state == 'unlocked')
        self.settle()
        self.picture('hot-move')
        self.key.ask('site', lambda dev: self.fail('signed'), [])
        self.assertIn('has to wait', self.key.error)
        self.assertFalse(self.hot.asking)
        V.QTest.mouseClick(self.win, V.Qt.LeftButton, V.Qt.NoModifier, self.middle(
            [b for b in self.shown('text', 'Move to this device') if b.property('plain') is not None][0]))
        self.settle('unlocked')
        self.assertEqual((self.key.error, self.key.everydayNumber, list(self.hot.left)), ('', 2, list(NAMES)))
        self.assertEqual({p['due'] for p in self.key.places}, {'here'})
        self.picture('hot-moving')
        self.key.tell('a.example')
        self.until(lambda: self.hot.asking)
        self.assertIn('a.example', self.says())
        self.password()
        self.until(lambda: list(self.hot.left) == ['b.example', 'c.example'])
        self.settle()
        self.assertEqual(self.key.error, '')
        self.assertTrue(self.signs_in('a.example'))
        # the app is closed, and goes on where it was
        self.key.hide()
        self.key._info = {}
        self.key.show()
        self.settle('unlocked')
        self.assertEqual((list(self.hot.left), self.hot.erasable), (['b.example', 'c.example'], False))
        self.assertEqual(self.shown('text', 'Erase the old seed'), [])
        self.key.tellAll(True)
        self.password()
        self.settle()
        self.assertEqual((sorted(p['due'] for p in self.key.places), len(self.hot.left)), (['', 'waiting', 'waiting'], 2))
        self.key.send('b.example')
        self.until(lambda: list(self.hot.left) == ['c.example'])
        self.settle()
        self.sites['c.example'].handle = lambda *a: {'ok': False, 'error': 'closed for good'}
        self.key.send('c.example')
        self.until(lambda: self.key.error)
        self.settle()
        self.assertEqual((self.hot.erasable, list(self.hot.left)), (False, ['c.example']))
        self.picture('hot-one-left')
        self.click('Leave it behind')
        self.click('Its account may be lost. Leave it?')
        V.wait(700)      # not with a double click
        self.assertEqual(list(self.hot.left), ['c.example'])
        self.click('Its account may be lost. Leave it?')
        self.until(lambda: self.hot.erasable)
        self.assertEqual(list(self.hot.behind), ['c.example'])
        self.assertIn('Left behind: c.example', self.says())
        self.picture('hot-erase')
        self.click('Erase the old seed')
        V.wait(100)
        self.click('Erase it for good')
        V.wait(700)
        self.assertIsNotNone(self.store.get('seed', '0'))
        self.click('Erase it for good')
        self.settle()
        self.assertEqual((self.hot.error, self.store.get('seed', '0'), self.hot.moving), ('', None, False))
        self.key.look()
        self.settle('unlocked')
        self.assertEqual([p['due'] for p in self.key.places if p['name'] == 'c.example'], ['lost'])
        self.assertTrue(self.signs_in('a.example') and self.signs_in('b.example'))
        self.picture('hot-erased')

    def test_a_damaged_record(self):
        self.begin_hot('a.example')
        self.store.put('seed', '0', b'{')
        self.key.show()
        self.key.look()
        self.settle('here')
        self.until(lambda: self.hot.damaged)
        self.picture('hot-damaged')
        self.click('Enter the words')
        self.hot.entered(E.ZOO, False)
        self.hot.make(PASSWORD, PASSWORD)
        self.settle('here')
        self.assertFalse(self.hot.damaged)
        self.assertEqual(hot.open_it(self.store, PASSWORD).seed, K.bip39_seed(E.ZOO))

    def test_more_seeds_on_the_device(self):
        store, self.device = FileStore(self.home), Target()
        replace.move(self.device, self.home, store)
        self.sign_ups(self.home, store, self.device, *NAMES)
        dev = self.device
        self.start()
        self.device, dev.seeds, dev.m = dev, NEW[:3], 2
        StoreHolder(store).save(bytes.fromhex(D.A), b'a' * 32)
        self.found = ['/dev/ttyACM0']
        self.key.show()
        self.settle('unlocked')
        self.assertTrue(self.key.seedsAdded)
        self.assertIn('More seeds', self.says())
        self.picture('more-seeds')
        self.click('Continue with all the seeds')
        self.settle('unlocked')
        self.assertIn('Finish these before a seed on the device is replaced', self.says())
        self.picture('more-seeds-left')
        self.key.tellAll(False)
        self.settle()
        self.assertEqual((self.key.error, {p['due'] for p in self.key.places}, self.hot.asking), ('', {''}, False))
        self.assertTrue(all(self.signs_in(n) for n in NAMES))
        (a,) = self.sites['a.example'].accounts.values()
        self.assertEqual((len(a['keys']), a['threshold']), (3, 2))
        self.assertNotIn('Finish these', self.says())


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
class WithADevice(unittest.TestCase, T.Sites):
    """The real firmware as the one the accounts move to."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.store = tmp.name, FileStore(tmp.name)
        self.set_up(E.LEGAL)

    def set_up(self, text):
        with connect() as dev:
            dev.call('debug_clean_reset')
            dev.debug_set_mnemonic(text)

    def test_the_same_keys_from_the_same_words(self):
        for text in (E.LEGAL, E.ZOO, E.LONG):
            self.set_up(text)
            seed = hot.Seed(K.bip39_seed(' '.join(hot.typed_words(text))))
            with connect() as dev:
                self.assertEqual(dev.seed_marks(), seed.seed_marks())
                self.assertEqual([tuple(map(bytes, b)) for b in dev.get_everyday_branches(3, 0)], seed.get_everyday_branches(3))
                self.assertEqual(tuple(dev.get_owner_keys('a.example', 0, 1)), SoftwareHolder([seed.seed])._slot_keys('a.example', 1))

    def test_moving_to_it(self):
        seed = hot.keep(self.home, self.store, OLD, PASSWORD)
        seed.approved = []
        replace.move(seed, self.home, self.store)
        self.sign_ups(self.home, self.store, seed, *NAMES)
        self.set_up(E.ZOO)
        with connect() as dev:
            with self.assertRaises(setup.SetupError):
                replace.leave_computer(dev, self.home, self.store)
        self.assertEqual(hot.state(self.home, self.store)[0], hot.HERE)
        self.set_up(E.LEGAL)
        with connect() as dev:
            replace.leave_computer(dev, self.home, self.store)
            self.assertEqual(get_everyday(self.store, 0)['generation'], 1)
            self.assertTrue(all(self.signs_in(n) for n in NAMES))
            if not hasattr(dev, 'move'):        # this firmware cannot sign one yet: refused, and nothing is lost
                with self.assertRaises(setup.SetupError):
                    telling.sign(dev, self.home, self.store, 'a.example', seed)
                self.assertEqual((telling.waiting(self.home), hot.left(self.home)), ({}, (list(NAMES), [])))
                self.assertTrue(self.signs_in('a.example'))
                self.skipTest('the firmware has no authority_move')
            for n in NAMES:
                telling.sign(dev, self.home, self.store, n, seed)
        telling.send_all(self.home, self.store)
        for n in NAMES:
            (a,) = self.sites[n].accounts.values()
            self.assertEqual([k['curve'] for k in a['keys']], [K.owner_pubkey(NEW[0], 0, n).hex()])
            self.assertTrue(self.signs_in(n))
        hot.erase(self.home, self.store)


if __name__ == '__main__':
    unittest.main()
