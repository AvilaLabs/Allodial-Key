"""One approval that tells many contacts of new keys (docs/PROTOCOL.md section 15), against the software device.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device_contacts

Every row is read as the contact reads it, with what they got on the first day.  Needs a debug build.
"""

import os
import unittest

from authority import contacts as C
from authority import keys as K
from authority import protocol as P
from authority.device import DeviceError
from authority.secp import ae_host_commit, schnorr_sign
from tests.test_device import BAD_PARAMETERS, connect
from tests.test_device_keyset import MNEMONICS, SEEDS, SPARE

CHAT, PAY, FILE = C.NAMES
PROTOCOL_ERROR = -32001


def people(n, some=(CHAT, PAY, FILE)):
    return {f'friend{i:03}/k7q2m4xa': [w for j, w in enumerate(some) if (i % 7 + 1) >> j & 1] for i in range(n)}


class ManyContacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.dev = connect()
            cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def load(self, n=1, m=1, old=()):
        self.seeds = SEEDS[:n]
        self.dev.debug_set_mnemonic(MNEMONICS[0], mnemonics=MNEMONICS[1:n], threshold=m, old=old)

    def mine(self, generation=1, wallets=C.NAMES, **k):
        return {w: C.Mine(generation, [K.everyday_branch(s, w, generation) for s in self.seeds],
                          {i: self.dev.get_contacts_key(w, i) for i in range(1, len(self.seeds) + 1)}, **k) for w in wallets}

    def had(self, names, seeds, threshold=1, **k):
        return {C.NAMES[w] + n: C.Contact(w, C.NAMES[w] + n, threshold, C.entry(seeds, w, C.NAMES[w] + n), **k)
                for n, ws in names.items() for w in ws}

    def check(self, got, had, generation, threshold=1, sequence=None):
        for context, row in got.items():
            have = had[context]
            key = K.EverydayKey.of([K.everyday_branch(s, have.wallet, generation) for s in self.seeds], context).public
            want = have._replace(generation=generation, everyday=key) if sequence is None else C.Contact(
                have.wallet, context, threshold, C.entry(self.seeds, have.wallet, context), generation, sequence, key)
            self.assertEqual(C.check(row, have), want)
            kept = C.Kept()
            self.assertEqual([kept.take(context, some, have) for some in C.split(row)][-1], want)

    def alive(self):
        self.assertIn('JADE_VERSION', self.dev.version_info())

    def test_the_key_of_a_wallet_with_contacts(self):
        self.load(3, 2)
        for w in C.NAMES:
            for i, s in enumerate(self.seeds, 1):
                self.assertEqual(self.dev.get_contacts_key(w, i), (*K.watchonly_key(s, w), C.hash_owner_key(s, w).public))
        for w in 0, 5, CHAT + 1:
            self.assertNotIn('hash_owner', self.dev.call('authority_get_watchonly', {'wallet': w} if w else {}))

    def test_new_keys_for_everybody(self):
        self.load()
        names = people(23)
        had = self.had(names, self.seeds)
        got = dict(C.tell(self.dev, names, self.mine()))
        self.assertEqual(set(got), set(had))
        self.check(got, had, 1)
        # one person in one wallet
        got = dict(C.tell(self.dev, {'ben/k7q2m4xa': [PAY]}, self.mine(4, [PAY])))
        self.assertEqual(list(got), ['pay/ben/k7q2m4xa'])
        self.check(got, self.had({'ben/k7q2m4xa': [PAY]}, self.seeds), 4)

    def test_several_seeds(self):
        self.load(3, 2)
        names = people(17)
        had = self.had(names, self.seeds, 2)
        for slots in (1, 2), (3, 1):
            got = dict(C.tell(self.dev, names, self.mine(), slots))
            self.assertEqual(set(got), set(had))
            self.check(got, had, 1)

    def test_a_replaced_seed_still_signs(self):
        """What the contacts have is the list from before a seed was replaced"""
        self.load(2, 2, old=[(1, SPARE)])
        before = [K.bip39_seed(SPARE), self.seeds[1]]
        names = people(4)
        mine = self.mine(2)
        for w, m in mine.items():
            m.seeds[1] = *K.watchonly_key(before[0], w), C.hash_owner_key(before[0], w).public
        self.check(dict(C.tell(self.dev, names, mine, (1, 2), (1,))), self.had(names, before, 2), 2)
        # and a move takes it out
        gone = {w: {1: m.seeds[1]} for w, m in mine.items()}
        had = self.had(names, before, 2)
        got = dict(C.tell(self.dev, names, self.mine(3, sequence=1), before=(
            {c: (h.threshold, h.owners) for c, h in had.items()}, 2, gone, ())))
        self.assertEqual(set(got), set(had))
        self.check(got, had, 3, 2, 1)

    def test_a_move_with_the_old_words(self):
        self.load(3, 2)
        typed = [K.bip39_seed(MNEMONICS[4])]
        names = people(30)          # 90 rows, so the lists take three messages
        names = {n: list(C.NAMES) for n in names}
        had = self.had(names, typed, generation=9, sequence=2)
        lists = {c: (h.threshold, h.owners) for c, h in had.items()}
        got = dict(C.tell(self.dev, names, self.mine(1, sequence=3), before=(lists, 2, {}, typed)))
        self.assertEqual(set(got), set(had))
        self.check(got, had, 1, 2, 3)
        with self.assertRaises(C.RowError):         # nobody here can sign for what they have
            dict(C.tell(self.dev, names, self.mine(1, sequence=3), before=(lists, 2, {}, ())))

    def test_the_most_names(self):
        self.load()
        names = {('n%03d/' % i).ljust(39, 'x'): list(C.NAMES) for i in range(128)}
        had = self.had(names, self.seeds)
        got = dict(C.tell(self.dev, names, self.mine()))
        self.assertEqual(len(got), 384)
        self.check(dict(list(got.items())[::29]), had, 1)

    def params(self, names=(('ben/k7q2m4xa', 2),), wallets=None, n=1, **k):
        return dict({'names': [list(x) if isinstance(x, tuple) else x for x in names],
                     'wallets': wallets if wallets is not None else [{'wallet': PAY, 'generation': 1}],
                     'ae_host_commitments': [ae_host_commit(bytes(32))] * n}, **k)

    def refused(self, why, **k):
        with self.subTest(why=why, k=str(k)[:200]):
            with self.assertRaises(DeviceError) as cm:
                self.dev.call('authority_replace_many', self.params(**k))
            self.assertEqual((cm.exception.code, cm.exception.message), (BAD_PARAMETERS, why))
            self.alive()

    def test_what_it_refuses(self):
        self.load()
        a, b = ('ana/m3x8p5tz', 2), ('ben/k7q2m4xa', 2)
        for names in ([], [b, a], [a, a], [('a', 2)] + [('a', 2)], [('ab', 2), ('a', 2)], [('', 2)], [('x' * 40, 2)], [('a b', 2)],
                      [('a\0b', 2)], [('\xe9', 2)], [('a', 0)], [('a', 8)], [('a', 'b')], [('a',)], [('a', 2, 3)], ['a'], [(b'a', 2)],
                      [(f'n{i:03}', 2) for i in range(129)]):
            self.refused('Invalid names', names=names)
        ok = {'wallet': PAY, 'generation': 1}
        for wallets in ([], [ok, ok], [dict(ok, wallet=CHAT)], [dict(ok, wallet=0)], ['x'], [{'generation': 1}],
                        [ok, dict(ok, wallet=FILE)]):
            self.refused('Invalid wallets', wallets=wallets)
        self.refused('Invalid wallets', names=[('a', 3)], wallets=[ok, dict(ok, wallet=CHAT)])        # not in order
        self.refused('Invalid wallets', names=[('a', 3)], wallets=[ok])
        for g in 0, 1024, -1, 'x':
            self.refused('Invalid generation', wallets=[dict(ok, generation=g)])
        self.refused('Invalid sequence', wallets=[dict(ok, sequence=1)])        # that is a move
        self.refused('Invalid sequence', wallets=[ok], move=True)
        for s in 0, P.DEVICE_SEQUENCE_MAX + 1:
            self.refused('Invalid sequence', wallets=[dict(ok, sequence=s)], move=True)
        self.refused('Invalid move', move=False)
        self.refused('Invalid signers', move=True, signers=[1])
        self.refused('Invalid old_slots', move=True, old_slots=[1], n=2)
        p = self.params()
        del p['ae_host_commitments']
        for wrong in p, dict(p, ae_host_commitment=bytes(32)), dict(p, ae_host_commitments=[]), dict(p, ae_host_commitments=[bytes(31)]):
            with self.assertRaises(DeviceError) as cm:
                self.dev.call('authority_replace_many', wrong)
            self.assertEqual(cm.exception.code, BAD_PARAMETERS)
            self.alive()

    def test_how_far_a_generation_can_go(self):
        self.load()
        ben = {'ben/k7q2m4xa': [PAY]}
        far = 'The generation is too far above the last one'

        def go(generation, last=None):
            got = dict(C.tell(self.dev, ben, self.mine(generation, [PAY], last=last)))
            self.check(got, self.had(ben, self.seeds), generation)
            return got['pay/ben/k7q2m4xa']

        def last_of(row, generation):
            """What an app has kept: the curve signature in a row is over the name, generation and key"""
            return {'name': 'ben/k7q2m4xa', 'generation': generation, 'key': row[2 + (generation > 127):][:64], 'slot': 1,
                    'signature': row[-C.SIGNER + 64:][:64]}

        for g in 8, 9:
            go(g)
        row = go(100)
        ok = {'wallet': PAY, 'generation': 101}
        self.refused(far, wallets=[ok])
        last = last_of(row, 100)
        self.assertEqual(len(last['signature']), 64)
        row = go(200, last)
        self.refused(far, wallets=[dict(ok, generation=201, last=last)])
        go(250, last_of(row, 200))
        for g in 100, 99:
            self.refused('The generation has to be higher', wallets=[dict(ok, generation=g, last=last)])
        # a signature of somebody else, for something else or with a changed byte
        other = schnorr_sign(K.replace_hash('pay/ben/k7q2m4xa', 100, last['key']), K.owner_seckey(SEEDS[1], PAY, 'pay/ben/k7q2m4xa'),
                             bytes(32))
        site = schnorr_sign(K.replace_hash('ben/k7q2m4xa', 100, last['key']), K.owner_seckey(SEEDS[0], PAY, 'ben/k7q2m4xa'), bytes(32))
        flipped = bytes([last['signature'][0] ^ 1]) + last['signature'][1:]
        for change in ({'signature': other}, {'signature': site}, {'signature': flipped}, {'name': 'ana'}, {'generation': 99},
                       {'key': bytes(64)}, {'slot': 2}, {'slot': 0}, {'signature': b''}, {'name': ''}):
            self.refused('Invalid last', wallets=[dict(ok, last=dict(last, **change))])
        self.refused('Invalid last', wallets=[dict(ok, last='x')])

    def test_the_order_of_the_exchange(self):
        """A message at the wrong place ends it, and nothing after that is signed"""
        self.load()
        rho = os.urandom(32)
        ask = self.params(ae_host_commitments=[ae_host_commit(rho)])
        sig = ('authority_signature', {'ae_host_entropies': [rho]})
        part = [('authority_hash_signature', {'signer': 0, 'part': i}) for i in range(9)]
        rows = ('authority_many_rows', {'from': 0, 'ae_host_commitments': [ae_host_commit(rho)]})
        keys, tops = ('authority_many_keys', {'from': 0}), ('authority_many_tops', {})
        good = [keys, tops, sig, *part, rows, sig]
        before = ((0, sig), (0, tops), (0, rows), (0, ('authority_many_keys', {'from': 1})),
                  (0, ('authority_many_keys', {'from': 0, 'lists': [bytes(32)]})), (0, ('authority_many_keys', {})), (1, keys), (1, sig),
                  (1, rows), (2, tops), (2, keys))
        after = ((0, part[0]), (0, rows), (0, ('authority_signature', {'ae_host_entropies': [bytes(32)]})),
                          (0, ('authority_signature', {'ae_host_entropies': [rho, rho]})), (1, part[1]), (1, rows), (1, sig),
                          (2, part[0]), (5, part[5]), (3, ('authority_hash_signature', {'signer': 1, 'part': 2})),
                          (3, ('authority_hash_signature', {'part': 2})), (10, sig), (10, part[0]),
                          (10, ('authority_many_rows', {'from': 1, 'ae_host_commitments': [ae_host_commit(rho)]})),
                          (10, ('authority_many_rows', {'from': 0, 'ae_host_commitments': []})),
                          (10, ('authority_many_rows', {'from': 0, 'ae_host_commitments': [ae_host_commit(rho)] * 2})),
                          (11, rows), (11, ('authority_signature', {'ae_host_entropies': [bytes(32)]})), (11, ('cancel', {})))
        for at, wrong in before + tuple((at + 2, wrong) for at, wrong in after):
            with self.subTest(at=at, wrong=str(wrong)[:90]):
                r = self.dev.call('authority_replace_many', ask)
                self.assertEqual(r, {'next': 0})
                for method, params in good[:at]:
                    self.dev.call(method, params)
                with self.assertRaises(DeviceError) as cm:
                    self.dev.call(*wrong)
                self.assertIn(cm.exception.code, (BAD_PARAMETERS, PROTOCOL_ERROR))
                with self.assertRaises(DeviceError):        # it is over
                    self.dev.call(*(good[at] if at < len(good) else rows))
                self.alive()
        r = self.dev.call('authority_replace_many', ask)
        for method, params in good:
            r = self.dev.call(method, params)
        self.assertEqual((r['next'], len(r['signatures'])), (1, 1))
        with self.assertRaises(DeviceError):
            self.dev.call('authority_many_rows', dict(rows[1], **{'from': 1}))

    def test_what_came_before_it_broke_off_counts(self):
        self.load()
        names = people(40, (CHAT,))
        names = {n: [CHAT] for n in names}
        had = self.had(names, self.seeds)
        got = {}
        for context, row in C.tell(self.dev, names, self.mine(2, [CHAT])):
            got[context] = row
            if len(got) == 31:
                break
        self.alive()
        self.check({c: got[c] for c in list(got)[::6]}, had, 2)
        rest = {n: ws for n, ws in names.items() if 'chat/' + n not in got}
        self.assertEqual(len(rest), 9)
        self.check(dict(C.tell(self.dev, rest, self.mine(2, [CHAT]))), had, 2)

    def test_not_while_the_keys_would_not_stay(self):
        self.load()
        self.dev.debug_set_mnemonic(MNEMONICS[0], temporary=True)
        self.refused('Not with a temporary seed', wallets=[{'wallet': PAY, 'generation': 1, 'sequence': 1}], move=True)
        self.load()


if __name__ == '__main__':
    unittest.main()
