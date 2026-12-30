"""The rows that tell your contacts of a new everyday key (authority/contacts.py)."""

import copy
import hashlib
import itertools
import unittest
import unittest.mock

from authority import contacts as C
from authority import hashsig
from authority import keys as K
from authority import protocol as P
from authority.secp import schnorr_sign
from tests.test_examples import ABANDON, LEGAL, ZOO

LETTER = 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above'
VOID = ('void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten '
        'exist slush involve unfold')

SEEDS = [K.bip39_seed(w) for w in (ABANDON, LEGAL, ZOO)]
PAY, CHAT = 806589, 67726584
NAMES = ['pay/ana/m3x8p5tz', 'pay/ben/k7q2m4xa', 'pay/cem/r6w9n2hd']
BEN = NAMES[1]


def rows(names=NAMES, wallet=PAY, generation=1, seeds=SEEDS[:1], signing=None, everyday=None):
    """As the owner makes them: {name: row}"""
    new = {n: everyday or K.EverydayKey.of([K.everyday_branch(s, wallet, generation) for s in seeds], n).public for n in names}
    changes = [K.replace_hash(n, generation, new[n]) for n in names]
    top, ways = C.tree(changes)
    tops = [(C.hash_owner_key(s, wallet), s) for s in signing or seeds]
    tops = [(k, s, hashsig.sign(k, C.signed(wallet, top), bytes(hashsig.N))) for k, s in tops]
    return {n: C.write(generation, new[n], way, [
        (k.public, C.blind(K.watchonly_key(s, wallet)[0], n), schnorr_sign(change, K.owner_seckey(s, wallet, n), bytes(32)), h)
        for k, s, h in tops]) for n, change, way in zip(names, changes, ways)}


class Rows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.all = rows()
        cls.row, cls.owners = cls.all[BEN], C.entry(SEEDS[:1], PAY, BEN)
        cls.at = len(cls.row) - C.SIGNER

    def check(self, row, wallet=PAY, context=BEN, threshold=1, owners=None, generation=0):
        have = C.Contact(wallet, context, threshold, owners or self.owners, generation, 5)
        new = C.check(row, have)
        self.assertEqual(new, have._replace(generation=new.generation, everyday=new.everyday))
        return new.generation, new.everyday

    def refused(self, *a, **k):
        with self.assertRaises(C.RowError):
            self.check(*a, **k)

    def test_the_example(self):
        """The values that the suite has too (BUILD.md there)"""
        self.assertEqual(self.owners[0][1].hex(), 'e23038e31d7357bad0ddee54df073403cd61c5683fc670a9fa2a16a15cebd0e2')
        self.assertEqual((len(self.row), hashlib.sha256(self.row).hexdigest()),
                         (17348, '3fdf6cf5bb476b13839f3a2e6c56882cb871595e0882494d26b274e2ec9b4e12'))

    def test_every_contact_takes_its_own_row_and_no_other(self):
        for name in NAMES:
            owners = C.entry(SEEDS[:1], PAY, name)
            for of, row in self.all.items():
                if of == name:
                    new = K.EverydayKey.of([K.everyday_branch(SEEDS[0], PAY, 1)], name).public
                    self.assertEqual(self.check(row, context=name, owners=owners), (1, new))
                else:
                    self.refused(row, context=name, owners=owners)

    def test_one_contact_and_many(self):
        for n in (1, 2, 5, 8, 9):
            names = [f'pay/x{i:03}' for i in range(n)]
            for name, row in rows(names).items():
                self.check(row, context=name, owners=C.entry(SEEDS[:1], PAY, name))
        changes = [bytes([i >> 8, i & 255]) * 16 for i in range(C.ROWS_MAX)]
        for n in (128, 255, 256):
            top, ways = C.tree(changes[:n])
            self.assertLessEqual(max(map(len, ways)), C.HEIGHT_MAX)
            for change, way in zip(changes, ways):
                x = C.leaf(change)
                for other in way:
                    x = C.node(x, other)
                self.assertEqual(x, top)
        for bad in [], changes + [bytes(32)]:
            with self.assertRaises(C.RowError):
                C.tree(bad)

    def test_one_signature_is_never_enough(self):
        curve, other = self.at + 64, self.at + 128
        empty = {'curve': self.row[:curve] + bytes(64) + self.row[other:], 'hash': self.row[:other] + bytes(hashsig.SIG_LEN)}
        for name, row in empty.items():
            with self.subTest(name):
                self.refused(row)
        self.refused(self.row[:other])                                              # cut off before the second
        self.refused(b'\1' + self.row[1:other])                                     # and said to be a row with one
        # each is good, but they are from two different requests
        later = rows(generation=2)[BEN]
        self.check(later)
        self.refused(self.row[:other] + later[other:])
        self.refused(later[:other] + self.row[other:])

    def test_what_is_kept_is_what_counts(self):
        self.refused(self.row, generation=1)
        self.refused(self.row, generation=5)
        self.refused(self.row, wallet=CHAT)
        self.refused(self.row, wallet=PAY + 1)
        self.refused(self.row, context='pay/ben/k7q2m4xb')
        self.refused(self.row, context='chat/ben/k7q2m4xa')
        self.refused(self.row, owners=C.entry(SEEDS[1:2], PAY, BEN))
        self.refused(self.row, owners=[(C.entry(SEEDS[1:2], PAY, BEN)[0][0], self.owners[0][1])])
        self.refused(self.row, threshold=2)
        self.refused(self.row, threshold=0)

    def test_another_everyday_key(self):
        """Its curve half alone, or the other one alone, or both"""
        for at in 2, 34:
            self.refused(self.row[:at] + bytes([self.row[at] ^ 1]) + self.row[at + 1:])

    def test_every_byte_counts(self):
        spots = list(range(0, self.at + 128)) + list(range(self.at + 128, len(self.row), 191))
        for i in spots:
            with self.subTest(byte=i):
                self.refused(self.row[:i] + bytes([self.row[i] ^ 1]) + self.row[i + 1:])
        for n in list(range(self.at + 3)) + [len(self.row) - 1]:
            self.refused(self.row[:n])
        self.refused(self.row + b'\0')

    def test_a_kind_that_is_not_known(self):
        for kind in 0, 1, 4, 255:
            with self.assertRaises(C.Newer):
                self.check(bytes([kind]) + self.row[1:])

    def test_numbers_have_one_way_to_be_written(self):
        rest = self.row[2:]
        for number in b'\x81\0', b'\x81\x80', b'\x81\x80\0', b'\xff\x7f', b'\x80\x08', b'\x81\x80\x80', b'\x81\x80\x80\1':
            self.refused(b'\2' + number + rest)
        for g in 127, 128, 1023:
            self.assertEqual(self.check(rows(generation=g)[BEN])[0], g)

    def test_two_of_three(self):
        owners, some = C.entry(SEEDS, PAY, BEN), {}
        for signing in (0, 1), (0, 2), (1, 2), (0, 1, 2), (1, 0), (2, 0, 1), (0, 0), (1, 0, 1), (1,):
            row = some[signing] = rows(seeds=SEEDS, signing=[SEEDS[i] for i in signing])[BEN]
            if len(signing) > 1 and len(set(signing)) == len(signing):
                self.assertEqual(self.check(row, threshold=2, owners=owners)[0], 1)
            else:
                with self.subTest(signing):
                    self.refused(row, threshold=2, owners=owners)
        # more than enough, but one of them is wrong
        row = some[0, 1, 2]
        self.refused(row[:-1] + bytes([row[-1] ^ 1]), threshold=2, owners=owners)

    def test_two_contacts_cannot_tell_that_they_know_the_same_person(self):
        a, b = (C.entry(SEEDS[:1], PAY, n)[0] for n in NAMES[:2])
        self.assertFalse(set(a) & set(b))


NEW = [K.bip39_seed(w) for w in (LETTER, VOID)]


def signers(seeds, change, wallet=PAY, name=BEN, beside=()):
    """(way, signatures) of these seeds over a tree with this change in it"""
    top, ways = C.tree([change, *beside])
    return ways[0], [(k.public, C.blind(K.watchonly_key(s, wallet)[0], name), schnorr_sign(change, K.owner_seckey(s, wallet, name), bytes(32)),
                      hashsig.sign(k, C.signed(wallet, top), bytes(hashsig.N))) for s in seeds for k in [C.hash_owner_key(s, wallet)]]


def move(old, new, m_old=1, m_new=1, sequence=1, generation=1, by_old=None, by_new=None, name=BEN, everyday=None, listed=None):
    """A row 3, from the seeds `old` to the seeds `new`"""
    owners = C.entry(new, PAY, name) if listed is None else listed
    everyday = everyday or K.EverydayKey.of([K.everyday_branch(s, PAY, generation) for s in new], name).public
    change = C.move_hash(name, (m_old, C.entry(old, PAY, name)), (m_new, owners), everyday, generation, sequence)
    return C.write_move(sequence, generation, everyday, (m_new, owners), signers(old if by_old is None else by_old, change),
                        signers(new if by_new is None else by_new, change, beside=[bytes(32)]))


class Moves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.have = C.Contact(PAY, BEN, 1, C.entry(SEEDS[:1], PAY, BEN), 7, 3)
        cls.row = move(SEEDS[:1], NEW[:1], sequence=4)

    def refused(self, row, have=None):
        with self.assertRaises(C.RowError):
            C.check(row, have or self.have)

    def test_a_move(self):
        new = C.check(self.row, self.have)
        key = K.EverydayKey.of([K.everyday_branch(NEW[0], PAY, 1)], BEN).public
        self.assertEqual(new, C.Contact(PAY, BEN, 1, C.entry(NEW[:1], PAY, BEN), 1, 4, key))  # a lower generation is fine here
        self.assertEqual(len(self.row), 1 + 1 + 1 + 64 + 2 + 64 + 2 + C.SIGNER + 2 + 32 + C.SIGNER)
        self.refused(self.row, new)                                                            # not a second time
        C.check(rows(generation=2, seeds=NEW[:1])[BEN], new)                                   # the new seed replaces from there on
        self.refused(rows(generation=9)[BEN], new)                                             # and the old one doesn't
        C.check(rows(generation=9)[BEN], self.have)

    def test_a_seed_that_stays(self):
        """An old replacement by it counts again after a move with a lower generation, so the move needs a higher one"""
        old = rows(generation=50, seeds=SEEDS[:1])[BEN]
        for generation, good in (1, True), (51, False):
            new = C.check(move(SEEDS[:1], [SEEDS[0], NEW[0]], sequence=4, generation=generation), self.have)
            if good:
                self.assertEqual(C.check(old, new).generation, 50)
            else:
                self.refused(old, new)

    def test_what_is_kept_is_what_counts(self):
        for have in (self.have._replace(sequence=4), self.have._replace(sequence=9), self.have._replace(context=NAMES[0]),
                     self.have._replace(wallet=CHAT), self.have._replace(owners=C.entry(SEEDS[1:2], PAY, BEN)),
                     self.have._replace(owners=C.entry(SEEDS[:2], PAY, BEN)),                  # signed for another list
                     self.have._replace(owners=C.entry(SEEDS[:2], PAY, BEN), threshold=2)):
            with self.subTest(have=have):
                self.refused(self.row, have)

    def test_every_byte_counts(self):
        first = len(self.row) - 2 * C.SIGNER - 36
        second = first + 2 + C.SIGNER
        spots = {*range(first + 130), *range(first + 130, second, 1911), *range(second, second + 34 + 130),
                 *range(second + 164, len(self.row), 1911), len(self.row) - 1}
        for i in sorted(spots):
            with self.subTest(byte=i):
                self.refused(self.row[:i] + bytes([self.row[i] ^ 1]) + self.row[i + 1:])
        for n in 0, 1, 5, 67, 69, 133, first + 1, second, second + 1, len(self.row) - 1:
            self.refused(self.row[:n])
        self.refused(self.row + b'\0')

    def test_who_has_to_sign(self):
        have = C.Contact(PAY, BEN, 2, C.entry(SEEDS, PAY, BEN))
        for by_old, by_new, good in ((SEEDS[:2], NEW, True), (SEEDS[1:], NEW[::-1], True), (SEEDS, NEW, True), (SEEDS[:1], NEW, False),
                                     ([], NEW, False), (SEEDS[:2], NEW[:1], False), (SEEDS[:2], [], False), (NEW, SEEDS[:2], False),
                                     ([SEEDS[0]] * 2, NEW, False), (SEEDS[:2], [NEW[0]] * 2, False), (SEEDS[:2], SEEDS[:2], False)):
            row = move(SEEDS, NEW, 2, 1, by_old=by_old, by_new=by_new)
            with self.subTest(old=len(by_old), new=len(by_new), good=good):
                if good:
                    self.assertEqual(C.check(row, have)[:-1], (PAY, BEN, 1, C.entry(NEW, PAY, BEN), 1, 1))
                else:
                    self.refused(row, have)
        # a seed can stay, and then it signs on both sides
        C.check(move(SEEDS, [SEEDS[0], *NEW], 2, 2), have)

    def test_lists_that_make_no_sense(self):
        one, two = C.entry(NEW, PAY, BEN)
        for m, listed in ((0, [one]), (2, [one]), (1, []), (1, [one, one]), (1, [one, (one[0], two[1])]), (1, [one, (two[0], one[1])]),
                          (1, [(bytes(32), one[1])]), (1, [one] * 16)):
            with self.subTest(m=m, n=len(listed)):
                self.refused(move(SEEDS[:1], NEW, 1, m, sequence=4, listed=listed))
        self.refused(move(SEEDS[:1], SEEDS[:1], sequence=4))                                    # nothing would change
        self.refused(move(SEEDS[:1], NEW[:1], sequence=4, everyday=bytes(64)))
        C.check(move(SEEDS[:1], NEW[:1], sequence=P.DEVICE_SEQUENCE_MAX), self.have)

    def test_one_kind_read_as_the_other(self):
        self.refused(b'\2' + self.row[1:])
        self.refused(b'\3' + rows(generation=9)[BEN][1:])
        # the sentence for a site has a key set in that place, and nobody can have made one that is a list of owners
        self.assertNotEqual(C.owner_list(1, C.entry(NEW[:1], PAY, BEN)),
                            K.key_set([(K.owner_pubkey(NEW[0], PAY, BEN), K.owner_hash_key(NEW[0], PAY, BEN).public)], 1))


class SomeOfTheSigners(unittest.TestCase):
    """A row that is too long for one record is sent as several with fewer signers"""

    @classmethod
    def setUpClass(cls):
        cls.have = C.Contact(PAY, BEN, 2, C.entry(SEEDS, PAY, BEN), 4, 1, bytes(64))
        cls.whole = rows(generation=5, seeds=SEEDS, signing=SEEDS)[BEN]
        cls.move = move(SEEDS, NEW, 2, 1, sequence=2, by_old=SEEDS)
        cls.replaced, cls.moved = C.check(cls.whole, cls.have), C.check(cls.move, cls.have)
        cls.by = cls.each(5)                                    # one seed in each
        cls.higher = cls.each(1023)
        # two more changes with the number 5, with other everyday keys, as (the one that counts, the other one)
        some = [cls.each(5, everyday=K.EverydayKey.of([K.everyday_branch(s, PAY, 9)], BEN).public) for s in SEEDS[:2]]
        cls.two = sorted(some, key=lambda rs: C._Row(rs[0], cls.have).change)

    @staticmethod
    def each(generation, **k):
        return [rows(generation=generation, seeds=SEEDS, signing=[s], **k)[BEN] for s in SEEDS]

    def setUp(self):
        self.kept, self.checked = C.Kept(), 0
        verify = hashsig.verify

        def counted(*a):
            self.checked += 1
            return verify(*a)
        self.enterContext(unittest.mock.patch.object(hashsig, 'verify', counted))

    def take(self, row, have=None, who='ben'):
        return self.kept.take(who, row, have or self.have)

    def refused(self, row, checks=None, **k):
        """Nothing changes, and `checks` hash-based signatures were looked at"""
        before, self.checked = copy.deepcopy(self.kept.marks), 0
        with self.assertRaises(C.RowError):
            self.take(row, **k)
        self.assertEqual(self.kept.marks, before)
        if checks is not None:
            self.assertEqual(self.checked, checks)

    def deliver(self, some):
        """What an app does: it takes what counts, forgets everything but its notes in between, and says yes to a move at the end"""
        kept, have, waits = C.Kept(), self.have, None
        for row in some:
            kept = C.Kept(copy.deepcopy(kept.marks))
            try:
                new = kept.take('ben', row, have)
            except C.RowError:
                continue
            if new and row[0] == C.MOVED:
                waits = new
            elif new:
                kept.after('ben', have, new)
                have = new
        return have, waits

    def test_split(self):
        for row, n in ((self.whole, 2), (self.move, 3), (self.by[0], 1), (move(SEEDS, NEW[:1], 2, 1, sequence=2, by_old=SEEDS[:1]), 1),
                       (move(SEEDS, [*NEW, SEEDS[0]], 2, 1, sequence=2), 3)):
            some = C.split(row)
            self.assertEqual(len(some), n)
            whole, seen = C._Row(row, self.have), (set(), set())
            for r in (C._Row(p, self.have) for p in some):
                self.assertEqual((r.at, r.new), (whole.at, whole.new))
                self.assertTrue(r.by_old and len(r.by_old) + len(r.by_new) <= 2)
                seen[0].update(r.by_old)
                seen[1].update(r.by_new)
            self.assertEqual(seen, (set(whole.by_old), set(whole.by_new)))
        self.assertEqual(C.split(self.whole, 3), [self.whole])
        self.assertEqual(C.split(self.by[0]), [self.by[0]])
        with self.assertRaises(ValueError):
            C.split(self.whole, 1)

    def test_the_longest(self):
        """15 seeds, all of which sign for 15 others, in a tree of 256: each record still has room for two of them"""
        head = bytes([C.MOVED]) + b'\xff\xff\x3f' + b'\xff\x07' + bytes(64) + b'\x0f\x0f' + bytes(15 * 64)
        side = b'\x08' + bytes(256) + b'\x0f' + bytes(15 * C.SIGNER)
        some = C.split(head + side + side)
        self.assertEqual((len(some), {len(p) for p in some}), (15, {2 * C.SIGNER + len(head) + 2 * 258}))
        self.assertLess(len(some[0]), 36000)

    def test_every_order_and_each_twice(self):
        for some, want in (self.by, (self.replaced, None)), (C.split(self.move), (self.have, self.moved)):
            for order in itertools.permutations(some):
                for all_ in order + order, [r for r in order for _ in range(2)]:
                    self.assertEqual(self.deliver(all_), want)
        self.assertEqual(self.deliver([*self.by, *C.split(self.move)]), (self.replaced, self.moved))

    def test_one_is_missing_until_much_later(self):
        a, b, c = C.split(self.move)                # an old and a new seed, another of each, and the last old one
        for late, others in (a, (b, c)), (b, (c, a)):
            self.assertEqual(self.deliver(others * 4), (self.have, None))
            self.assertEqual(self.deliver([*others, *self.by, late]), (self.replaced, self.moved))
        self.assertIsNone(self.take(self.by[0]))
        self.kept.after('ben', self.have, self.have._replace(generation=5, everyday=self.replaced.everyday))
        self.assertEqual(self.kept.marks, {})       # it counted by another way

    def test_no_check_for_what_is_known(self):
        self.assertIsNone(self.take(self.by[0]))
        self.assertEqual(self.checked, 1)
        for _ in range(50):
            self.assertIsNone(self.take(self.by[0]))
        self.assertEqual(self.checked, 1)
        self.assertEqual(self.take(self.by[1]), self.replaced)
        self.assertEqual(self.checked, 2)
        self.kept.after('ben', self.have, self.replaced)
        for row in *self.by, self.whole:
            self.refused(row, 0, have=self.replaced)
        for row in C.split(self.move):
            waits = self.take(row)
        self.checked = 0
        for row in *C.split(self.move), self.move:
            self.assertEqual(self.take(row), waits)
        self.assertEqual(self.checked, 0)
        # a curve signature that is wrong costs none of the long checks
        self.refused(self.higher[0][:-hashsig.SIG_LEN - 1] + b'\0' + self.higher[0][-hashsig.SIG_LEN:], 0)

    def test_nothing_is_noted_that_no_seed_signed(self):
        good = C.split(self.whole)[0]
        for row in (self.by[0][:-1], self.by[0] + b'\0', b'', b'\2', self.by[0][:-1] + bytes([self.by[0][-1] ^ 1]),
                    rows(generation=5, seeds=NEW)[BEN], rows(generation=3, seeds=SEEDS)[BEN], move(SEEDS, NEW, 2, 1, sequence=1),
                    move(SEEDS, NEW, 2, 1, sequence=2, by_old=[]), move(NEW, NEW[:1], 1, 1, sequence=2),
                    move(SEEDS, NEW, 2, 1, sequence=2, by_new=SEEDS[:1]),
                    good[:-5] + bytes([good[-5] ^ 1]) + good[-4:]):         # the first of two is right, and that isn't enough
            self.refused(row)
        self.assertEqual(self.kept.marks, {})
        for kind in 0, 1, 4, 255:
            with self.assertRaises(C.Newer):
                self.take(bytes([kind]) + good[1:])

    def test_who_has_only_the_everyday_key_cannot_stop_it(self):
        """They can send what they like on your channel, but nothing they make themselves changes what is noted"""
        a, b = self.by[:2]
        for i in 2, 40, 100, 140, 200, len(a) - 1:
            self.refused(a[:i] + bytes([a[i] ^ 1]) + a[i + 1:])
        self.assertIsNone(self.take(a))
        for i in 2, 40, 140, 200, len(b) - 1:                               # the row that is still missing, with something else in it
            self.refused(b[:i] + bytes([b[i] ^ 1]) + b[i + 1:])
        self.refused(a[:40] + bytes(len(a) - 40))
        self.assertEqual(self.take(b), self.replaced)

    def test_a_stolen_seed_blocks_nothing_but_its_own_place(self):
        moves = C.split(self.move)
        far = move(SEEDS, SEEDS[1:], 2, 1, sequence=P.DEVICE_SEQUENCE_MAX, by_old=SEEDS[:1], by_new=[])
        for thief in self.higher[0], far:
            for order in itertools.permutations((thief, self.by[1], self.by[2])):
                self.assertEqual(self.deliver(order), (self.replaced, None))
            for order in itertools.permutations((thief, moves[1], moves[2], moves[0])):
                self.assertEqual(self.deliver(order + order), (self.have, self.moved))
        # and if the row needs this seed too, it only has to come again
        for order in itertools.permutations((self.higher[0], *self.by[:2])):
            self.assertEqual(self.deliver(order + order), (self.replaced, None))
        self.take(self.higher[0])
        self.assertEqual(self.take(C.split(self.whole)[0]), self.replaced)      # two in one record count at once
        # what it said is still there afterwards, and still one of two
        self.kept.after('ben', self.have, self.replaced)
        self.assertEqual(self.kept.marks['ben'].signed.keys(), {(C.BOTH, self.have.owners[0])})
        self.assertEqual(self.take(self.higher[1], self.replaced).generation, 1023)

    def test_the_same_number_twice(self):
        """Two changes with one number come out the same for everybody, in whatever order their rows arrive"""
        first, other = self.two
        want = C.check(C.split(first[0])[0], self.have._replace(threshold=1))._replace(threshold=2)
        for some in ((first[0], first[1], other[0], other[2]), (first[0], first[1], other[1], other[2]), (*first[:2], *other[:2]),
                     (first[0], first[2], other[0], other[1])):
            for order in itertools.permutations(some):
                self.assertEqual(self.deliver(order + order), (want, None))
        for some in (first[0], other[0], other[1]), (other[0], first[0], first[2]):     # one seed signs both, and one of them has enough
            got = {str(self.deliver(order + order)) for order in itertools.permutations(some)}
            self.assertEqual(len(got), 1)
        # whole rows have the same rule
        have = C.Contact(PAY, BEN, 1, self.have.owners)
        a, b = C.check(first[0], have), C.check(other[0], have)
        self.assertEqual(C.check(first[0], b), a)
        self.assertRaises(C.RowError, C.check, other[0], a)
        self.assertRaises(C.RowError, C.check, first[0], a)
        self.assertRaises(C.RowError, C.check, first[0], b._replace(everyday=b''))      # it can't be told which one counts

    def test_two_moves(self):
        """The higher sequence waits for the person, and with the same one the smaller hash"""
        a, b = self.move, move(SEEDS, NEW[:1], 2, 1, sequence=2, by_old=SEEDS)
        if C._Row(b, self.have).change < C._Row(a, self.have).change:
            a, b = b, a
        later = move(SEEDS, NEW[1:], 2, 1, sequence=3, by_old=SEEDS)
        for some, want in ((a, b), a), ((a, b, later), later):
            for order in itertools.permutations(some):
                self.assertEqual(self.deliver(order), (self.have, C.check(want, self.have)))
        for row in b, a, later:
            self.take(row)
        self.refused(a, 0)
        self.kept.said_no('ben')
        self.refused(later, 0)
        self.assertEqual(self.take(b), C.check(b, self.have))
        self.assertEqual(self.take(a), C.check(a, self.have))

    def test_the_same_change_under_another_top(self):
        """A second request with other contacts beside this one gives another tree"""
        alone = rows([BEN], generation=5, seeds=SEEDS, signing=SEEDS[1:2])[BEN]
        self.assertNotEqual(C._Row(alone, self.have).by_old[1][3], C._Row(self.by[1], self.have).by_old[1][3])
        self.assertIsNone(self.take(self.by[0]))
        self.assertEqual(self.take(alone), self.replaced)

    def test_the_new_seeds_of_a_move(self):
        a = move(SEEDS, NEW, 2, 1, sequence=2, by_old=SEEDS[:1], by_new=NEW[:1])
        b = move(SEEDS, NEW, 2, 1, sequence=2, by_old=SEEDS[:1], by_new=NEW[1:])
        c = move(SEEDS, NEW, 2, 1, sequence=2, by_old=SEEDS[1:2], by_new=[])
        for order in itertools.permutations((a, b, c)):
            self.assertEqual(self.deliver(order), (self.have, self.moved))
        self.take(a)
        change = C._Row(a, self.have).change
        self.assertEqual(self.kept.marks['ben'].added, {change: {0}})
        self.take(move(SEEDS, NEW, 2, 1, sequence=3, by_old=SEEDS[:1], by_new=NEW[1:]))       # the seed says something newer
        self.assertEqual(len(self.kept.marks['ben'].added), 1)
        self.assertNotIn(change, self.kept.marks['ben'].added)

    def test_after_a_move(self):
        """The seed that stays keeps its note of a replacement.  Those of the others go, and all moves from the old list."""
        stays = move(SEEDS, [SEEDS[0], *NEW], 2, 2, sequence=2)
        for row in *self.higher[:1], self.each(1022)[1], move(SEEDS, NEW, 2, 1, sequence=9, by_old=SEEDS[2:]):
            self.take(row)
        new = self.take(stays)
        self.assertIsNotNone(new)
        self.kept.after('ben', self.have, new)
        self.assertEqual(self.kept.marks['ben'], C.Marks({(C.BOTH, new.owners[0]): C._Row(self.higher[0], self.have).at}, {}))

    def test_how_much_is_noted(self):
        """One who signs without end has a place for each seed and kind, however much they send"""
        for sequence in range(2, 9):
            for i, s in enumerate(SEEDS):
                self.take(move(SEEDS, NEW, 2, 1, sequence=sequence, generation=i + 1, by_old=[s], by_new=NEW[:1]))
        m = self.kept.marks['ben']
        self.assertEqual((len(m.signed), len(m.added)), (3, 3))

    def test_contacts_are_apart(self):
        self.take(self.by[0], who='cem')
        self.assertIsNone(self.take(self.by[1], who='dan'))
        self.assertEqual(self.take(self.by[1], who='cem'), self.replaced)


if __name__ == '__main__':
    unittest.main()
