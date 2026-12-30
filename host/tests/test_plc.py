"""Public accounts (docs/PUBLIC.md) without a device: the records, what the device reads and shows of them, and the way
to the directory and the server.

  python3 -m unittest tests.test_plc        the C half needs tests/c/build.sh"""

import datetime
import hashlib
import json
import os
import random
import subprocess
import unittest

from authority import atproto, cbor, plc, transport, xrpc
from authority.plc import PlcError
from tests.plc_world import DID, Records, World, account, other_key, pds, sign

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, '..', 'build', 'plc_cli')
HOUR = datetime.timedelta(hours=1)


def c(*lines) -> list:
    out = subprocess.run([CLI], input='\n'.join(lines) + '\n', capture_output=True, text=True)
    if out.returncode:
        raise AssertionError(out.stderr[-3000:])
    return [json.loads(x) for x in out.stdout.splitlines()]


def readable(raw: bytes):
    """What a strict reader makes of these bytes: the operation, or None."""
    try:
        op = cbor.decode(raw)
        plc.check(op)
        return op if plc.encode(op) == raw else None
    except (PlcError, cbor.CborError, EOFError, ValueError, TypeError, KeyError):
        return None


def said(op) -> dict:
    return op and {k: v or '' if k == 'prev' else v for k, v in dict({'sig': ''}, **op).items() if k != 'type'}


def random_op(r, mine, prev=None) -> dict:
    def text(n):
        return ''.join(chr(r.choice([r.randrange(0x21, 0x7f), 0x57, 0x69])) for _ in range(r.randint(1, n)))
    words = ['atproto', 'atproto_pds', 'atproto_labeler', 'x', 'y', text(8), text(60)]
    urls = ['https://a.example', 'https://b.example', 'https://' + text(150)]
    return account([mine] * r.choice([0, 1, 1, 1]) + r.sample([other_key(i) for i in range(6)], r.randint(1, 4)), prev,
                   r.sample(['at://a.example', 'at://b.example', 'https://c', text(200), text(256)], r.randint(0, 4)),
                   {n: other_key(r.randrange(3)) for n in r.sample(words, r.randint(0, 3))},
                   {n: {'type': r.choice([plc.SERVICE_TYPE, 'Other', text(20)]), 'endpoint': r.choice(urls)} for n in r.sample(words, r.randint(0, 3))})


@unittest.skipUnless(os.path.exists(CLI), 'the C drivers are built with tests/c/build.sh')
class OnTheDevice(unittest.TestCase):
    """main/authority_plc.c and authority_pages.c against the Python."""

    def test_reads_what_can_be_shown_and_nothing_else(self):
        r = random.Random(5)
        raws = []
        for i in range(400):
            op = random_op(r, other_key(50), r.choice([None, 'b' + 'a' * 58]))
            if i % 2:
                op = sign(op, 1)
            raw = plc.encode(op)
            raws.append(raw)
            for _ in range(12):
                b = bytearray(raw)
                for _ in range(r.choice([1, 1, 2])):
                    at = r.randrange(len(b))
                    how = r.randrange(5)
                    if how == 0:
                        b[at] ^= 1 << r.randrange(8)
                    elif how == 1:
                        b[at] = r.choice([0, 0x20, 0x60, 0x61, 0x78, 0x79, 0xa0, 0xf6, 0xff, 0x7f])
                    elif how == 2:
                        del b[at:at + r.randint(1, 4)]
                    elif how == 3:
                        b[at:at] = b[at:at + r.randint(1, 40)]
                    else:
                        del b[at:]
                    b = b or bytearray(1)
                raws.append(bytes(b))
        got = c(*(f'read {x.hex()}' for x in raws))
        want = [readable(x) for x in raws]
        self.assertGreater(sum(x is not None for x in want), 450)
        for raw, a, b in zip(raws, got, want):
            self.assertEqual(a, said(b), raw.hex())

    def test_the_edges_of_what_it_reads(self):
        good = account([other_key(1)])
        ops = [good]
        for change in ({'rotationKeys': []}, {'rotationKeys': [other_key(i) for i in range(5)]}, {'rotationKeys': [other_key(i) for i in range(6)]},
                       {'rotationKeys': [other_key(1)] * 2}, {'rotationKeys': ['did:key:z0']}, {'rotationKeys': ['did:key:z']},
                       {'rotationKeys': ['did:web:a']}, {'alsoKnownAs': [str(i) for i in range(10)]}, {'alsoKnownAs': [str(i) for i in range(11)]},
                       {'alsoKnownAs': ['a', 'a']}, {'alsoKnownAs': ['']}, {'alsoKnownAs': ['a b']}, {'alsoKnownAs': ['é']}, {'alsoKnownAs': ['a\n']},
                       {'alsoKnownAs': ['a' * 256]}, {'alsoKnownAs': ['a' * 257]}, {'services': {}}, {'verificationMethods': {}},
                       {'services': {'a': {'type': 'b'}}}, {'services': {'a': {'type': 'b', 'endpoint': 'c', 'more': 'd'}}}, {'services': {'a': 'b'}},
                       {'verificationMethods': {'a': 'b'}}, {'type': 'plc_tombstone'}, {'type': 'create'}, {'prev': 'b' * 58}, {'prev': 'b' * 59},
                       {'prev': 'b' * 60}, {'prev': ''}, {'more': 'x'}, {'alsoKnownAs': 'a'}, {'alsoKnownAs': [1]}, {'rotationKeys': {}},
                       {'services': {str(i): {'type': 'a' * 250, 'endpoint': 'b' * 250} for i in range(10)},
                        'alsoKnownAs': [str(i) + 'c' * 200 for i in range(10)]},
                       {'services': {str(i): {'type': 'a' * 250, 'endpoint': 'b' * 250} for i in range(10)},
                        'alsoKnownAs': [str(i) + 'c' * 255 for i in range(10)]}):
            ops.append(dict(good, **change))
            ops += [{k: v for k, v in good.items() if k not in change}]
        got = c(*(f'read {plc.encode(op).hex()}' for op in ops))
        want = [readable(plc.encode(op)) for op in ops]
        self.assertEqual(got, [said(x) for x in want])
        self.assertTrue(8 < sum(x is not None for x in want) < 16, sum(x is not None for x in want))

    def test_calls_it_what_the_directory_does(self):
        ops = [sign(account([other_key(i)]), i) for i in range(40)]
        self.assertEqual(c(*(f'cid {hashlib.sha256(plc.encode(op)).hexdigest()}' for op in ops)), [plc.cid(op) for op in ops])

    def test_shows_every_difference(self):
        r, lines, want, changes = random.Random(6), [], [], []
        mine, newer = other_key(50), other_key(51)
        for i in range(3000):
            a = sign(random_op(r, mine), 1)
            b = dict(plc.unsigned(a), prev=plc.cid(a))
            other = random_op(r, mine)
            for k in r.sample(['services', 'alsoKnownAs', 'rotationKeys', 'verificationMethods'], r.randint(0, 4)):
                b[k] = other[k] if r.random() < .5 or not b[k] or isinstance(b[k], dict) else r.sample(b[k], len(b[k]))
            key_b = r.choice([mine, mine, newer])
            b['rotationKeys'] = [key_b] + [k for k in b['rotationKeys'] if k not in (key_b, mine)]
            if mine not in a['rotationKeys'] or len(b['rotationKeys']) > plc.KEYS_MAX:
                continue
            wallet = r.choice([0, 0, 7])
            lines.append(f'show {wallet} {DID} {plc.encode(a).hex()} {plc.encode(b).hex()} {mine} {key_b}')
            pages = plc.pages(DID, a, b, mine, key_b, wallet)
            if pages:
                self.assertRegex(pages[-1][1], 'ID [0-9a-f]{8}$')
                pages[-1] = (pages[-1][0], pages[-1][1][:-8] + 'deadbeef')
            want.append(pages and [list(p) for p in pages])
            changes.append((a, b, pages))
        self.assertGreater(len(lines), 1500)
        self.assertEqual(c(*lines), want)
        for a, b, pages in changes:       # and nothing is left out of them
            if not pages:
                continue
            body = ''.join(x for _, x in pages).replace('\n', '')
            same = all(a[k] == b[k] for k in ('services', 'alsoKnownAs', 'rotationKeys', 'verificationMethods'))
            self.assertEqual(('Go Back' in [t for t, _ in pages], 'Change' in [t for t, _ in pages]), (same, not same))
            for k in ('alsoKnownAs', 'rotationKeys'):
                for x in set(a[k]) ^ set(b[k]):
                    if x not in (mine, newer):
                        self.assertTrue(x[:20] in body, x)

    def test_giving_out_the_key(self):
        self.assertEqual(c(f'key 0 {DID}', f'key 3 {DID}', f'key 0 {DID}x', f'key 0 {DID[:-1]}'),
                         [[list(p) for p in plc.key_pages(DID, w)] for w in (0, 3)] + [None, None])


class Records_(unittest.TestCase):
    """History has to come to what the directory's own rules say, whoever answers for it."""

    def setUp(self):
        self.r = Records()
        self.mine = other_key(50)
        # the server's key is the lesser one, as it is with Bluesky
        self.did = self.r.create(sign(account([other_key(2), other_key(1)]), 1))
        self.add(1, rotationKeys=[self.mine, other_key(2), other_key(1)])
        self.fork = self.now()

    def now(self):
        return [e for e in self.r.logs[self.did] if not e['nullified']][-1]['operation']

    def add(self, n, after=None, **changes):
        self.r.add(self.did, sign(plc.after(after or self.now(), **changes), n))

    def history(self) -> plc.History:
        return plc.History(self.did, json.loads(json.dumps(self.r.logs[self.did])))

    def test_real_ones(self):
        with open(os.path.join(HERE, 'vectors', 'plc_public.json')) as f:
            for did, log in json.load(f).items():
                h = plc.History(did, log)
                self.assertEqual([x.signer for x in h.entries], [1] * len(log))
                self.assertIn(plc.handle(h.now), ('atproto.com', 'bsky.app'))
                self.assertTrue(plc.server(h.now).startswith('https://'))

    def test_an_undone_change(self):
        self.add(1, services=pds('https://thief.example'))
        self.add(1, alsoKnownAs=['at://thief.example'])
        h = self.history()
        self.assertEqual((plc.server(h.now), plc.handle(h.now)), ('https://thief.example', 'thief.example'))
        back, until = h.undoable(self.mine)
        self.assertEqual(back.op, self.fork)
        self.assertEqual(until, h.entries[2].when + plc.WINDOW)
        self.add(50, after=back.op)
        h = self.history()
        self.assertEqual([x.undone for x in h.entries], [False, False, True, True, False])
        self.assertEqual((plc.server(h.now), plc.handle(h.now)), ('https://pds.example', 'alice.example'))
        self.assertIsNone(h.undoable(self.mine))

    def test_when_it_is_too_late(self):
        self.add(1, services=pds('https://thief.example'))
        now = self.history().entries[-1].when
        self.assertTrue(self.history().undoable(self.mine, now + 71 * HOUR))
        self.assertIsNone(self.history().undoable(self.mine, now + 72 * HOUR))
        self.assertIsNone(self.history().undoable(other_key(77), now))        # a key that has no say
        self.assertIsNone(self.history().undoable(other_key(1), now))         # the one that made the change
        self.assertTrue(self.history().undoable(other_key(2), now))
        # a first change too long ago stays, and a later one can still go
        self.r.ahead += 71 * HOUR
        self.add(1, alsoKnownAs=['at://thief.example'])
        h = self.history()
        self.assertEqual(plc.handle(h.undoable(self.mine, now + 73 * HOUR)[0].op), 'alice.example')
        self.assertEqual(plc.server(h.undoable(self.mine, now + 73 * HOUR)[0].op), 'https://thief.example')

    def test_a_directory_that_lies(self):
        self.add(1, services=pds('https://thief.example'))
        self.add(50, after=self.fork)
        self.add(1, alsoKnownAs=['at://carol.example'])
        good = self.r.logs[self.did]
        self.assertTrue(self.history())

        def lie(change, says=None):
            log = json.loads(json.dumps(good))
            log = change(log) or log
            with self.assertRaisesRegex(PlcError, says or '.'):
                plc.History(self.did, log)
        lie(lambda x: x[1:])                                            # does not begin with this account
        lie(lambda x: x[:1] + x[2:])                                    # one left out
        lie(lambda x: x[:2] + x[3:4] + x[2:3] + x[4:])                  # another order
        lie(lambda x: x[2].update(nullified=False))
        lie(lambda x: x[4].update(nullified=True))
        lie(lambda x: x[4].update(nullified='no') or x[2].update(nullified='yes'))
        lie(lambda x: x[4]['operation']['alsoKnownAs'].append('at://b'))
        lie(lambda x: x[4].update(cid=x[3]['cid']))
        lie(lambda x: x[4].update(did=DID))
        lie(lambda x: x[4].update(createdAt='2020-01-01T00:00:00Z'))
        lie(lambda x: x[4].update(createdAt='yesterday'))
        lie(lambda x: x[4]['operation'].update(sig='A' * 86))
        lie(lambda x: x[4]['operation'].pop('sig'))
        for junk in ([], {}, None, [None], [{}], [[]], 'x', [good[0], 5]):
            with self.assertRaises(PlcError):
                plc.History(self.did, junk)
        with self.assertRaises(PlcError):
            plc.History('did:plc:' + 'a' * 24, good)
        with self.assertRaises(PlcError):
            plc.History('did:web:a.example', good)

        def again(op, n, **how):        # a last operation that was made up, with everything around it right
            e = dict(good[4], operation=sign(op, n, **how))
            return [*good[:4], dict(e, cid=plc.cid(e['operation']))]
        op = plc.unsigned(good[4]['operation'])
        self.assertTrue(plc.History(self.did, again(op, 1)))
        for log in (again(op, 9), again(op, 1, high=True), again(dict(op, prev=good[2]['cid']), 1), again(dict(op, prev=None), 1)):
            with self.assertRaises(PlcError):
                plc.History(self.did, log)

    def test_the_record_of_another_account(self):
        """With this account's number written on it."""
        other = self.r.create(sign(account([other_key(1)], names=['at://thief.example']), 1))
        log = [dict(e, did=self.did) for e in self.r.logs[other]]
        self.assertNotEqual(other, self.did)
        with self.assertRaisesRegex(PlcError, 'does not begin with this account'):
            plc.History(self.did, log)

    def test_undone_by_one_that_may_not(self):
        def forked(n, wait):
            log = [dict(e) for e in self.r.logs[self.did]]
            op = sign(plc.after(self.fork), n)
            log[-1]['nullified'] = True
            when = datetime.datetime.fromisoformat(log[-1]['createdAt'].replace('Z', '+00:00')) + wait
            return log + [{'did': self.did, 'operation': op, 'cid': plc.cid(op), 'nullified': False, 'createdAt': when.isoformat()}]
        self.add(2, services=pds('https://thief.example'))
        self.assertTrue(plc.History(self.did, forked(50, HOUR)))
        for n, wait in ((1, HOUR), (2, HOUR), (50, 73 * HOUR)):
            with self.assertRaisesRegex(PlcError, 'may not undo'):
                plc.History(self.did, forked(n, wait))

    def test_undo_keeps_what_this_key_signed(self):
        self.add(1, alsoKnownAs=['at://thief.example'])
        self.add(50, alsoKnownAs=['at://bob.example'])      # its owner saw it, and went on from there
        self.assertIsNone(self.history().undoable(self.mine))
        self.add(1, alsoKnownAs=['at://thief.example'])
        self.assertEqual(plc.handle(self.history().undoable(self.mine)[0].op), 'bob.example')

    def test_the_older_way_and_a_closed_one(self):
        old = {'type': 'create', 'signingKey': other_key(5), 'recoveryKey': other_key(2), 'handle': 'alice.example', 'service': 'https://pds.example',
               'prev': None}
        did = self.r.create(sign(old, 5))
        h = plc.History(did, self.r.logs[did])
        self.assertEqual((plc.handle(h.now), plc.server(h.now), plc.keys_of(h.now)), ('alice.example', 'https://pds.example', [other_key(2), other_key(5)]))
        first = self.r.logs[did][0]['operation']
        self.assertEqual(plc.changed(first, plc.after(first)), set())
        self.assertEqual(plc.changed(first, plc.after(first, alsoKnownAs=[])), {'alsoKnownAs'})
        self.r.add(did, sign(plc.after(first, rotationKeys=plc.with_first(first, self.mine)), 5))
        h = plc.History(did, self.r.logs[did])
        self.assertEqual(plc.keys_of(h.now), [self.mine, other_key(2), other_key(5)])
        self.r.add(did, sign({'type': 'plc_tombstone', 'prev': plc.cid(h.now)}, 5))
        h = plc.History(did, self.r.logs[did])
        self.assertTrue(h.closed)
        self.assertEqual(h.undoable(self.mine)[0].op, h.entries[1].op)

    def test_five_keys_are_all_there_can_be(self):
        op = account([other_key(i) for i in range(5)])
        with self.assertRaises(PlcError):
            plc.with_first(op, self.mine)
        self.assertEqual(plc.with_first(op, self.mine, other_key(0))[0], self.mine)
        self.assertEqual(plc.with_first(op, other_key(3)), [other_key(i) for i in (3, 0, 1, 2, 4)])


class AtTheServer(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)
        self.opener = transport.opener()
        self.directory = plc.Directory(self.opener, self.w.url)
        self.mine = other_key(50)
        self.name_said = None

        class Names:        # a name's own address is https, which there is none of here
            def open(_, url, *a, **kw):
                if isinstance(url, str):
                    if self.name_said is None:
                        raise OSError('nobody there')
                    import io
                    return io.BytesIO(self.name_said)
                return self.opener.open(url, *a, **kw)
        self.names = Names()

    def find(self, who):
        return atproto.find(self.names, who, self.directory, self.w.url)

    def test_found_by_name_and_number(self):
        for who in ('alice.example', '@Alice.Example ', 'at://alice.example', self.w.did):
            self.assertEqual(self.find(who).did, self.w.did)
        self.name_said = self.w.did.encode() + b'\n'
        asked = len(self.w.asked)
        self.assertEqual(self.find('alice.example').did, self.w.did)
        self.assertEqual([n for n, _ in self.w.asked[asked:]], [f'/{self.w.did}/log/audit'])     # and nobody else was asked
        for who in ('', 'alice', 'a b.example', '../x.example', 'x@y.example', 'https://alice.example', 'a.example?x=1', 'alice.example/..'):
            with self.assertRaises(PlcError):
                self.find(who)
        self.name_said = None
        with self.assertRaisesRegex(PlcError, 'no account'):
            self.find('bob.example')

    def test_a_name_that_is_not_its_own(self):
        self.name_said = self.w.did.encode()
        with self.assertRaisesRegex(PlcError, 'does not go by'):
            self.find('mallory.example')

    def test_no_request_says_what_program_it_is(self):
        self.find('alice.example')
        self.assertEqual({agent for _, agent in self.w.asked}, {None})

    def sign_in(self, **kw):
        return atproto.Account(self.opener, self.find('alice.example'), **{'password': self.w.PASSWORD, **kw})

    def test_the_key_goes_first(self):
        a = self.sign_in()
        a.ask_code()
        op = a.put_first(self.mine, f' {self.w.CODE} ')
        a.close()
        self.assertEqual(self.w.tokens, set())
        now = self.find('alice.example').now
        self.assertEqual((now, now['rotationKeys']), (op, [self.mine, other_key(2), other_key(1)]))

    def test_what_can_go_wrong(self):
        with self.assertRaisesRegex(PlcError, 'password'):
            self.sign_in(password='x')
        self.w.two_steps = True
        with self.assertRaises(atproto.NeedsCode):
            self.sign_in()
        a = self.sign_in(code=self.w.STEP)
        with self.assertRaisesRegex(PlcError, 'code'):
            a.put_first(self.mine, 'x')
        self.w.down = True
        with self.assertRaises(xrpc.XrpcError):
            a.ask_code()
        a.close()       # which is no trouble

    def test_a_server_that_signs_something_else(self):
        for spoil in (lambda op: dict(op, alsoKnownAs=['at://thief.example']), lambda op: dict(op, rotationKeys=op['rotationKeys'][::-1]),
                      lambda op: dict(op, rotationKeys=op['rotationKeys'] + [other_key(9)]), lambda op: dict(op, prev=plc.cid(op)),
                      lambda op: {'type': 'plc_tombstone', 'prev': op['prev']}):
            self.w.spoil = spoil
            with self.assertRaises(PlcError):
                self.sign_in().put_first(self.mine, self.w.CODE)
            self.assertEqual(len(self.w.records.logs[self.w.did]), 1)

    def test_a_server_that_signs_in_to_another_account(self):
        real = self.w.answer

        def answer(name, *rest):
            out = real(name, *rest)
            return dict(out, did=DID) if name == 'server.createSession' else out
        self.assertNotEqual(self.w.did, DID)
        self.w.answer = answer
        with self.assertRaisesRegex(PlcError, 'another account'):
            self.sign_in()

    def test_answers_that_are_none(self):
        class Says:
            def __init__(self, raw):
                self.raw = raw

            def open(self, *a, **kw):
                import io
                return io.BytesIO(self.raw)
        for raw in (b'x', b'\xff', b'[' * 200000, b'9' * 300000):
            with self.assertRaises((OSError, ValueError, xrpc.TooMuch)):
                xrpc.request(Says(raw), 'https://a.example')
        self.assertIsNone(xrpc.request(Says(b''), 'https://a.example'))
        for url in ('http://a.example', 'file:///etc/passwd', 'https://', 'http://a.onion', 'x'):
            with self.assertRaises(ValueError):
                xrpc.request(Says(b'{}'), url)
        for raw in (b'null', b'[]', b'{}', b'{"did": 5}', b'"x"'):
            with self.assertRaises(PlcError):
                atproto.did_of_handle(Says(raw), 'a.example')
            with self.assertRaises(PlcError):
                plc.Directory(Says(raw)).history(DID)


if __name__ == '__main__':
    unittest.main()
