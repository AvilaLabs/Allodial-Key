"""The key for a site or a program that encrypts (docs/PROTOCOL.md section 12), with the page of the holder app.

  python3 -m unittest tests.test_encryption
"""

import hashlib
import html
import json
import re
import tempfile
import types
import unittest
import urllib.parse
from unittest import mock

from authority import aead
from authority import app as A
from authority import encryption as N
from authority import keys as K
from authority import protocol as P
from authority import secp
from authority import sites as S
from authority.holder import DeviceUnavailable
from authority.secp import tagged_hash
from authority.secret_store import FileStore, everyday_record, put_everyday
from desktop import replace, signing
from tests import test_web as T

PROGRAM = 'program:allodial-suite'
SECRET = bytes(31) + b'\x09'
TO = secp.ser_compressed(secp.point_mul(secp.G, 9)).hex()
HERE = 'http://127.0.0.1:7391/'
SEED = K.bip39_seed(T.MNEMONIC)


def query(context=PROGRAM, back=HERE, **more) -> str:
    return urllib.parse.urlencode({'action': 'key', 'context': context, 'to': TO, 'return': back, **more})


def site(context) -> str:
    return f'https://{context}/authority/v0/return/key'


def own_key(name, generation=0, seeds=(SEED,)) -> bytes:
    """Worked out from the document alone"""
    def tagged(tag, data):
        tag = hashlib.sha256(tag).digest()
        return hashlib.sha256(tag + tag + data).digest()
    ends = b''
    for s in seeds:
        k, c = K.derive(s, [*K.everyday_branch_path(0, generation), *K.everyday_subpath(name)])
        ends += k.to_bytes(32, 'big') + c
    return tagged(b'authority/v0/encryption-key-2', tagged(b'authority/v0/everyday-hash', ends))


class Asking(unittest.TestCase):
    def test_who_may_ask_and_where_the_answer_goes(self):
        for name, back in ((PROGRAM, HERE), ('program:a', 'http://localhost:1024/'), ('shop.example', site('shop.example')),
                           ('shop.example:8443', site('shop.example:8443')), ('localhost:8000', 'http://localhost:8000/authority/v0/return/key')):
            self.assertEqual(A.request_of(query(name, back), keys=True), {'context': name, 'action': 'key', 'return': back, 'to': TO, 'earlier': []})
        for name, back in (
                (PROGRAM, site('shop.example')), (PROGRAM, 'https://127.0.0.1:7391/'), (PROGRAM, 'http://127.0.0.1/'), (PROGRAM, 'http://127.0.0.1:80/'),
                (PROGRAM, 'http://127.0.0.1:99999/'), (PROGRAM, HERE + 'x'), (PROGRAM, HERE + '?x'), (PROGRAM, HERE + '#x'), (PROGRAM, HERE + '\n'),
                (PROGRAM, 'http://127.0.0.1:7391@evil.example/'), (PROGRAM, 'http://127.0.0.1.evil.example:7391/'), (PROGRAM, 'http://evil.example:7391/'),
                (PROGRAM, site(PROGRAM)), ('shop.example', HERE), ('shop.example', site('evil.example')), ('shop.example', site('shop.example') + '/'),
                ('shop.example', 'https://shop.example/authority/v0/return/signin'), ('shop.example', 'http://shop.example/authority/v0/return/key'),
                ('program:', HERE), ('program:-a', HERE), ('program:a-', HERE), ('program:A', HERE), ('program:shop.example', HERE), ('program:a b', HERE),
                ('program:' + 'a' * 41, HERE), ('program:8443', site('program:8443')), ('', HERE)):
            with self.assertRaises(P.ProtocolError, msg=(name, back)):
                A.request_of(query(name, back), keys=True)

    def test_what_is_asked(self):
        self.assertEqual(A.request_of(query(earlier='3,0'), keys=True)['earlier'], [3, 0])
        for more in ({'to': ''}, {'to': TO[:-2]}, {'to': '04' + TO[2:]}, {'to': '02' + 'ff' * 32}, {'to': '02' + '00' * 31 + '05'}, {'to': TO.upper()}, {'to': TO + '\n'},
                     {'earlier': ''}, {'earlier': '-1'}, {'earlier': '1,1'}, {'earlier': '1,'}, {'earlier': '1024'}, {'earlier': '\u0661'},
                     {'earlier': '0,1,2,3,4,5,6,7,8'}):
            with self.assertRaises(P.ProtocolError, msg=more):
                A.request_of(query(**more), keys=True)
        with self.assertRaises(P.ProtocolError):
            A.request_of(query() + '&context=program%3Aother', keys=True)
        with self.assertRaises(P.ProtocolError):        # the extension's helper does not give keys out
            A.request_of(query('shop.example', site('shop.example')))

    def test_only_the_one_who_asked_opens_it(self):
        keys = [(5, b'5' * 32), (0, b'0' * 32)]
        sealed = N.seal(bytes.fromhex(TO), PROGRAM, keys)
        self.assertEqual(N.open_answer(SECRET, PROGRAM, sealed), keys)
        self.assertNotEqual(sealed, N.seal(bytes.fromhex(TO), PROGRAM, keys))
        for secret, name, answer in ((bytes(31) + b'\x08', PROGRAM, sealed), (SECRET, 'program:other', sealed), (SECRET, PROGRAM, sealed[:-1]),
                                     (SECRET, PROGRAM, sealed[:-1] + bytes([sealed[-1] ^ 1])), (SECRET, PROGRAM, sealed[:33])):
            with self.assertRaises((aead.BadTag, ValueError)):
                N.open_answer(secret, name, answer)

    def test_the_keys(self):
        two = SEED, K.bip39_seed('zoo ' * 11 + 'wrong')
        branches = [K.everyday_branch(s, 0, 4) for s in two]
        # made before the second seed was added, it is needed to open what is there
        self.assertEqual(N.keys_for('shop.example', [(4, branches), (4, branches[:1])]), [(4, own_key('shop.example', 4, two)), (4, own_key('shop.example', 4))])
        everyday = K.everyday_seckey_from_branches(branches, 'shop.example')
        given = [k for _, k in N.keys_for('shop.example', [(4, branches)])]
        self.assertFalse({everyday, K.everyday_secret(branches, 'shop.example')} & set(given))
        # the one that programs got before came from the curve key alone
        self.assertNotIn(tagged_hash('authority/v0/encryption-key', everyday), given)
        with self.assertRaises(P.ProtocolError):
            N.keys_asked({'context': PROGRAM, 'to': TO, 'earlier': [2]}, 1, lambda g: [])

    def test_what_was_given_stays(self):
        """The seed is replaced and no password needs the old key: only what was written down opens the old files."""
        def ask(name, dev=None, **more) -> list:
            r = A.request_of(query(name, HERE if name == PROGRAM else site(name), **more), keys=True)
            return N.open_answer(SECRET, name, bytes.fromhex(signing.sign(home, store, r, dev)['answer']))
        new = K.bip39_seed('zoo ' * 11 + 'wrong')
        with tempfile.TemporaryDirectory() as home:
            store = FileStore(home)
            put_everyday(store, 0, everyday_record(0, 0, [K.everyday_branch(SEED, 0, 0)]))
            old = [(0, own_key(PROGRAM))]
            store.put('given', hashlib.sha256(PROGRAM.encode()).hexdigest()[:32], before := json.dumps([(0, 'ab' * 32)]).encode())
            self.assertEqual([ask(PROGRAM), ask(PROGRAM)], [old, old])      # and none of an earlier kind, which stay as they are
            self.assertEqual([store.get('given', n) for n in store.names('given')], [before])
            replace.keep(store, 0, [K.everyday_branch(SEED, 0, 0)])
            put_everyday(store, 0, everyday_record(0, 1, [K.everyday_branch(new, 0, 1)]))
            replace.prune(store, S.Sites())
            self.assertEqual(replace.keys(store, 0), [])
            now = [(1, own_key(PROGRAM, 1, [new])), *old]
            self.assertEqual([ask(PROGRAM), ask(PROGRAM)], [now, now])
            self.assertEqual(ask('shop.example'), [(1, own_key('shop.example', 1, [new]))])      # and nobody else gets them
            with self.assertRaises(DeviceUnavailable):
                ask('shop.example', earlier='0')
            # one that has all that are here with a number, and still asks for it, wants the key of another computer
            other_seed = types.SimpleNamespace(get_everyday_branches=lambda g, i: [K.everyday_branch(SEED, i, g)])
            self.assertEqual(ask('shop.example', other_seed, earlier='1'),
                             [(1, own_key('shop.example', 1, [new])), (1, own_key('shop.example', 1))])
            # with a lower number than one before, the key of now is still the first
            put_everyday(store, 0, everyday_record(0, 0, [K.everyday_branch(new, 0, 0)]))
            self.assertEqual(ask('a.example'), [(0, own_key('a.example', 0, [new]))])
            self.assertEqual(ask(PROGRAM)[0], (0, own_key(PROGRAM, 0, [new])))
            put_everyday(store, 0, everyday_record(0, 1, [K.everyday_branch(new, 0, 1)]))
            name, other = (hashlib.sha256(n.encode()).hexdigest()[:32] for n in (PROGRAM, 'shop.example'))
            store.put(signing.GIVEN, name, b'{')
            self.assertEqual(ask(PROGRAM), now[:1])
            self.assertIn(b'{', [store.get(signing.GIVEN, n) for n in store.names(signing.GIVEN)])       # set aside
            with mock.patch.object(store, 'put', side_effect=OSError), self.assertRaises(OSError):      # not written down, not given
                store.delete(signing.GIVEN, other)
                ask('shop.example')


    def test_none_is_lost_when_there_are_many(self):
        seeds = [K.bip39_seed(T.MNEMONIC, str(i)) for i in range(5)]
        every = {g: [K.everyday_branch(s, 0, g) for s in seeds] for g in range(80)}
        given = []
        for g in every:
            given = N.keys_asked({'context': PROGRAM, 'earlier': []}, g, lambda g: [every[g]], given)
        self.assertEqual(len(given), 400)
        first = N.keys_for(PROGRAM, [(0, every[0])])
        every[0] = [K.everyday_branch(K.bip39_seed('zoo ' * 11 + 'wrong'), 0, 0)]       # replaced: only what was written down is left
        for earlier, there in ([], False), ([0], True):
            r = {'context': PROGRAM, 'to': TO, 'earlier': earlier}
            got = N.open_answer(SECRET, PROGRAM, bytes.fromhex(N.answer(r, N.keys_asked(r, 79, lambda g: [every[g]], given))['answer']))
            self.assertEqual((len(got), got[0], set(first) <= set(got)), (N.KEYS_MAX, N.keys_for(PROGRAM, [(79, every[79])])[0], there))


class Page(T.WebCase):
    def get_key(self, q) -> tuple:
        r = self.approval(f'{self.app_url}/authorize?{q}')
        out = self.approve(r)
        self.assertEqual(out.status, 200, out.body)
        self.assertNotIn('<form', out.body)
        url = html.unescape(re.search(r'http-equiv="refresh" content="0;url=([^"]+)"', out.body)[1])
        back, answer = url.split('#allodial-key=')
        return r.body, back, bytes.fromhex(answer)

    def test_a_program_and_a_site(self):
        for name, back in (PROGRAM, HERE), ('shop.example', site('shop.example')):
            body, went, answer = self.get_key(query(name, back))
            self.assertIn(f'{name} wants you to give it the key', body)
            self.assertEqual((went, N.open_answer(SECRET, name, answer)), (back, [(0, own_key(name))]))

    def test_nothing_without_a_yes(self):
        r = self.b.get(f'{self.app_url}/authorize?{query()}')
        self.assertNotIn('allodial-key=', r.body)
        denied = self.b.post(self.app_url + '/deny', {'nonce': T.nonce(r.body)}, {'Origin': self.app_url})
        self.assertIn(f'content="0;url={HERE}#allodial-key=denied"', denied.body)
        self.assertEqual(self.approve(r).status, 403)
        self.assertEqual(self.b.get(f'{self.app_url}/authorize?{query(back=site("shop.example"))}').status, 400)
        self.assertEqual(self.approve(self.approval(f'{self.app_url}/authorize?{query(earlier="7")}')).status, 500)      # there is no such key yet


if __name__ == '__main__':
    unittest.main()
