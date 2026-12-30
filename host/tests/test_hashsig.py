"""The hash-based signature: NIST's examples of SLH-DSA-SHA2-128f, OpenSSL's signatures and ours checked by each other, and the
firmware's C code (built by tests/c/build.sh) giving the same as the reference, byte for byte.

NIST_FILES=<folder> takes the examples from NIST's whole files instead of the part that is here (vectors/slh_dsa_from_nist.py)."""
import gzip
import hashlib
import json
import os
import random
import subprocess
import tempfile
import unittest
from unittest import mock

from authority import hashsig as hs
from tests.vectors import slh_dsa_from_nist as nist

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, '..', 'build', 'hashsig_cli')
STACK = os.path.join(HERE, '..', 'build', 'stack_cli')

KEY0 = bytes(range(32))
RUN = 33 + 22           # the trees that are computed for one signature: 33 few-time ones, then one a layer
PK0 = bytes.fromhex('eccf5b04942cfd7a219c0ae8c48e3b9ef95e8608d6c302c95b6c7262a838764b')


def examples() -> dict:
    if os.environ.get('NIST_FILES'):
        return nist.taken(os.environ['NIST_FILES'])
    with gzip.open(nist.OUT) as f:
        return json.load(f)


def signed(case: dict) -> bytes:
    """What the signature of an example is made over."""
    message = bytes.fromhex(case['message'])
    return message if case['internal'] else hs.pure(message, bytes.fromhex(case['context']))


class Driver(unittest.TestCase):
    """The firmware's code, one question a line."""

    @classmethod
    def setUpClass(cls):
        cls.p = subprocess.Popen([CLI], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.p.stdin.close()
        cls.p.stdout.close()
        cls.p.wait()

    def q(self, what, *args):
        self.p.stdin.write(' '.join([what, *(a.hex() or '-' for a in args)]) + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()


class Nist(unittest.TestCase):
    """Every example of the set for keys and for checking, and those for signing."""

    @classmethod
    def setUpClass(cls):
        cls.examples = examples()

    def test_keys(self):
        self.assertEqual(len(self.examples['keyGen']), 10)
        for t in self.examples['keyGen']:
            with self.subTest(t['tcId']):
                self.assertEqual(self.key(*(bytes.fromhex(t[k]) for k in ('skSeed', 'skPrf', 'pkSeed'))), bytes.fromhex(t['pk']))

    def test_signing(self):
        self.assertGreaterEqual(len(self.examples['sigGen']), 9)
        for t in self.examples['sigGen']:
            with self.subTest(t['tcId']):
                sk, m = bytes.fromhex(t['sk']), signed(t)
                rand = sk[32:48] if t['deterministic'] else bytes.fromhex(t['additionalRandomness'])
                sig = self.sign(sk[:16], sk[16:32], sk[32:48], m, hs.prf_msg(sk[16:32], rand, m))
                self.assertEqual(hashlib.sha256(sig).hexdigest(), t['signature_sha256'])

    def test_checking(self):
        self.assertEqual([len(self.examples['sigVer']), sum(t['testPassed'] for t in self.examples['sigVer'])], [28, 4])
        for t in self.examples['sigVer']:
            with self.subTest(t['tcId'], reason=t['reason']):
                self.assertIs(self.verify(bytes.fromhex(t['pk']), signed(t), bytes.fromhex(t['signature'])), t['testPassed'])

    def key(self, *seeds):
        return hs.Key.from_seeds(*seeds).public

    def sign(self, sk_seed, sk_prf, pk_seed, m, r):
        return hs.sign_internal(hs.Key.from_seeds(sk_seed, sk_prf, pk_seed), m, r)

    def verify(self, pk, m, sig):
        return hs.verify_internal(pk, m, sig)


@unittest.skipUnless(os.path.exists(STACK), 'run tests/c/build.sh first')
class Stack(unittest.TestCase):
    def test_nothing_secret_stays_on_the_stack(self):
        """After a key was made, a signature, and either part of its randomizer"""
        r = subprocess.run([STACK], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.count(': no key, ')), (0, 4), r.stdout)


@unittest.skipUnless(os.path.exists(CLI), 'run tests/c/build.sh first')
class NistFirmware(Nist, Driver):

    @classmethod
    def setUpClass(cls):
        Driver.setUpClass.__func__(cls)
        cls.examples = examples()

    def key(self, *seeds):
        return bytes.fromhex(self.q('nistkey', b''.join(seeds)))

    def sign(self, sk_seed, sk_prf, pk_seed, m, r):
        return bytes.fromhex(self.q('nistsign', sk_seed + sk_prf + pk_seed, m, r))

    def verify(self, pk, m, sig):
        return {'1': True, '0': False}[self.q('nistverify', pk, m, sig)]


def openssl(*args) -> subprocess.CompletedProcess:
    return subprocess.run(['openssl', *args], capture_output=True)


def openssl_knows() -> bool:
    try:
        return b'SLH-DSA-SHA2-128f' in openssl('list', '-signature-algorithms').stdout
    except OSError:
        return False


@unittest.skipUnless(openssl_knows(), 'these need OpenSSL 3.5 or later, and there is none here that knows SLH-DSA')
class OpenSSL(unittest.TestCase):
    """A program that has nothing from us takes our signatures, and we take the ones it makes."""

    # a public key as X.509 writes it, without the key: the number is id-slh-dsa-sha2-128f
    HEAD = bytes.fromhex('3030300b0609608648016503040315032100')

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = d.name

    def file(self, name, data=None) -> str:
        path = os.path.join(self.d, name)
        if data is not None:
            with open(path, 'wb') as f:
                f.write(data)
        return path

    def takes(self, pk, msg, sig) -> bool:
        r = openssl('pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', self.file('public', self.HEAD + pk),
                    '-rawin', '-in', self.file('message', msg), '-sigfile', self.file('signature', sig))
        self.assertIn(b'Signature Verif' if r.returncode else b'Verified Successfully', r.stdout + r.stderr)
        return r.returncode == 0

    def test_it_takes_ours(self):
        for i in range(25):
            key, msg = hs.Key(os.urandom(32)), os.urandom(32)
            r = hs.randomizer(hs.device_part(key, msg, os.urandom(32)), os.urandom(32))
            sig = hs.sign_with(key, msg, r) if i % 2 else hs.sign(key, msg)     # with a device and without
            self.assertTrue(self.takes(key.public, msg, sig))
            at = random.randrange(len(sig))
            for bad in (sig[:at] + bytes([sig[at] ^ 1]) + sig[at + 1:], sig[:-1]):
                self.assertFalse(self.takes(key.public, msg, bad))

    def test_we_take_its_own(self):
        for _ in range(25):
            private, msg, out = self.file('private'), os.urandom(32), self.file('made')
            self.assertEqual(openssl('genpkey', '-algorithm', 'SLH-DSA-SHA2-128f', '-out', private).returncode, 0)
            public = openssl('pkey', '-in', private, '-pubout', '-outform', 'DER').stdout
            self.assertEqual(public[:-32], self.HEAD)
            sign = ('pkeyutl', '-sign', '-inkey', private, '-rawin', '-in', self.file('message', msg), '-out', out)
            self.assertEqual(openssl(*sign).returncode, 0)
            with open(out, 'rb') as f:
                sig = f.read()
            self.assertTrue(hs.verify(public[-32:], msg, sig))
            self.assertFalse(hs.verify(public[-32:], msg[::-1], sig))
            # one with a context is another signature
            self.assertEqual(openssl(*sign, '-pkeyopt', 'context-string:a').returncode, 0)
            with open(out, 'rb') as f:
                sig = f.read()
            self.assertTrue(hs.verify_internal(public[-32:], hs.pure(msg, b'a'), sig))
            self.assertFalse(hs.verify(public[-32:], msg, sig))


class Reference(unittest.TestCase):

    def test_fixed_key(self):
        self.assertEqual(hs.Key(KEY0).public, PK0)

    def test_sign_verify_and_reject(self):
        k = hs.Key(KEY0)
        msg = b'\x01' * 32
        sig = hs.sign(k, msg, bytes(16))
        self.assertEqual(len(sig), 17088)
        self.assertTrue(hs.verify(k.public, msg, sig))
        self.assertFalse(hs.verify(k.public, msg[:-1] + b'\x02', sig))
        self.assertFalse(hs.verify(hs.Key(bytes(32)).public, msg, sig))
        for wrong in (sig[:-1], sig + b'\x00', b'', sig[:9536], sig[1:] + sig[:1]):
            self.assertFalse(hs.verify(k.public, msg, wrong))
        for pos in (0, 15, 16, 500, 5000, 9536, hs.SIG_LEN - 1):
            bad = bytearray(sig)
            bad[pos] ^= 1
            self.assertFalse(hs.verify(k.public, msg, bytes(bad)), pos)
        for wrong in ('x', None, 5):
            self.assertFalse(hs.verify(k.public, msg, wrong))

    def test_only_the_pure_kind_with_an_empty_context(self):
        k, msg = hs.Key(KEY0), b'\x01' * 32
        for m in (hs.pure(msg, b'a'), hs.pure(msg, bytes(1)), msg, b'\x01\x00' + msg,
                  b'\x01\x00' + bytes.fromhex('0609608648016503040201') + msg):
            sig = hs.sign_internal(k, m, bytes(16))
            self.assertTrue(hs.verify_internal(k.public, m, sig))
            self.assertFalse(hs.verify(k.public, msg, sig))
        with self.assertRaises(ValueError):
            hs.pure(msg, bytes(256))

    def test_new_random_bytes_each_time_without_a_device(self):
        k = hs.Key(KEY0)
        a, b = hs.sign(k, b'm'), hs.sign(k, b'm')
        self.assertNotEqual(a[:16], b[:16])
        self.assertTrue(hs.verify(k.public, b'm', a) and hs.verify(k.public, b'm', b))
        self.assertEqual(hs.sign(k, b'm', bytes(16)), hs.sign_with(k, b'm', hs.prf_msg(k.sk_prf, bytes(16), b'\0\0m')))

    def test_all_follows_from_the_randomizer(self):
        k = hs.Key(KEY0)
        self.assertEqual(hs.sign_with(k, b'm', bytes(16)), hs.sign_with(k, b'm', bytes(16)))
        self.assertNotEqual(hs.sign_with(k, b'm', bytes(16)), hs.sign_with(k, b'm', b'\x01' + bytes(15)))

    def test_randomizer_needs_both_parts(self):
        k = hs.Key(KEY0)
        rdev = hs.device_part(k, b'm', bytes(32))
        self.assertNotEqual(rdev, hs.device_part(k, b'm', b'\x01' + bytes(31)))
        self.assertNotEqual(hs.randomizer(rdev, bytes(32)), hs.randomizer(rdev, b'\x01' + bytes(31)))


def wrong(run: int, tree: int, beside: bool):
    """One wrong bit in a tree while a signature is made: in the leaf that signs, or in the one beside it."""
    real, left = hs._climb, [run * RUN + tree]

    def climb(st, nodes, leaf, at):
        left[0] -= 1
        if left[0] == 0:
            i = leaf ^ 1 if beside else leaf
            nodes = [bytes([n[0] ^ 1]) + n[1:] if j == i else n for j, n in enumerate(nodes)]
        return real(st, nodes, leaf, at)
    return mock.patch.object(hs, '_climb', climb)


class Faults(unittest.TestCase):
    """docs/DESIGN.md section 8.  A signature with a wrong bit in it isn't given out."""

    TREES = (1, 17, 33, 34, 43, 44, 54, 55)

    def setUp(self):
        self.k, self.msg = hs.Key(KEY0), b'\x01' * 32
        self.good = hs.sign_with(self.k, self.msg, bytes(16))

    def test_the_check_alone_misses_the_leaf_beside(self):
        for tree in self.TREES:
            for beside in (False, True):
                with self.subTest(tree=tree, beside=beside), wrong(0, tree, beside):
                    sig = hs.sign_internal(self.k, hs.pure(self.msg), bytes(16))
                if tree == RUN:         # nothing signs the root of the top tree, and its path is held against the public key
                    self.assertEqual(hs.verify(self.k.public, self.msg, sig), not beside)
                    self.assertEqual(sig == self.good, not beside)
                else:
                    self.assertNotEqual(sig, self.good)
                    self.assertEqual(hs.verify(self.k.public, self.msg, sig), beside)

    def test_nothing_comes_out(self):
        for run in (0, 1):
            for tree in self.TREES:
                for beside in (False, True):
                    with self.subTest(run=run, tree=tree, beside=beside), wrong(run, tree, beside):
                        if tree == RUN and not beside:      # in nothing that is given out
                            self.assertEqual(hs.sign_with(self.k, self.msg, bytes(16)), self.good)
                            continue
                        with self.assertRaisesRegex(hs.Faulty, "^The signature didn't come out right. Try again.$"):
                            hs.sign_with(self.k, self.msg, bytes(16))
        with wrong(0, 40, True), self.assertRaises(hs.Faulty):
            hs.sign(self.k, self.msg)


@unittest.skipUnless(os.path.exists(CLI), 'run tests/c/build.sh first')
class FirmwareCode(Driver):

    def test_a_wrong_bit(self):
        k, msg = hs.Key(KEY0), b'\x01' * 32
        good = hashlib.sha256(hs.sign_with(k, msg, bytes(16))).hexdigest()
        self.assertEqual(self.q('fault', KEY0, msg, bytes(16), b'\0', b'\0'), good)
        for run in (0, 1):
            for tree in range(1, RUN + 1):
                for beside in (0, 1):
                    says = self.q('fault', KEY0, msg, bytes(16), bytes([run * RUN + tree]), bytes([beside]))
                    if tree == RUN and not beside:
                        expected = good
                    elif run or (beside and tree < RUN):
                        expected = 'again'
                    else:
                        expected = 'first'
                    self.assertEqual(says, expected, (run, tree, beside))

    def test_matches_reference(self):
        r = random.Random(20261215)
        for i in range(24):
            sec = KEY0 if i == 0 else r.randbytes(32)
            k = hs.Key(sec)
            msg = r.randbytes(r.choice([0, 1, 32, 200]))
            self.assertEqual(self.q('key', sec), k.public.hex())
            hc, he = r.randbytes(32), r.randbytes(32)
            rdev = hs.device_part(k, msg, hc)
            self.assertEqual(self.q('rdev', sec, msg, hc), rdev.hex())
            rr = hs.randomizer(rdev, he)
            self.assertEqual(self.q('rand', rdev, he), rr.hex())
            self.assertEqual(self.q('random', sec, msg, he[:16]), hs.prf_msg(k.sk_prf, he[:16], hs.pure(msg)).hex())
            sig = hs.sign_with(k, msg, rr)
            self.assertEqual(self.q('sign', sec, msg, rr), sig.hex())
            self.assertEqual(self.q('verify', k.public, msg, sig), '1')
            bad = bytearray(sig)
            bad[r.randrange(len(sig))] ^= 1 << r.randrange(8)
            for wrong in (bytes(bad), sig[:-1], sig + b'x'):
                self.assertEqual(self.q('verify', k.public, msg, wrong), '0')
            self.assertEqual(self.q('verify', k.public, msg, hs.sign_internal(k, hs.pure(msg, b'a'), rr)), '0')


if __name__ == '__main__':
    unittest.main()
