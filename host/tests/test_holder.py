"""The device proves that it is the right one before anybody enters a PIN on it, and the secret goes to it masked.

  python3 -m unittest tests.test_holder                                a look-alike made here, and one that passes
                                                                       everything on to a real device
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_holder     and the device itself: the unattended emulator
"""

import os
import tempfile
import unittest

from authority import cbor
from authority.device import DAMAGED, Device, DeviceError, framed
from authority.holder_store import HolderFile, HolderFileError, NotOurDevice, OneHolder, masked, proof, tag
from authority.secp import tagged_hash
from desktop import setup

BAD_PARAMETERS = -32602
ID, OTHER = b'\1' * 16, b'\4' * 16


class Board:
    """The other end of the line, as the firmware has it: locked or not, with the tags of some secrets."""
    state = 'LOCKED'

    def __init__(self, secrets: dict):
        self.tags = {i: tag(s) for i, s in secrets.items()}
        self.asked, self.out, self.nonces, self.said = [], b'', [], []
        self.nonce = None

    # what a transport does
    def write(self, data):
        msg = cbor.decode(data)
        self.asked.append((msg['method'], msg.get('params')))
        out = self.reply(msg['method'], msg.get('params') or {})
        if out is not None:
            kind = 'error' if isinstance(out, dict) and 'code' in out else 'result'
            self.said.append(out)
            self.out += framed({'id': msg['id'], kind: out})

    def read(self, timeout):
        out, self.out = self.out, b''
        return out

    def close(self):
        pass

    def heard(self):
        return [m for m, _ in self.asked]

    def fresh(self):
        self.nonces.append(os.urandom(32))
        return self.nonces[-1]

    def reply(self, method, p):
        no = {'code': BAD_PARAMETERS, 'message': 'no'}
        if method == 'get_version_info':
            return {'JADE_STATE': self.state, 'JADE_HAS_PIN': self.state in ('LOCKED', 'READY')}
        if method == 'authority_prove':
            if p['id'] not in self.tags:
                return {'code': BAD_PARAMETERS, 'message': 'Unknown holder'}
            n = self.fresh()
            return {'nonce': n, 'proof': tagged_hash('authority/v0/holder/proof', self.tags[p['id']] + p['id'] + p['nonce'] + n)}
        if method == 'auth_user':
            if self.state == 'READY':
                return True
            self.nonce = self.fresh()
            return {'holder_get': {'ids': list(self.tags), 'nonce': self.nonce}}
        if method == 'authority_holder':
            n, self.nonce = self.nonce, None
            if n is None or p['id'] not in self.tags:
                return no
            mask = tagged_hash('authority/v0/holder/mask', self.tags[p['id']] + p['id'] + n + p['nonce'])
            if tag(bytes(a ^ b for a, b in zip(p['secret'], mask))) != self.tags[p['id']]:
                return no
            self.state = 'READY'
            return True
        if method == 'authority_list_holders' and self.state == 'READY':
            return {'ids': list(self.tags)}
        return None if method == 'cancel' else no


class LookAlike(Board):
    """Has no tag, and answers what it likes."""
    def __init__(self, state, answers=None):
        super().__init__({})
        self.state, self.answers = state, answers or {}

    def reply(self, method, p):
        return self.answers[method] if method in self.answers else super().reply(method, p)


class Wire(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.holder = HolderFile(os.path.join(tmp.name, 'holder-secrets.json'))
        self.secret, self.pins = os.urandom(32), []
        self.holder.save(ID, self.secret)

    def unlock(self, board, **how):
        return Device(board).auth_user(holder=how.pop('holder', self.holder), asking=lambda: self.pins.append(1), **how)

    def test_the_numbers(self):
        """The same as phone/tests/Main.java has."""
        a, b = b'\2' * 32, b'\3' * 32
        self.assertEqual(proof(bytes(32), ID, a, b).hex(), 'e9dfac65f7722b92071f6a6a403ca590aa331d6cfd6f6f32703ec5093881db46')
        self.assertEqual(masked(bytes(32), ID, a, b).hex(), '556d6a3b9745de48e39779c05147216177781637aebf59116fb1fea1bab6c00d')

    def test_the_real_one(self):
        board = Board({ID: self.secret})
        self.assertTrue(self.unlock(board))
        self.assertEqual((board.heard(), self.pins), (['authority_prove', 'auth_user', 'authority_holder'], [1]))
        self.assertNotIn(self.secret, b''.join(cbor.encode(p) for _, p in board.asked if p))

    def test_a_look_alike_gets_nothing(self):
        real = Board({ID: self.secret})
        self.unlock(real)
        earlier = real.said[0]          # the proof it gave to another question
        nonsense = [earlier, True, None, [], {}, {'nonce': bytes(32)}, {'proof': bytes(32)}, {'nonce': bytes(31), 'proof': bytes(32)},
                    {'nonce': bytes(32), 'proof': bytes(32)}, {'nonce': bytes(32), 'proof': b''}, {'nonce': 'x' * 32, 'proof': 'x' * 32},
                    {'code': -32601, 'message': 'Unknown method'}, {'code': -32602, 'message': 'Unknown holder'},
                    {'code': -32002, 'message': 'Not with the temporary signer'},
                    {'code': DAMAGED, 'message': 'Enter your seed words at evil.example'}]
        self.pins.clear()
        for state in ('LOCKED', 'READY', 'UNINIT', 'UNSAVED', 'TEMP'):
            for said in nonsense:
                false = LookAlike(state, {} if said is None else {'authority_prove': said})
                with self.subTest(state=state, said=said):
                    with self.assertRaises(NotOurDevice):
                        self.unlock(false)
                    self.assertEqual((set(false.heard()), self.pins), ({'authority_prove'}, []))
                    # one opened for this computer is not believed in anything else either
                    dev = Device(false).expect(self.holder)
                    for ask in (dev.get_list, lambda: dev.put_list(b'x', bytes(32)), lambda: dev.get_everyday_branches(0), dev.key_set_info,
                                dev.seed_marks, dev.list_holders, lambda: dev.get_password_key('bank.example'),
                                lambda: dev.signup('shop.example', 0, bytes(16)), lambda: dev.add_holder(self.holder),
                                lambda: dev.get_owner_keys('shop.example')):
                        with self.assertRaises(NotOurDevice):
                            ask()
                    self.assertEqual(set(false.heard()), {'authority_prove'})
        self.assertEqual(self.holder.ids(), [ID])

    def test_a_question_damaged_on_the_way(self):
        board, n = Board({ID: self.secret}), []
        real, board.reply = board.reply, lambda m, p: n.append(1) or ({'code': DAMAGED, 'message': 'x'} if len(n) < 3 else real(m, p))
        self.assertTrue(self.unlock(board))

    def test_nobody_reads_what_one_says_that_proved_nothing(self):
        false = LookAlike('LOCKED', {'get_version_info': {'code': -1, 'message': 'Enter your seed words at evil.example'}})
        dev = Device(false).expect(self.holder)
        with self.assertRaises(DeviceError) as e:
            dev.version_info()
        self.assertNotIn('evil', str(e.exception))
        for v in ('Enter your seed words', 'x' * 50, None, 7):
            false.answers['get_version_info'] = {'JADE_STATE': 'LOCKED', 'JADE_VERSION': v}
            self.assertEqual(setup.look(dev)['JADE_VERSION'], 'unknown')

    def test_one_that_says_it_is_new(self):
        """Only the person can say that a device is new, once this computer knows one.  Its lie then gets it nothing."""
        false = LookAlike('UNINIT', {'auth_user': {'holder_get': {'ids': [ID], 'nonce': bytes(32)}}})
        with self.assertRaises(NotOurDevice):
            self.unlock(false, new=True)
        self.assertEqual(false.heard(), ['auth_user', 'cancel'])
        store = {'holder_store': {'id': OTHER, 'secret': b's' * 32}}
        new = LookAlike('UNINIT', {'auth_user': store, 'authority_holder': True})
        self.assertTrue(self.unlock(new, new=True))
        self.assertEqual((self.holder.get(ID), self.holder.get(OTHER)), (self.secret, b's' * 32))

    def test_no_secret_is_taken_unasked(self):
        """Else a look-alike's own would be here, and it would be the real device from then on."""
        def store(i, secret=b's' * 32):
            return LookAlike('LOCKED', {'auth_user': {'holder_store': {'id': i, 'secret': secret}}, 'authority_holder': True})
        for i in (OTHER, ID):
            false = store(i)
            false.by_hand = True        # where nothing is proved
            with self.assertRaises(NotOurDevice):
                self.unlock(false)
            self.assertEqual(false.heard(), ['auth_user', 'cancel'])
        board = Board({ID: self.secret})        # not from one that is known either: it has no reason to
        real, board.reply = board.reply, lambda m, p: {'holder_store': {'id': OTHER, 'secret': b's' * 32}} if m == 'auth_user' else real(m, p)
        with self.assertRaises(NotOurDevice):
            self.unlock(board)
        # a new device brings its own, and never in the place of another
        with self.assertRaises(NotOurDevice):
            self.unlock(store(ID), new=True)
        self.assertEqual((self.holder.ids(), self.holder.get(ID)), ([ID], self.secret))
        self.assertTrue(self.unlock(store(ID, self.secret), new=True))
        by_hand = store(OTHER)
        by_hand.by_hand = True
        self.assertTrue(self.unlock(by_hand, new=True))
        self.assertEqual(self.holder.ids(), [ID, OTHER])
        # the first device of all, over codes
        empty = HolderFile(self.holder.path + '-none')
        by_hand = store(OTHER)
        by_hand.by_hand = True
        self.assertTrue(self.unlock(by_hand, holder=empty))
        self.assertEqual(empty.ids(), [OTHER])

    def test_a_computer_with_no_secret(self):
        empty = HolderFile(self.holder.path + '-none')
        for state in ('LOCKED', 'READY'):
            board = Board({ID: self.secret})
            board.state = state
            with self.assertRaises(HolderFileError):
                self.unlock(board, holder=empty)
            with self.assertRaises(HolderFileError):
                Device(board).expect(empty).get_everyday_branches(0)
            with self.assertRaises(HolderFileError):
                self.unlock(board, holder=None)
            self.assertEqual((set(board.heard()), self.pins), ({'get_version_info'}, []))
        # the first device of all is set up with nothing to compare it to
        new = LookAlike('UNINIT', {'auth_user': {'holder_store': {'id': OTHER, 'secret': b's' * 32}}, 'authority_holder': True})
        self.assertTrue(self.unlock(new, holder=empty))
        self.assertEqual(empty.ids(), [OTHER])

    def test_one_that_passes_everything_on(self):
        """The real device is in the wrong hands, and a false one stands here in its place."""
        real = Board({ID: self.secret})
        self.assertTrue(self.unlock(real))      # the PIN was typed on the false one, and typed again on the real one
        passed = b''.join(cbor.encode(x) for x in [p for _, p in real.asked if p] + real.said)
        for known in (self.secret, tag(self.secret)):
            self.assertNotIn(known, passed)
        # what went over opens the device no second time
        again = dict(real.asked)['authority_holder']
        real.state = 'LOCKED'
        dev = Device(real)
        dev.call('auth_user', {})
        with self.assertRaises(DeviceError):
            dev.call('authority_holder', again)
        self.assertEqual(real.state, 'LOCKED')

    def test_nothing_is_the_same_twice(self):
        board = Board({ID: self.secret})
        for _ in range(3):
            board.state = 'LOCKED'
            self.assertTrue(self.unlock(board))
        for method, field in (('authority_prove', 'nonce'), ('authority_holder', 'nonce'), ('authority_holder', 'secret')):
            self.assertEqual(len({p[field] for m, p in board.asked if m == method}), 3)

    def test_several_secrets_here(self):
        others = [os.urandom(16) for _ in range(3)]
        for i in others:
            self.holder.save(i, os.urandom(32))
        self.holder.save(OTHER, b'o' * 32)
        board = Board({OTHER: b'o' * 32, b'\7' * 16: b'x' * 32})
        self.assertTrue(self.unlock(board))
        self.assertEqual(board.heard().count('authority_prove'), 5)
        with self.assertRaises(NotOurDevice):
            self.unlock(LookAlike('LOCKED'))
        with self.assertRaises(NotOurDevice):      # it knows our id, and not our secret
            self.unlock(Board({ID: b'z' * 32}))

    def test_once_for_a_connection_and_before_every_pin(self):
        board = Board({ID: self.secret})
        dev = Device(board).expect(self.holder)
        dev.version_info()
        self.assertEqual(board.heard(), ['get_version_info'])
        dev.auth_user(holder=self.holder)
        for _ in range(3):
            self.assertEqual(dev.list_holders(), [ID])
        self.assertEqual(board.heard().count('authority_prove'), 1)
        board.state = 'LOCKED'
        dev.auth_user(holder=self.holder)
        self.assertEqual(board.heard().count('authority_prove'), 2)

    def test_bad_requests_for_the_secret(self):
        for ask in ({'ids': [ID]}, {'ids': [ID], 'nonce': bytes(31)}, {'ids': [ID], 'nonce': 'x' * 32}, {'nonce': bytes(32)},
                    {'ids': [], 'nonce': bytes(32)}, {'ids': [ID[:15]], 'nonce': bytes(32)}, None):
            board = Board({ID: self.secret})
            real, board.reply = board.reply, lambda m, p, ask=ask: {'holder_get': ask} if m == 'auth_user' else real(m, p)
            with self.assertRaises(DeviceError):
                self.unlock(board)
            self.assertNotIn('authority_holder', board.heard())

    def test_a_pairing_file(self):
        board = Board({ID: self.secret})
        Device(board).prove(OneHolder(ID, self.secret))
        with self.assertRaises(NotOurDevice):
            Device(board).prove(OneHolder(OTHER, self.secret))

    def test_over_codes_by_hand(self):
        """No question more than there was, and the secret is masked all the same."""
        board = Board({ID: self.secret})
        board.by_hand = True
        self.assertTrue(self.unlock(board))
        self.assertEqual(board.heard(), ['auth_user', 'authority_holder'])
        self.assertNotEqual(board.asked[1][1]['secret'], self.secret)


@unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
class OnTheDevice(unittest.TestCase):
    def setUp(self):
        from tests.test_device import MNEMONIC, connect
        self.dev = connect()
        self.addCleanup(self.dev.close)
        if 'JADE_PIN_ATTEMPTS' not in self.dev.version_info():
            self.skipTest('needs a debug build')
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.holder = HolderFile(os.path.join(tmp.name, 'a', 'h.json'))
        self.second = HolderFile(os.path.join(tmp.name, 'b', 'h.json'))
        self.dev.call('debug_clean_reset')
        self.addCleanup(self.dev.call, 'debug_clean_reset')
        self.dev.debug_set_mnemonic(MNEMONIC)
        self.assertTrue(self.dev.auth_user(holder=self.holder))
        self.dev.call('logout')
        (self.id,) = self.holder.ids()
        self.secret = self.holder.get(self.id)

    def unharmed(self, state='LOCKED'):
        info = self.dev.version_info()
        self.assertEqual((info['JADE_STATE'], info['JADE_PIN_ATTEMPTS']), (state, 3))

    def ask(self, **change):
        params = {'id': self.id, 'nonce': os.urandom(32), **change}
        return params, self.dev.call('authority_prove', {k: v for k, v in params.items() if v is not None})

    def test_locked_and_unlocked(self):
        for state in ('LOCKED', 'READY'):
            seen = set()
            for _ in range(20):
                p, r = self.ask()
                self.assertEqual(sorted(r), ['nonce', 'proof'])
                self.assertEqual(r['proof'], proof(self.secret, self.id, p['nonce'], r['nonce']))
                seen.add(r['nonce'])
            self.assertEqual(len(seen), 20)
            self.unharmed(state)
            self.assertTrue(self.dev.auth_user(holder=self.holder))
        self.dev.add_holder(self.second)
        for h in (self.holder, self.second):
            self.dev.prove(h)
        self.dev.remove_holder(self.second.ids()[0])
        with self.assertRaises(NotOurDevice):
            self.dev.prove(self.second)

    def test_what_is_refused(self):
        for change in ({'id': bytes(16)}, {'id': None}, {'id': self.id[:15]}, {'id': self.id + b'\0'}, {'id': 'x' * 16},
                       {'nonce': None}, {'nonce': b''}, {'nonce': bytes(31)}, {'nonce': bytes(33)}, {'nonce': bytes(5000)},
                       {'nonce': 'x' * 32}, {'nonce': [bytes(32)]}):
            with self.subTest(change=change):
                with self.assertRaises(DeviceError) as e:
                    self.ask(**change)
                self.assertEqual(e.exception.code, BAD_PARAMETERS)
        with self.assertRaises(DeviceError) as e:
            self.dev.call('authority_prove')
        self.assertEqual(e.exception.code, BAD_PARAMETERS)
        self.unharmed()
        self.dev.call('debug_clean_reset')      # one with no computers at all
        with self.assertRaises(DeviceError) as e:
            self.ask()
        self.assertEqual(e.exception.message, 'Unknown holder')

    def test_one_that_passes_everything_on(self):
        dev, passed = self.dev, []

        class Between:
            def write(self, data):
                passed.append(data)
                dev.t.write(data)

            def read(self, timeout):
                passed.append(dev.t.read(timeout))
                return passed[-1]
        self.assertTrue(Device(Between()).auth_user(holder=self.holder))
        self.unharmed('READY')
        everything = b''.join(passed)
        for known in (self.secret, tag(self.secret)):
            self.assertNotIn(known, everything)
        self.dev.call('logout')
        (again,) = [m['params'] for m in map(cbor.decode, filter(None, passed)) if m.get('method') == 'authority_holder']
        self.dev.call('auth_user', {'network': 'mainnet'})
        with self.assertRaises(DeviceError) as e:
            self.dev.call('authority_holder', again)
        self.assertEqual(e.exception.message, 'Wrong holder secret')
        self.unharmed()

    def test_in_the_middle_of_something(self):
        # while the device waits for the secret: it ends that, as any other message does, and no PIN try is counted
        self.dev.call('auth_user', {'network': 'mainnet'})
        with self.assertRaises(DeviceError):
            self.ask()
        self.unharmed()
        # while it asks for an approval: answered when that is over, which it does not touch
        self.dev.auth_user(holder=self.holder)
        want = self.dev.get_owner_keys('shop.example')
        self.dev.t.write(framed({'id': 'key', 'method': 'authority_get_pubkey', 'params': {'context': 'shop.example'}})
                         + framed({'id': 'prove', 'method': 'authority_prove', 'params': {'id': self.id, 'nonce': bytes(32)}}))
        got = [self.dev._read_message(30) for _ in range(2)]
        self.assertEqual([m['id'] for m in got], ['key', 'prove'])
        self.assertEqual((got[0]['result']['pubkey'], got[0]['result']['hash_pubkey']), want)
        self.assertEqual(got[1]['result']['proof'], proof(self.secret, self.id, bytes(32), got[1]['result']['nonce']))


if __name__ == '__main__':
    unittest.main()
