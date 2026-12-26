"""How a running device takes bytes: broken, late, joined and oversized messages, and bad parameters.

  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device_wire

Needs a debug build, like test_device.  Takes about half a minute, most of it waiting for the
device to give up on an unfinished message.
"""

import os
import random
import time
import unittest

from authority import cbor
from authority.device import Device, DeviceError
from tests.test_device import BAD_PARAMETERS, PROTOCOL_ERROR, connect

INVALID_REQUEST = -32600
UNKNOWN_METHOD = -32601
STALE = 4               # seconds; the device drops an unfinished message after 2 or 3 (main/wire.c)
INPUT_MAX = {True: 401 * 1024, False: 17 * 1024}    # with PSRAM, without (main/process.h)

DEFAULT = 'abandon ' * 11 + 'about'
PREFIXES = ('fish inne face gin orc perm usef meth fen kidn chuc part fav suns draw limb scie cran ova let slot '
            'invi sadn bana')
# 'can' and 'net' begin several words but are words themselves
EXACT = ('recy wear club hurr indu floa cust gua ae plan scan carr elec reco acco stoc insp net ups can opt brie '
         'guid priv')
AMBIGUOUS = PREFIXES.replace(' meth ', ' met ')     # metal or method


class Damaged:
    """A transport that changes the first byte of the first `times` writes, as the LilyGO's serial line once did."""
    def __init__(self, inner, times=1):
        self.inner, self.times, self.writes = inner, times, 0

    def write(self, data: bytes):
        self.writes += 1
        self.inner.write(b'\xc5' + data[1:] if self.writes <= self.times else data)

    def read(self, timeout: float) -> bytes:
        return self.inner.read(timeout)


class Board:
    """Reads one request per write, as the firmware does: rejects what is not one, answers the rest."""
    def __init__(self, before=b''):
        self.out, self.done = before, 0

    def write(self, data: bytes):
        if data[0] == 0xc5:
            self.out += rejected(len(data))
        else:
            self.done += 1
            self.out += cbor.encode({'id': cbor.decode_prefix(data)[0]['id'], 'result': True})

    def read(self, timeout: float) -> bytes:
        out, self.out = self.out, b''
        if not out:
            time.sleep(min(timeout, 0.05))
        return out


def rejected(n: int) -> bytes:
    return cbor.encode({'id': '00', 'error': {'code': INVALID_REQUEST, 'message': 'Invalid RPC Request message',
                                              'data': str(n).encode()}})


class DamagedRequests(unittest.TestCase):
    """What the computer does when the device could not read its request.  No device needed."""

    def test_sent_again_and_done_once(self):
        for times in (0, 1, 2):
            board = Board()
            line = Damaged(board, times)
            self.assertIs(Device(line).call('add_entropy', {'entropy': b'x'}, timeout=3), True)
            self.assertEqual((line.writes, board.done), (times + 1, 1))

    def test_gives_up(self):
        line = Damaged(Board(), 9)
        with self.assertRaisesRegex(DeviceError, 'damaged'):
            Device(line).call('ping', timeout=1)
        self.assertEqual(line.writes, 3)

    def test_other_bytes_rejected_are_not_ours(self):
        for n in (1, 5000):
            board = Board(rejected(n))
            self.assertIs(Device(board).call('ping', timeout=3), True)
            self.assertEqual(board.done, 1)


class WireTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.dev = connect()
            cls.info = cls.dev.version_info()
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')

    @classmethod
    def tearDownClass(cls):
        cls.dev.close()

    def setUp(self):
        # a test that failed may have left replies behind
        self.write(cbor.encode({'id': 'start', 'method': 'ping'}))
        while self.read()['id'] != 'start':
            pass

    def write(self, data: bytes):
        self.dev.t.write(data)

    def read(self) -> dict:
        return self.dev._read_message(15)

    def request(self, rid, method, params=None) -> dict:
        self.write(cbor.encode({'id': rid, 'method': method} | ({} if params is None else {'params': params})))
        reply = self.read()
        self.assertEqual(reply['id'], rid)
        return reply

    def assertRejects(self, total: int):
        """Reject messages come, however many, that count exactly `total` bytes between them."""
        seen = 0
        while seen < total:
            reply = self.read()
            self.assertEqual(reply['id'], '00')
            self.assertEqual(reply['error']['code'], INVALID_REQUEST)
            self.assertTrue(reply['error']['message'].startswith('Invalid RPC Request message'))
            seen += int(reply['error']['data'])
        self.assertEqual(seen, total)

    def assertVersion(self, reply: dict, rid: str):
        self.assertEqual(reply['id'], rid)
        self.assertIn('JADE_VERSION', reply['result'])

    # -- framing -----------------------------------------------------------------

    def test_length_in_eight_bytes(self):
        self.write(bytes.fromhex('a26269646131666d6574686f647b000000000000000470696e67'))
        reply = self.read()
        self.assertEqual(reply['id'], '1')
        self.assertIn(reply['result'], (0, 1, 2))

    def test_well_formed_but_not_a_request(self):
        for req, rid in (({'method': 'get_version_info'}, '00'), ({'id': '2'}, '2'), ({'id': 123}, '00'),
                         ({'id': '12345' * 8}, '00'), ({'method': 'x' * 40, 'id': '4'}, '4')):
            with self.subTest(req=req):
                raw = cbor.encode(req)
                self.write(raw)
                reply = self.read()
                self.assertEqual(reply['id'], rid)
                self.assertNotIn('result', reply)
                self.assertEqual(reply['error']['code'], INVALID_REQUEST)
                self.assertEqual(int(reply['error']['data']), len(raw))

    def test_not_a_message(self):
        for bad in (cbor.encode(b''), cbor.encode('not a message'), cbor.encode('a message cut short')[1:]):
            with self.subTest(bad=bad):
                self.write(bad)
                time.sleep(STALE)
                self.write(cbor.encode({'id': 'ent', 'method': 'add_entropy', 'params': {'entropy': b'noise'}}))
                self.assertRejects(len(bad))
                self.assertIs(self.read().get('result'), True)

    @unittest.skipIf(os.environ.get('DEVICE', '').startswith('tcp'), 'the emulator only looks when bytes arrive')
    def test_damaged_request_is_answered_unasked(self):
        raw = cbor.encode({'id': 'ent', 'method': 'add_entropy', 'params': {'entropy': b'noise'}})
        self.write(b'\xc5' + raw[1:])
        self.assertRejects(len(raw))
        line = Damaged(self.dev.t)
        self.assertIs(Device(line).call('add_entropy', {'entropy': b'noise'}, timeout=15), True)
        self.assertEqual(line.writes, 2)

    def test_random_bytes(self):
        noise = random.Random(12345678).randbytes(1024)
        for i in range(0, len(noise), 128):
            self.write(noise[i:i + 128])
        time.sleep(STALE)
        self.write(cbor.encode({'id': 'ent', 'method': 'add_entropy', 'params': {'entropy': b'noise'}}))
        self.assertRejects(len(noise))
        self.assertIs(self.read().get('result'), True)

    def test_message_too_big(self):
        room = INPUT_MAX[self.info['JADE_FREE_SPIRAM'] > 0]
        big = cbor.encode({'method': 'toobig', 'id': 'x', 'params': b'long' * ((room + 64) // 4)})
        for i in range(0, len(big), 4096):
            self.write(big[i:i + 4096])
        first = self.read()                 # the full buffer goes at once
        self.assertEqual((first['error']['code'], int(first['error']['data'])), (INVALID_REQUEST, room))
        time.sleep(STALE)
        self.write(cbor.encode({'id': 'ent', 'method': 'add_entropy', 'params': {'entropy': b'noise'}}))
        self.assertRejects(len(big) - room)
        self.assertIs(self.read().get('result'), True)

    def test_message_in_pieces(self):
        raw = cbor.encode({'method': 'get_version_info', 'id': '24680'})
        for part in (raw[:5], raw[5:10], raw[10:]):
            self.write(part)
            time.sleep(0.25)
        self.assertVersion(self.read(), '24680')

    def test_two_messages_at_once(self):
        raw = b''.join(cbor.encode({'method': 'get_version_info', 'id': i}) for i in ('123456', '456789'))
        for cut in (1, len(raw) // 2, len(raw) // 2 + 7, len(raw) - 1):
            self.write(raw[:cut])
            self.write(raw[cut:])
            for rid in ('123456', '456789'):
                self.assertVersion(self.read(), rid)

    # -- methods and parameters ----------------------------------------------------

    def test_ping_and_version(self):
        self.assertIn(self.request('p', 'ping')['result'], (0, 1, 2))
        self.assertVersion(self.request('v', 'get_version_info', {'nonblocking': True}), 'v')
        time.sleep(1)
        self.assertEqual(self.request('p2', 'ping')['result'], 0)      # idle

    def test_unknown_method(self):
        self.dev.debug_set_mnemonic(DEFAULT)    # without a seed the answer is 'locked'
        for method in ('dostuff', 'get', 'sign', 'authority', 'authority_', 'sign_message', 'update_pinserver'):
            with self.subTest(method=method):
                self.assertEqual(self.request('u', method, {'path': [0, 1]})['error']['code'], UNKNOWN_METHOD)

    def test_method_out_of_turn(self):
        self.dev.debug_set_mnemonic(DEFAULT)
        for method in ('authority_holder', 'authority_signature'):
            error = self.request('u', method, {'id': bytes(16)})['error']
            self.assertEqual((error['code'], error['message']), (PROTOCOL_ERROR, 'Unexpected method'))

    def test_bad_parameters(self):
        for method, params, says in (
                ('auth_user', None, 'Expecting parameters map'),
                ('auth_user', {'network': None}, 'valid network'),
                ('auth_user', {'network': 1234512345}, 'valid network'),
                ('auth_user', {'network': ''}, 'valid network'),
                ('auth_user', {'network': 'notanetwork'}, 'valid network'),
                ('auth_user', {'network': 'testnet', 'epoch': 'notanumber'}, 'valid epoch value'),
                ('add_entropy', None, 'Expecting parameters map'),
                ('add_entropy', {'entropy': None}, 'valid entropy bytes'),
                ('add_entropy', {'entropy': 1234512345}, 'valid entropy bytes'),
                ('add_entropy', {'entropy': 'notbinary'}, 'valid entropy bytes'),
                ('set_epoch', None, 'Expecting parameters map'),
                ('set_epoch', {'epoch': None}, 'valid epoch value'),
                ('set_epoch', {'epoch': 'notinteger'}, 'valid epoch value')):
            with self.subTest(method=method, params=params):
                error = self.request('b', method, params)['error']
                self.assertEqual(error['code'], BAD_PARAMETERS)
                self.assertIn(says, error['message'])

    # -- typed-in words --------------------------------------------------------------

    def test_words_and_prefixes(self):
        for words in (PREFIXES, EXACT, DEFAULT):
            with self.subTest(words=words):
                self.assertIs(self.request('m', 'debug_set_mnemonic', {'mnemonic': words}).get('result'), True)
                self.assertEqual(self.dev.version_info()['JADE_STATE'], 'READY')

    def test_bad_words(self):
        for words in (AMBIGUOUS, PREFIXES[:-4], PREFIXES + ' abandon'):
            with self.subTest(words=words):
                error = self.request('m', 'debug_set_mnemonic', {'mnemonic': words})['error']
                self.assertEqual(error['code'], BAD_PARAMETERS)
                self.assertIn('mnemonic prefixes', error['message'])

    def test_firmware_selfcheck(self):
        self.assertIsInstance(self.request('s', 'debug_selfcheck').get('result'), int)


if __name__ == '__main__':
    unittest.main()
