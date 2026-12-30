"""The webcam's side of the air gap: the page's server, and requests carried through it.

  python3 -m unittest tests.test_webcam                                     (needs qr/build.sh)
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_webcam          (and an emulator with a camera)

A thread stands in for the browser: it draws the codes the page is given and sends the pictures a webcam would
take.  What the page itself does with a real camera is not covered here.
"""

import base64
import http.client
import json
import os
import random
import threading
import time
import unittest
from unittest import mock

from authority import cbor, qr, webcam
from authority.device import Device, DeviceError
from authority.message import verify_owner_message
from tests.test_device import MNEMONIC
from tests.test_qr_airgap import CTX, OWNER_HASH_PUBKEY, OWNER_PUBKEY, QrBase

try:
    qr._load()
    BUILT = True
except FileNotFoundError:
    BUILT = False


class Browser:
    """The page's requests, by hand."""

    def __init__(self, page):
        self.page = page
        self.host, _, rest = page.link.removeprefix('http://').partition('/')
        self.key = rest.partition('key=')[2]
        self.conn = http.client.HTTPConnection(self.host, timeout=30)

    def ask(self, path, body=None, **headers):
        h = {'X_Key': self.key, 'Origin': f'http://{self.host}', **headers}
        self.conn.request('GET' if body is None else 'POST', path, body, {k.replace('_', '-'): v for k, v in h.items() if v is not None})
        r = self.conn.getresponse()
        data = r.read()
        return r.status, r.headers, data

    def state(self):
        return json.loads(self.ask('/state')[2])

    def frames(self):
        out = []
        for f in json.loads(self.ask('/codes')[2])['frames']:
            n = f['width'] * f['height']
            bits = base64.b64decode(f['bits'])
            out.append(qr.Frame(f['width'], f['height'], bytes(bits[i >> 3] >> (7 - (i & 7)) & 1 for i in range(n))))
        return out

    def look(self, gray, width=qr.CAMERA_WIDTH, height=qr.CAMERA_HEIGHT):
        status, _, data = self.ask(f'/look?width={width}&height={height}', gray)
        assert status == 200, data
        return json.loads(data)

    def read(self):
        """The request on the page, as a device would read it."""
        d = qr.UrDecoder()
        for f in self.frames():
            d.receive(qr.decode_gray(qr.camera_image(f), qr.CAMERA_WIDTH, qr.CAMERA_HEIGHT))
            if d.complete:
                return d.result()[1]


@unittest.skipUnless(BUILT, 'run qr/build.sh')
class Pages(unittest.TestCase):
    def setUp(self):
        self.page = webcam.Page(0)
        self.addCleanup(self.page.close)
        self.b = Browser(self.page)
        self.addCleanup(self.b.conn.close)
        self.t = webcam.WebcamTransport(self.page.exchange)

    def show(self, message, version=None, skip=()):
        for i, f in enumerate(qr.encode(message, version)):
            if i not in skip:
                s = self.b.look(qr.camera_image(f))
        return s

    def test_a_request_and_its_answer(self):
        self.assertEqual(self.b.state()['phase'], 'idle')
        for size in (20, 300, 9700):
            ask, reply = os.urandom(size), os.urandom(size + 1)
            self.t.write(ask)
            self.assertEqual(self.b.state()['phase'], 'ask')
            self.assertEqual(self.b.read(), ask)
            self.assertEqual(self.t.read(0), b'')
            self.assertEqual(self.show(reply)['phase'], 'press')
            self.assertEqual(self.b.frames(), [])
            self.assertEqual(self.t.read(0), reply)
            self.assertEqual(self.t.read(0), b'')

    def test_our_own_code_on_the_devices_screen_is_no_answer(self):
        self.t.write(b'x' * 900)
        for f in self.b.frames():
            self.assertEqual(self.b.look(qr.camera_image(f))['phase'], 'ask')

    def test_an_answer_still_on_show_is_not_the_next_one(self):
        for version in webcam.VERSIONS:
            first, second = os.urandom(900), os.urandom(900)
            self.t.write(b'the first request')
            frames = qr.encode(first, version)
            for f in frames:            # the page has it before the last of them
                if self.b.look(qr.camera_image(f))['phase'] == 'press':
                    break
            self.assertEqual(self.t.read(1), first)
            self.t.write(b'the second request')
            self.assertTrue(self.b.state()['press'])        # the page still says to press the button
            for f in frames:
                self.assertEqual(self.b.look(qr.camera_image(f))['phase'], 'ask', version)
            for f in qr.encode(second, version)[:1]:
                self.assertEqual(self.b.look(qr.camera_image(f))['press'], False)
            self.show(second, version)
            self.assertEqual(self.t.read(1), second)

    def test_missed_codes_and_any_order(self):
        reply = os.urandom(2000)
        frames = qr.encode(reply)
        random.Random(1).shuffle(frames)
        self.t.write(b'a short request')
        for f in frames[2:] + frames:
            self.b.look(qr.camera_image(f))
        self.assertEqual(self.t.read(0), reply)

    def test_another_message_half_way_starts_again(self):
        reply = os.urandom(2000)
        self.t.write(b'a short request')
        for f in qr.encode(os.urandom(3000))[:3]:
            self.b.look(qr.camera_image(f))
        for _ in range(2):
            self.show(reply)
        self.assertEqual(self.t.read(0), reply)

    def test_other_codes_and_nothing_at_all(self):
        self.t.write(b'a short request')
        self.b.look(qr.camera_image())
        self.b.look(qr.camera_image(noise=7))
        self.b.look(qr.camera_image(qr.encode_text('https://example.org')))
        self.assertEqual(self.b.state()['phase'], 'ask')
        for f in qr.encode(b'something else', ur_type='bytes'):
            self.b.look(qr.camera_image(f))
        self.assertEqual(self.t.read(0), b'')
        self.show(b'the right answer')
        self.assertEqual(self.t.read(0), b'the right answer')

    def test_a_stray_code_takes_nothing_off_the_page(self):
        """The answer to an earlier program's request, one with a type too long to be read, and one of a set that is never ended"""
        def message(rid, n):
            return cbor.encode({'id': rid, 'result': 'x' * n})
        self.t.write(cbor.encode({'id': '7', 'method': 'm'}))
        self.show(message('6', 900))
        self.assertEqual((self.b.state()['phase'], self.b.state()['press'], len(self.b.frames()) > 0), ('ask', True, True))
        for stray in ([qr.encode_text('ur:' + 'a' * 70 + '/taaolyaxaxax')], qr.encode(b'x' * 900, ur_type='bytes'), qr.encode(message('5', 2000))[:1]):
            for f in stray:
                self.b.look(qr.camera_image(f))
            self.assertIn(self.b.state()['phase'], ('ask', 'read'))
        for _ in range(2):
            self.show(message('7', 900))
        self.assertEqual((self.t.read(0), self.t.read(0)), (message('7', 900), b''))

    def test_an_answer_that_stops_half_way(self):
        """Its button was pressed too early, or it was an earlier one"""
        self.t.write(b'a short request')
        frames = qr.encode(os.urandom(900))
        self.b.look(qr.camera_image(frames[0]))
        self.assertEqual((self.b.state()['phase'], self.b.frames()), ('read', []))
        self.page.exchange.part_at -= webcam.PAUSE
        self.assertEqual((self.b.state()['phase'], len(self.b.frames()) > 0), ('ask', True))
        for f in frames[1:]:
            self.b.look(qr.camera_image(f))
        self.assertEqual(len(self.t.read(0)), 900)

    def test_no_two_programs_begin_with_the_same_number(self):
        self.assertEqual(len({Device(None).next_id for _ in range(20)}), 20)

    def test_nothing_is_looked_at_when_nothing_is_asked(self):
        self.assertEqual(self.show(b'nobody asked this')['phase'], 'idle')
        self.assertEqual(self.t.read(0), b'')

    def test_a_larger_picture(self):
        """A webcam's picture is larger and the code is anywhere in it."""
        self.t.write(b'a short request')
        w, h = 1280, 720
        for f in qr.encode(b'read from afar', 6):
            img = bytearray([200]) * (w * h)
            for y in range(f.height * 3):
                row = f.pixels[y // 3 * f.width:(y // 3 + 1) * f.width]
                img[(y + 90) * w + 700:(y + 90) * w + 700 + 3 * f.width] = b''.join(bytes([30 if p else 200]) * 3 for p in row)
            self.b.look(bytes(img), w, h)
        self.assertEqual(self.t.read(0), b'read from afar')

    def test_only_the_page_gets_in(self):
        self.t.write(b'not for others')
        gray = qr.camera_image()
        look = f'/look?width={qr.CAMERA_WIDTH}&height={qr.CAMERA_HEIGHT}'
        for path in ('/', '/state', '/codes', '/page.js'):
            asks = 200 if path in webcam.FILES else 403
            self.assertEqual(self.b.ask(path)[0], 200)
            self.assertEqual(self.b.ask(path, X_Key=None)[0], asks)
            self.assertEqual(self.b.ask(path, X_Key='0' * 64)[0], asks)
            self.assertEqual(self.b.ask(path, X_Key=None, Cookie=self.b.key)[0], asks)
            self.assertEqual(self.b.ask(path, Host='evil.example')[0], 403)
        self.assertEqual(self.b.ask(look, gray)[0], 200)
        self.assertEqual(self.b.ask(look, gray, Origin='http://evil.example')[0], 403)
        self.assertEqual(self.b.ask(look, gray, Origin=None)[0], 403)
        self.assertEqual(self.b.ask(look, gray, X_Key=None)[0], 403)
        self.assertIsNone(self.b.ask('/')[1]['Set-Cookie'])
        self.assertNotIn('unsafe', self.b.ask('/')[1]['Content-Security-Policy'])

    def test_bad_pictures(self):
        self.t.write(b'a short request')
        for path in ('/look', '/look?width=320&height=241', '/look?width=0&height=0', '/look?width=-320&height=-240',
                     '/look?width=1e3&height=9', '/look?width=99999999&height=99999999', '/other?width=320&height=240'):
            self.assertEqual(self.b.ask(path, qr.camera_image())[0], 400, path)
        self.assertEqual(self.b.state()['phase'], 'ask')

    def test_one_page_for_many_requests(self):
        opened = []
        with mock.patch.object(webcam, 'open_browser', lambda *a: opened.append(a)), \
                mock.patch.object(webcam.Page, 'current', self.page), mock.patch('sys.stderr'):
            webcam.Page.open('.')
            self.assertEqual(len(opened), 1)
            self.b.state()              # it is open now
            webcam.Page.open('.')
            self.assertEqual(len(opened), 1)

    def test_the_last_word_stays(self):
        self.t.write(b'the first request')
        self.t.close()
        self.assertEqual(self.b.state()['phase'], 'idle')
        self.t.write(b'the second request')
        self.show(b'the last answer')
        self.t.read(0)
        self.t.close()
        self.assertEqual(self.b.state()['phase'], 'press')


class Between(threading.Thread):
    """The person, the browser and the room: the page's code goes before the emulator's camera, the emulator's
    screen before the webcam, and the button is pressed when the page asks for it."""

    def __init__(self, page, link):
        super().__init__(daemon=True)
        self.page, self.link = page, link
        self.stop = threading.Event()
        self.pressed = 0

    def run(self):
        b, serial, frames, at, count = Browser(self.page), None, [], 0, 0
        w, h = qr.display_gray_size()
        while not self.stop.is_set():
            s = b.state()
            if s['serial'] != serial:
                frames, serial, at = b.frames(), s['serial'], 0
            if s['count'] != count:     # once: another press would leave the scanner
                count = s['count']
                self.link.push_camera(qr.camera_image())        # the page shows nothing once it is answered
                self.link.dismiss()
                self.pressed += 1
            if frames:
                self.link.push_camera(qr.camera_image(frames[at % len(frames)]))
                at += 1
                time.sleep(0.05)
            if s['phase'] in ('ask', 'read'):
                b.look(qr.display_gray(self.link.screen()), w, h)
            else:
                time.sleep(0.05)
        b.conn.close()


class OnADevice(QrBase):
    """The same requests as over a cable, through the page."""

    def setUp(self):
        super().setUp()
        self.page = webcam.Page(0)
        self.addCleanup(self.page.close)
        self.room = Between(self.page, self.link)
        self.room.start()
        self.addCleanup(self.room.join)
        self.addCleanup(self.room.stop.set)
        self.dev = Device(webcam.WebcamTransport(self.page.exchange))

    def test_unlock_and_sign(self):
        self.assertTrue(self.dev.auth_user(holder=self.holder))
        self.assertEqual(self.dev.get_owner_keys(CTX), (OWNER_PUBKEY, OWNER_HASH_PUBKEY))
        s = self.dev.sign(CTX, 'through the air', expect_pubkey=OWNER_PUBKEY, expect_hash_pubkey=OWNER_HASH_PUBKEY)
        self.assertTrue(verify_owner_message(OWNER_PUBKEY, OWNER_HASH_PUBKEY, CTX, 'through the air', s.sig, s.hash_sig))
        self.assertGreater(self.room.pressed, 3)

    def test_what_is_refused_stays_refused(self):
        with self.assertRaises(DeviceError):
            self.dev.call('debug_set_mnemonic', {'mnemonic': MNEMONIC}, timeout=60)


del QrBase                              # its tests are test_qr_airgap's

if __name__ == '__main__':
    unittest.main()
