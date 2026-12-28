"""The air gap with a real device: this computer's webcam reads the device's codes, and a page shows it ours.

  python3 -m authority.cli --device qr <command>          (also authority.app and inbox.app)

The device needs a camera, and its home screen's "Air gap (QR)" open.  A page opens in the browser on this
computer: it shows the request as an animated code for the device's camera, and the webcam reads the answer
off the device's screen.  Nothing else joins the two.  The page is served to this computer only, to whoever has
the link, and loads nothing from elsewhere; the pictures go to this program and are not kept.  The codes are
read and drawn by the firmware's own code (qr.py), which qr/build.sh builds.

Three moves by hand for each message: show the device the page, show the webcam the device, and press the
device's top left button once the page says the answer is in.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

from . import cbor, qr
from .browser import OwnServer, open_browser
from .device import UNREAD_ID

PORT = 47112                    # always the same, so that the browser remembers it may use the camera
IMAGE_MAX = 1920 * 1080
PAUSE = 5                       # seconds with no new code, and perhaps the device shows its answer no more
VERSIONS = (6, 9, 12)           # what a device draws its codes at, by its screen and the message's length
UI = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'webcam_ui')
FILES = {'/': ('index.html', 'text/html; charset=utf-8'), '/page.js': ('page.js', 'text/javascript; charset=utf-8'),
         '/style.css': ('style.css', 'text/css; charset=utf-8')}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; "
       "frame-ancestors 'none'; base-uri 'none'")


def _texts(frames) -> set:
    """What a camera reads off these frames."""
    return {qr.decode_gray(qr.camera_image(f), qr.CAMERA_WIDTH, qr.CAMERA_HEIGHT) for f in frames}


def _all_texts(payload: bytes) -> set:
    """Every code a device may show for this message, whichever screen it has."""
    out = set()
    for v in VERSIONS:
        try:
            out |= _texts(qr.encode(payload, v))
        except ValueError:
            pass                # too long for that version
    return out


def _parts(text: str) -> int:
    """How many codes make up the message this one is part of ("ur:type/3-20/...")."""
    try:
        return int(text.split('/')[1].split('-')[1])
    except (IndexError, ValueError):
        return 1


def _id(message: bytes):
    try:
        return cbor.decode(message).get('id')
    except (ValueError, EOFError, AttributeError):
        return None


class Exchange:
    """The state between the program, which sends and waits, and the page, which shows and looks."""

    def __init__(self):
        self.cond = threading.Condition()
        self.reading = threading.Lock()         # one picture at a time
        self.serial = 0                 # counts changes of what the page shows
        self.phase = 'idle'             # idle, ask (our code is up), read (the answer has begun), press (it is in)
        self.frames = self.request = []
        self.rid = None                 # the id that the answer has to have
        self.ours, self.old = set(), set()      # codes that are no answer: the request, and answers already read
        self.seen, self.total = set(), 0
        self.decoder = None
        self.answers = []
        self.count = 0                  # answers read
        self.press = False              # an answer was read, so the device waits for its button before anything else
        self.part_at = 0.0              # when the last new code of an answer was read
        self.looked = 0.0               # when the page last asked

    def _show(self, phase: str):
        self.phase = phase
        self.serial += 1
        self.cond.notify_all()

    def ask(self, data: bytes):
        frames = qr.encode(data)
        ours = _texts(frames)           # the device's screen has its camera's picture on it, our code included
        with self.cond:
            self.frames = self.request = frames
            self.rid, self.ours = _id(data), ours
            self.decoder, self.seen, self.total, self.answers = None, set(), 0, []
            self._show('ask')

    def _again(self, going_on: bool = False):
        """That was no answer: the request is shown again.  `going_on`: what was read of one is kept, in case the rest comes."""
        self.frames = self.request
        if not going_on:
            self.decoder, self.seen, self.total = None, set(), 0
        if self.phase != 'ask':
            self._show('ask')

    def answer(self, timeout: float) -> bytes:
        with self.cond:
            self.cond.wait_for(lambda: self.answers, timeout)
            return self.answers.pop(0) if self.answers else b''

    def idle(self):
        with self.cond:
            self.frames, self.answers, self.decoder = [], [], None
            self._show('idle')

    def state(self) -> dict:
        with self.cond:
            self.looked = time.monotonic()
            if self.phase == 'read' and self.looked - self.part_at > PAUSE:
                self._again(going_on=True)
            return {'serial': self.serial, 'phase': self.phase, 'press': self.press, 'count': self.count,
                    'have': len(self.seen), 'total': self.total}

    def codes(self) -> dict:
        """The frames to draw: rows of pixels, 1 for dark, eight to a byte."""
        with self.cond:
            return {'serial': self.serial, 'frames': [
                {'width': f.width, 'height': f.height, 'bits': base64.b64encode(_pack(f.pixels)).decode()}
                for f in self.frames]}

    def look(self, gray: bytes, width: int, height: int):
        """A picture from the webcam."""
        with self.cond:
            if self.phase not in ('ask', 'read'):
                return
        with self.reading:
            text = qr.decode_gray(gray, width, height)
            done = None
            with self.cond:
                if text is None or self.phase not in ('ask', 'read') or not text.lower().startswith(f'ur:{qr.UR_TYPE}/') \
                        or text in self.ours or text in self.old or text in self.seen:
                    return
                if self.decoder is None:
                    self.decoder = qr.UrDecoder()
                state = self.decoder.receive(text)
                if state not in (qr.UR_OK, qr.UR_PROCESSING):       # not of one message: begin again
                    self._again()
                    return
                self.seen.add(text)
                self.part_at = time.monotonic()
                self.total = max(self.total, _parts(text))
                if self.phase == 'ask':
                    self.frames, self.press = [], False
                    self._show('read')
                if self.decoder.complete:
                    try:
                        done = self.decoder.result()[1]
                    except ValueError:
                        self._again()
                        return
                    self.decoder = None
            if done is None:
                return
            # the device goes on showing it until its button is pressed: not to be taken for the next answer
            old = _all_texts(done)
            with self.cond:
                self.old |= old | self.seen
                self.press = True
                if _id(done) not in (self.rid, UNREAD_ID):      # the answer to an earlier request, still on the device's screen
                    self._again()
                    return
                self.answers.append(done)
                self.count += 1
                self._show('press')


def _pack(pixels: bytes) -> bytes:
    pixels = pixels.translate(bytes([48]) + bytes([49]) * 255)
    return int(pixels.ljust(-(-len(pixels) // 8) * 8, b'0'), 2).to_bytes(-(-len(pixels) // 8), 'big')


class _Handler(BaseHTTPRequestHandler):
    exchange = key = None
    timeout = 60
    protocol_version = 'HTTP/1.1'
    server_version, sys_version = 'webcam', ''

    def _send(self, status: int, data: bytes, kind: str, csp: str = "default-src 'none'; frame-ancestors 'none'",
              extra=()):
        self.send_response(status)
        for k, v in (('Content-Type', kind), ('Content-Length', str(len(data))), ('Content-Security-Policy', csp),
                     ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'),
                     ('Permissions-Policy', 'camera=(self), microphone=()'),
                     ('Cross-Origin-Resource-Policy', 'same-origin'), ('Cross-Origin-Opener-Policy', 'same-origin'),
                     ('Cache-Control', 'no-store'), *extra):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, data):
        self._send(status, json.dumps(data).encode(), 'application/json')

    def _refuse(self, status: int, why: str):
        self.close_connection = True            # whatever else it was sending is not read
        self._send(status, json.dumps({'error': why}).encode(), 'application/json', extra=[('Connection', 'close')])

    @property
    def address(self) -> str:
        return f'127.0.0.1:{self.server.server_address[1]}'

    def _known(self) -> bool:
        """The page sends the key it got in its link.  A cookie would go to every port of this computer."""
        return hmac.compare_digest(self.headers.get('X-Key', '').encode(), self.key.encode())

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if self.headers.get('Host') != self.address:
            return self._refuse(403, 'wrong host')
        if url.path in FILES:
            name, kind = FILES[url.path]
            with open(os.path.join(UI, name), 'rb') as f:
                return self._send(200, f.read(), kind, CSP)
        if not self._known():
            return self._refuse(403, 'open the link that was printed')
        if url.path == '/state':
            return self._json(200, self.exchange.state())
        if url.path == '/codes':
            return self._json(200, self.exchange.codes())
        self._refuse(404, 'unknown request')

    def do_POST(self):
        """A picture: grey, a byte for each pixel."""
        url = urllib.parse.urlsplit(self.path)
        if self.headers.get('Host') != self.address or self.headers.get('Origin') != f'http://{self.address}' \
                or not self._known():
            return self._refuse(403, 'not from this page')
        q = dict(urllib.parse.parse_qsl(url.query))
        w, h, n = (int(x) if x and x.isascii() and x.isdigit() and len(x) < 9 else 0
                   for x in (q.get('width'), q.get('height'), self.headers.get('Content-Length')))
        if url.path != '/look' or not (w >= 32 and h >= 32 and w * h == n <= IMAGE_MAX):
            return self._refuse(400, 'not a picture')
        data = self.rfile.read(n)
        if len(data) != n:
            return self._refuse(400, 'cut short')
        self.exchange.look(data, w, h)
        self._json(200, self.exchange.state())

    def log_message(self, *a):
        pass


class Page:
    """The page and its server: one for the whole program, whatever number of requests it makes."""

    current = None
    lock = threading.Lock()

    def __init__(self, port: int = PORT):
        qr._load()                      # says so now if it is not built
        self.exchange = Exchange()
        key = hashlib.sha256(os.urandom(32)).hexdigest()
        self.server = OwnServer(('127.0.0.1', port), type('Handler', (_Handler,), {
            'exchange': self.exchange, 'key': key}))
        self.server.daemon_threads = True
        self.link = f'http://127.0.0.1:{self.server.server_address[1]}/#key={key}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    @classmethod
    def open(cls, folder: str):
        with cls.lock:
            if cls.current is None:
                cls.current = cls()
            page = cls.current
            if time.monotonic() - page.exchange.looked > 3 or not page.exchange.looked:
                print(f'The page for the device\'s codes: {page.link}', file=sys.stderr, flush=True)
                open_browser(page.link, folder, 'webcam-open.html')
            return page


class WebcamTransport:
    """A Device transport (device.py) over the page."""

    by_hand = True

    def __init__(self, exchange: Exchange):
        self.exchange = exchange

    def write(self, data: bytes):
        self.exchange.ask(data)

    def read(self, timeout: float) -> bytes:
        return self.exchange.answer(timeout)

    def close(self):
        """The page keeps the last word on the device's button for a moment, then has nothing to show."""
        with self.exchange.cond:
            if self.exchange.phase == 'press':
                return
        self.exchange.idle()
