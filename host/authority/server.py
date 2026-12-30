"""The reference site: the recognizer protocol over HTTP, and a small client.

  python3 -m authority.server --context shop.example --port 8080 [--store FILE]

Serves docs/PROTOCOL.md section 8 under /authority/v0/.  Binds 127.0.0.1 only:
put a TLS front in front of it for anything beyond local tests.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

from . import protocol as P
from . import transport
from .browser import Server
from .recognizer import Recognizer

BODY_MAX = 1200 << 10      # the hash-based signatures of up to 15 seeds, twice for a move
ANSWER_MAX = 1 << 18


class _Handler(BaseHTTPRequestHandler):
    recognizer = None

    def _reply(self, status: int, data: dict):
        raw = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == P.PATH + 'info':
            self._reply(200, self.recognizer.info())
        else:
            self._reply(404, {'ok': False, 'error': 'unknown request'})

    def do_POST(self):
        name = self.path[len(P.PATH):] if self.path.startswith(P.PATH) else None
        if name not in P.REQUESTS:
            return self._reply(404, {'ok': False, 'error': 'unknown request'})
        try:
            n = int(self.headers.get('Content-Length', ''))
        except ValueError:
            n = -1
        if not 0 <= n <= BODY_MAX:
            return self._reply(400, {'ok': False, 'error': 'bad length'})
        r = self.recognizer.handle(name, P.read_body(self.rfile.read(n)))
        self._reply(200 if r.get('ok') else 400, r)

    def log_message(self, *a):
        pass


def make_server(recognizer: Recognizer, port: int = 0) -> Server:
    handler = type('Handler', (_Handler,), {'recognizer': recognizer})
    return Server(('127.0.0.1', port), handler)


class Client:
    def __init__(self, url: str, opener=None, wait: float = 30):
        """`opener` is a urllib OpenerDirector to reach the site with, through a proxy say.  `wait`: seconds for an answer."""
        self.wait = wait
        self.url = url.rstrip('/') + P.PATH
        self.open = (opener or transport.opener()).open

    def _call(self, req: urllib.request.Request) -> dict:
        try:
            with transport.whole(), self.open(req, timeout=self.wait) as r:
                return self._read(r)
        except urllib.error.HTTPError as e:
            try:
                return self._read(e)
            except ValueError:
                return {'ok': False, 'error': f'http {e.code}'}

    def _read(self, r):
        raw = transport.body(r, ANSWER_MAX, 3 * self.wait)
        try:
            return json.loads(raw)      # cut off if it is too long, and then not JSON
        except RecursionError:
            raise ValueError('not an answer') from None

    def info(self) -> dict:
        return self._call(urllib.request.Request(self.url + 'info'))

    def post(self, name: str, body: dict) -> dict:
        return self._call(urllib.request.Request(self.url + name, json.dumps(body).encode(),
                                                 {'Content-Type': 'application/json'}))


def main(argv=None):
    p = argparse.ArgumentParser(prog='authority.server', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--context', required=True)
    p.add_argument('--port', type=int, default=8080)
    p.add_argument('--store')
    p.add_argument('--trial', type=int, metavar='DAYS', help='let people allow no other way in; an added key is on trial that long (30 at least)')
    a = p.parse_args(argv)
    try:
        rec = Recognizer(a.context, a.store, trial_days=a.trial)
    except (ValueError, OSError) as e:
        raise SystemExit(f'refused: {e}')
    srv = make_server(rec, a.port)
    print(f'{a.context} on http://127.0.0.1:{srv.server_address[1]}{P.PATH}', file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
