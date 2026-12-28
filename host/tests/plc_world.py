"""Made-up public accounts for the tests: keys, signatures, and a directory and a server of the AT Protocol on this
computer, which keep the rules that the real ones do (docs/PUBLIC.md)."""

import datetime
import hashlib
import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from authority import plc
from authority.secp import G, N, int_from, point_mul

DID = 'did:plc:' + 'abcdefghijklmnopqrstuvwx'
CID = re.compile('bafyrei[a-z2-7]{52}')


def secret(n: int) -> bytes:
    return hashlib.sha256(b'a made-up key %d' % n).digest()


def other_key(n: int) -> str:
    return plc.did_key(plc.public(secret(n)))


def ecdsa(msg: bytes, key: bytes, high: bool = False) -> bytes:
    """r || s.  Nothing but the tests signs this way: the nonce is a plain hash."""
    k = int_from(hashlib.sha256(key + msg).digest()) % (N - 1) + 1
    r = point_mul(G, k)[0] % N
    s = pow(k, -1, N) * (int_from(msg) + r * int_from(key)) % N
    if (s > N // 2) != high:
        s = N - s
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


def sign(op: dict, n: int, **how) -> dict:
    return plc.signed(op, ecdsa(hashlib.sha256(plc.encode(op)).digest(), secret(n), **how))


def pds(url: str) -> dict:
    return {'atproto_pds': {'type': 'AtprotoPersonalDataServer', 'endpoint': url}}


def account(keys, prev=None, names=('at://alice.example',), methods=None, services=None, url='https://pds.example') -> dict:
    return {'type': 'plc_operation', 'prev': prev, 'rotationKeys': list(keys), 'alsoKnownAs': list(names),
            'verificationMethods': {'atproto': other_key(100)} if methods is None else methods,
            'services': pds(url) if services is None else services}


class Refused(Exception):
    pass


class Records:
    """The directory's rules: https://web.plc.directory/spec/v0.1/did-plc"""

    def __init__(self):
        self.logs, self.ahead = {}, datetime.timedelta(0)

    def now(self):
        return datetime.datetime.now(datetime.timezone.utc) + self.ahead

    def create(self, op: dict) -> str:
        did = plc.did_of(op)
        self.logs[did] = [self._entry(did, op)]
        return did

    def _entry(self, did, op):
        return {'did': did, 'operation': op, 'cid': plc.cid(op), 'nullified': False,
                'createdAt': self.now().isoformat(timespec='milliseconds').replace('+00:00', 'Z')}

    def add(self, did: str, op: dict):
        log = self.logs[did]
        live = [e for e in log if not e['nullified']]
        at = next((i for i, e in enumerate(live) if e['cid'] == op.get('prev')), None)
        if at is None:
            raise Refused('Invalid prev')
        keys = plc.keys_of(live[at]['operation'])
        try:
            by = plc.signer(op, keys)
        except plc.PlcError:
            raise Refused('Invalid signature') from None
        if live[at + 1:]:
            first = live[at + 1]
            if by >= plc.signer(first['operation'], keys):
                raise Refused('Invalid signature')
            if self.now() - datetime.datetime.fromisoformat(first['createdAt'].replace('Z', '+00:00')) > plc.WINDOW:
                raise Refused('Recovery operation occurred outside of the allowed 72 hr recovery window')
            for e in live[at + 1:]:
                e['nullified'] = True
        log.append(self._entry(did, op))


class World:
    """The directory, one server and the resolver, all at one address.  The server's key is other_key(1), with the reserve
    other_key(2) before it."""
    PASSWORD, CODE, STEP = 'a made-up password', 'ABCDE-12345', '77777'

    def __init__(self):
        self.records, self.asked, self.spoil, self.two_steps, self.down = Records(), [], None, False, False
        self.tokens = set()
        world = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, status, data=None):
                raw = b'' if data is None else json.dumps(data).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self.go(None)

            def do_POST(self):
                n = int(self.headers.get('Content-Length', 0))
                self.go(json.loads(self.rfile.read(n)) if n else {})

            def go(self, body):
                if world.down:
                    return self.reply(503)
                u = urllib.parse.urlsplit(self.path)
                name = u.path.rpartition('com.atproto.')[2]
                world.asked.append((name, self.headers.get('User-Agent')))
                try:
                    self.reply(200, world.answer(name, dict(urllib.parse.parse_qsl(u.query)), body,
                                                 (self.headers.get('Authorization') or '').removeprefix('Bearer ')))
                except Refused as e:
                    code, _, text = str(e).partition(': ')
                    self.reply(401 if code in ('AuthenticationRequired', 'AuthFactorTokenRequired') else 400,
                               {'error': code, 'message': text or code})
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.did = self.records.create(sign(account([other_key(2), other_key(1)], names=['at://alice.example'], url=self.url), 1))

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def last(self, did=None) -> dict:
        return [e for e in self.records.logs[did or self.did] if not e['nullified']][-1]['operation']

    def by_server(self, n=1, **changes):
        """The server changes the record by itself."""
        self.records.add(self.did, sign(plc.after(self.last(), **changes), n))

    def answer(self, name, query, body, token):
        if name.startswith('/did:plc:'):
            did, _, rest = name[1:].partition('/')
            if did not in self.records.logs:
                raise Refused('NotFound: DID not registered')
            if body is None:
                assert rest == 'log/audit', rest
                return self.records.logs[did]
            return self.records.add(did, body)
        if name == 'identity.resolveHandle':
            if query['handle'] != 'alice.example':
                raise Refused('InvalidRequest: Unable to resolve handle')
            return {'did': self.did}
        if name == 'server.createSession':
            if body['identifier'] != self.did or body['password'] != self.PASSWORD:
                raise Refused('AuthenticationRequired: Invalid identifier or password')
            if self.two_steps and body.get('authFactorToken') != self.STEP:
                raise Refused('AuthFactorTokenRequired: A sign in code has been sent to your email address')
            self.tokens = {'access', 'refresh'}
            return {'did': self.did, 'accessJwt': 'access', 'refreshJwt': 'refresh', 'handle': 'alice.example'}
        if token not in self.tokens or token != ('refresh' if name == 'server.deleteSession' else 'access'):
            raise Refused('AuthenticationRequired: Bad token')
        if name == 'server.deleteSession':
            self.tokens = set()
        elif name == 'identity.requestPlcOperationSignature':
            pass
        elif name == 'identity.signPlcOperation':
            if body['token'] != self.CODE:
                raise Refused('InvalidToken: Token is invalid')
            op = plc.after(self.last(), rotationKeys=body['rotationKeys'])
            if self.spoil:
                op = self.spoil(op)
            return {'operation': sign(op, 1)}
        elif name == 'identity.submitPlcOperation':
            if other_key(1) not in body['operation']['rotationKeys']:
                raise Refused("InvalidRequest: Rotation keys do not include server's rotation key")
            self.records.add(self.did, body['operation'])
        else:
            raise Refused('MethodNotImplemented')
