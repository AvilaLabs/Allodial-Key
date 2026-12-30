"""The way out to other computers: HTTP directly, or through a SOCKS5 proxy such as Tor's.

With a proxy, everything goes through it, names included: nothing is looked up or sent any other way, and if
the proxy is down the request fails.  Plain http is allowed only where the way is private already, to this
machine or to an onion service.  Proxy settings in the environment are ignored, and redirects are not
followed.
"""

import contextlib
import http.client
import ipaddress
import socket
import ssl
import struct
import time
import urllib.parse
import urllib.request

TOR = 'socks5://127.0.0.1:9050'
TOR_PORTS = (9050, 9150)       # Tor itself, and the one that Tor Browser runs while it is open
_SOCKS_ERRORS = {1: 'failed', 2: 'not allowed', 3: 'network unreachable', 4: 'host unreachable', 5: 'refused',
                 6: 'timed out', 7: 'not supported', 8: 'address type not supported'}


def parse_proxy(proxy):
    """'tor', 'socks5://HOST:PORT' or None -> (host, port) or None."""
    if not proxy:
        return None
    u = urllib.parse.urlsplit(TOR if proxy == 'tor' else proxy)
    if u.scheme not in ('socks5', 'socks5h') or not u.hostname or not u.port:
        raise ValueError('a proxy is "tor" or socks5://HOST:PORT')
    return u.hostname, u.port


def running_tor():
    """(host, port) of the Tor on this computer, or None."""
    for port in TOR_PORTS:
        try:
            socket.create_connection(('127.0.0.1', port), 2).close()
            return '127.0.0.1', port
        except OSError:
            continue
    return None


def _exactly(sock, n: int) -> bytes:
    out = b''
    while len(out) < n:
        part = sock.recv(n - len(out))
        if not part:
            raise OSError('the proxy closed the connection')
        out += part
    return out


def socks_connect(proxy, host: str, port: int, timeout: float, purpose: str = '') -> socket.socket:
    """A TCP connection to host:port through the proxy, which looks the name up (RFC 1928).  `purpose` is given
    as a user name when the proxy asks for one: Tor puts different ones on different circuits."""
    sock = socket.create_connection(proxy, timeout)
    try:
        name = host.encode('idna') if not host.isascii() else host.encode()
        if not 1 <= len(name) <= 255:
            raise OSError('bad host name')
        user = purpose.encode()[:255]
        sock.sendall(b'\x05\x02\x00\x02' if user else b'\x05\x01\x00')
        version, method = _exactly(sock, 2)
        if version != 5 or method not in (0, 2) or (method == 2 and not user):
            raise OSError('the proxy does not speak SOCKS5 without a password')
        if method == 2:
            sock.sendall(b'\x01' + bytes([len(user)]) + user + b'\x01x')
            if _exactly(sock, 2)[1] != 0:
                raise OSError('the proxy refused the login')
        sock.sendall(b'\x05\x01\x00\x03' + bytes([len(name)]) + name + struct.pack('>H', port))
        _, status, _, kind = _exactly(sock, 4)
        if status:
            raise OSError(f'through the proxy: {_SOCKS_ERRORS.get(status, f"error {status}")}')
        size = {1: 4, 4: 16}.get(kind)
        _exactly(sock, (size if size else _exactly(sock, 1)[0]) + 2)
        return sock
    except BaseException:
        sock.close()
        raise


@contextlib.contextmanager
def whole():
    """An answer that broke off half way is an OSError, like any other trouble on the way."""
    try:
        yield
    except http.client.HTTPException:
        raise OSError('the connection broke off before the answer was complete')


def body(r, limit: int, seconds: float = 90) -> bytes:
    """What an open answer has in it, up to one byte more than the limit.  One that comes in slowly for ever is an OSError too:
    the timeout of a connection is only for the time between two pieces."""
    until, out = time.monotonic() + seconds, bytearray()
    with whole():
        while len(out) <= limit:
            if time.monotonic() > until:
                raise TimeoutError('the answer takes too long')
            part = r.read1(min(1 << 16, limit + 1 - len(out)))
            if not part:
                if getattr(r, 'length', None):      # what it said would still come
                    raise http.client.IncompleteRead(bytes(out), r.length)
                break
            out += part
    return bytes(out)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == 'localhost'


class NeedsTor(ValueError):
    def __init__(self):
        super().__init__('an onion address needs Tor: --proxy tor')


def is_onion(host: str) -> bool:
    """Also if it is written so that only the lookup makes it one: with %2e, or with another alphabet's dot or letters."""
    host = urllib.parse.unquote(host or '')
    with contextlib.suppress(UnicodeError):     # no name at all then, and nothing can look it up
        host = host.encode('idna').decode()
    return host.lower().rstrip('.').endswith('.onion')


def check_url(url: str, proxy):
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or '').lower()
    if u.scheme not in ('http', 'https') or not host:
        raise ValueError(f'not a web address: {url}')
    if is_onion(host):
        if not proxy:
            raise NeedsTor
    elif u.scheme == 'http' and not _is_loopback(host):
        raise ValueError('http is for this machine and onion addresses only; use https')


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class _Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith('https://'):
            raise ValueError('a redirect to an address that is not https')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoOnion(urllib.request.BaseHandler):
    """An onion address is no name for the ordinary network: asking there tells the name server which one somebody uses.  So
    it is refused here, before anything is looked up, whoever forgot to check it."""
    handler_order = 100

    def http_request(self, req):
        if is_onion(urllib.parse.urlsplit(req.full_url).hostname):
            raise NeedsTor
        return req

    https_request = http_request


def opener(proxy=None, purpose: str = '', follow: bool = False) -> urllib.request.OpenerDirector:
    """What to open requests with; proxy as parse_proxy gives it.  Each server is a purpose of its own there, so no two
    of them see the same visitor, and with `purpose` one server does not see that two openers are the same visitor's.  No
    request says what program it is.  `follow`: go where an answer points, if that is https too."""
    handlers = [urllib.request.ProxyHandler({}), _Redirect() if follow else _NoRedirect()]
    if proxy:
        class Http(http.client.HTTPConnection):
            def connect(self):
                self.sock = socks_connect(proxy, self.host, self.port, self.timeout, purpose + self.host)

        class Https(http.client.HTTPSConnection):
            def connect(self):
                self.sock = ssl.create_default_context().wrap_socket(
                    socks_connect(proxy, self.host, self.port, self.timeout, purpose + self.host), server_hostname=self.host)

        class HttpHandler(urllib.request.HTTPHandler):
            def http_open(self, req):
                return self.do_open(Http, req)

        class HttpsHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return self.do_open(Https, req)
        handlers += [HttpHandler(), HttpsHandler()]
    else:
        handlers.append(_NoOnion())
    out = urllib.request.build_opener(*handlers)
    out.addheaders = []
    return out
