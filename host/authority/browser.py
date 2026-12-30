"""Serving a page to this computer, and opening it in the person's own browser."""

import contextlib
import os
import pathlib
import socket
import struct
import sys
import time
import webbrowser
from http.server import ThreadingHTTPServer
from socketserver import TCPServer

from .waits import wait

REST_MAX, REST_TIME = 1 << 21, 2       # bytes and seconds: of a request that was answered before all of it was read
MOVE_ON = b'<!doctype html><title>Opening</title><meta http-equiv="refresh" content="0;url=%s">'


class Server(ThreadingHTTPServer):
    """Alone on its port.  On Windows the option that lets a server start again at once would let another share it.
    And without Python's question for this computer's name, which takes half a minute on some Macs."""
    allow_reuse_address = sys.platform != 'win32'

    def server_bind(self):
        if sys.platform == 'win32':
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def finish_request(self, request, client_address):
        handler = self.RequestHandlerClass(request, client_address, self)
        head = getattr(handler, 'headers', None)
        if head is None or head.get('Content-Length', '0') != '0' or 'Transfer-Encoding' in head:
            self.linger(request)

    def linger(self, request):
        """To close while something is still coming in resets the connection.  Whoever is sending then sees that fail, and may
        never see the answer that says why it was refused.  So what is left is thrown away first, up to a limit."""
        left, end = REST_MAX, time.monotonic() + REST_TIME
        with contextlib.suppress(OSError):      # too slow, or gone
            request.shutdown(socket.SHUT_WR)
            while left > 0 and (soon := end - time.monotonic()) > 0:
                got = len(wait(request, lambda: request.recv(min(left, 1 << 16)), soon))
                if not got:
                    return
                left -= got


def another_user(client, port: int) -> bool:
    """Whether a connection to this port comes from a program of another user, or of one that cannot be found.
    macOS has no simple way to ask, and there it is never known."""
    if sys.platform == 'win32':
        from . import winuser
        return winuser.another(client, port)
    if not os.path.exists('/proc/net/tcp'):
        return False

    def end(host, p):
        return '%08X:%04X' % (struct.unpack('=I', socket.inet_aton(host))[0], p)
    # a program may also come by way of IPv6, which writes the same address in its own way
    mapped = '%08X' * 3 % (0, 0, struct.unpack('=I', b'\0\0\xff\xff')[0])
    here = [end(*client[:2]), end('127.0.0.1', port)]
    owners = set()
    for path, ends in ('/proc/net/tcp', here), ('/proc/net/tcp6', [mapped + e for e in here]):
        with contextlib.suppress(OSError), open(path) as f:
            owners |= {int(x[7]) for x in map(str.split, f) if x[1:3] == ends}
    return owners != {os.getuid()}


class OwnServer(Server):
    """For this user's own programs, and nobody else's on this computer."""

    def verify_request(self, request, client_address):
        return not another_user(client_address, self.server_port)


def open_browser(link: str, folder: str, name: str):
    """Through a file only this user can read: a program's arguments are there for every user to see."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, name)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
        f.write(MOVE_ON % link.encode())
    webbrowser.open(pathlib.Path(os.path.abspath(path)).as_uri())
