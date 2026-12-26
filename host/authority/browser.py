"""Serving a page to this computer, and opening it in the person's own browser."""

import contextlib
import os
import pathlib
import socket
import sys
import webbrowser
from http.server import ThreadingHTTPServer

MOVE_ON = b'<!doctype html><title>Opening</title><meta http-equiv="refresh" content="0;url=%s">'


class Server(ThreadingHTTPServer):
    """Alone on its port.  On Windows the option that lets a server start again at once would let another share it."""
    allow_reuse_address = sys.platform != 'win32'

    def server_bind(self):
        if sys.platform == 'win32':
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def open_browser(link: str, folder: str, name: str):
    """Through a file only this user can read: a program's arguments are there for every user to see."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, name)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
        f.write(MOVE_ON % link.encode())
    webbrowser.open(pathlib.Path(os.path.abspath(path)).as_uri())
