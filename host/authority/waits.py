"""Waiting for the other side of a connection so that another thread can end it, by shutting the socket down.

On Linux and macOS that wakes whoever waits there.  On Windows it doesn't, and they would stay until the other side does
something or their time is up.  So there they look every half second."""

import ssl
import sys
import time

WAKE = 0.5 if sys.platform == 'win32' else None


def wait(sock, do, seconds: float):
    """do(), which waits for this socket: `seconds` at most, and no longer than the socket is open in both directions."""
    end = time.monotonic() + seconds
    while True:
        left = max(end - time.monotonic(), 0.001)
        try:
            sock.settimeout(min(left, WAKE or left))
            out = do()
            sock.settimeout(seconds)
            return out
        except TimeoutError:
            if time.monotonic() >= end:
                raise
        try:
            sock.settimeout(0)      # without waiting, it says so if it was shut down
            out = do()
            sock.settimeout(seconds)
            return out
        except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
            pass


def send(sock, data: bytes, seconds: float):
    """All of it, with so long for each part that the other side takes."""
    rest = memoryview(data)
    while rest:
        rest = rest[wait(sock, lambda: sock.send(rest), seconds):]
