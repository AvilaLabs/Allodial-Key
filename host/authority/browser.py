"""Opening a page that this program serves, in the person's own browser."""

import contextlib
import os
import urllib.parse
import webbrowser

MOVE_ON = b'<!doctype html><title>Opening</title><meta http-equiv="refresh" content="0;url=%s">'


def open_browser(link: str, folder: str, name: str):
    """Through a file only this user can read: a program's arguments are there for every user to see."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, name)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
        f.write(MOVE_ON % link.encode())
    webbrowser.open('file://' + urllib.parse.quote(os.path.abspath(path)))
