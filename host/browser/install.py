"""Telling the browsers of this user where the helper is, and taking that back.

Each browser looks in a folder of its own for a small file with the helper's name, its program, and the extension that
may start it.  The program is a line of shell that starts this copy of the code with this Python."""

import json
import os
import shlex
import sys

from .helper import CHROMIUM_ID, FIREFOX_ID, NAME

HOST = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXTENSION = os.path.join(HOST, 'browser', 'extension')
PROGRAM = 'browser-helper'
START = ('import sys; sys.path.insert(0, sys.argv[1]); from browser.helper import main; '
         'main(sys.argv[4:], *sys.argv[2:4])')

# By system: the folders that show the browser is used here, and the folder for the file.  {config} is ~/.config.
# Only Linux has been tried.  Windows wants a registry key with the file's path instead of a folder, and a program
# that is no shell script, so install() refuses there.
BROWSERS = {
    'linux': {
        'Chrome': (['{config}/google-chrome'], '{config}/google-chrome/NativeMessagingHosts'),
        'Chromium': (['{config}/chromium'], '{config}/chromium/NativeMessagingHosts'),
        'Brave': (['{config}/BraveSoftware/Brave-Browser'],
                  '{config}/BraveSoftware/Brave-Browser/NativeMessagingHosts'),
        'Edge': (['{config}/microsoft-edge'], '{config}/microsoft-edge/NativeMessagingHosts'),
        'Vivaldi': (['{config}/vivaldi'], '{config}/vivaldi/NativeMessagingHosts'),
        'Firefox': (['~/.mozilla/firefox', '{config}/mozilla/firefox', '~/snap/firefox'],
                    '~/.mozilla/native-messaging-hosts'),
    },
    'darwin': {     # untested
        'Chrome': (['~/Library/Application Support/Google/Chrome'],
                   '~/Library/Application Support/Google/Chrome/NativeMessagingHosts'),
        'Chromium': (['~/Library/Application Support/Chromium'],
                     '~/Library/Application Support/Chromium/NativeMessagingHosts'),
        'Brave': (['~/Library/Application Support/BraveSoftware/Brave-Browser'],
                  '~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts'),
        'Edge': (['~/Library/Application Support/Microsoft Edge'],
                 '~/Library/Application Support/Microsoft Edge/NativeMessagingHosts'),
        'Firefox': (['~/Library/Application Support/Firefox'],
                    '~/Library/Application Support/Mozilla/NativeMessagingHosts'),
    },
    'win32': {      # untested
        'Chrome': ([], r'HKEY_CURRENT_USER\Software\Google\Chrome\NativeMessagingHosts'),
        'Chromium': ([], r'HKEY_CURRENT_USER\Software\Chromium\NativeMessagingHosts'),
        'Brave': ([], r'HKEY_CURRENT_USER\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts'),
        'Edge': ([], r'HKEY_CURRENT_USER\Software\Microsoft\Edge\NativeMessagingHosts'),
        'Firefox': ([], r'HKEY_CURRENT_USER\Software\Mozilla\NativeMessagingHosts'),
    },
}


class InstallError(Exception):
    pass


def _path(text: str) -> str:
    config = os.environ.get('XDG_CONFIG_HOME') or '~/.config'
    return os.path.expanduser(text.replace('{config}', config))


def _write(path: str, text: str, mode: int):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with os.fdopen(os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), 'w') as f:
        f.write(text)
    os.chmod(path + '.new', mode)
    os.replace(path + '.new', path)


def manifest(browser: str, program: str) -> dict:
    out = {'name': NAME, 'description': 'Allodial Key passwords', 'path': program, 'type': 'stdio'}
    if browser == 'Firefox':
        return dict(out, allowed_extensions=[FIREFOX_ID])
    return dict(out, allowed_origins=[f'chrome-extension://{CHROMIUM_ID}/'])


def install(home: str, store: str, folder: str, system: str = sys.platform) -> dict:
    """The files written, by browser.  `folder` is where the program goes; `home` and `store` are the app's."""
    if system not in ('linux', 'darwin'):
        raise InstallError('This system cannot be set up from here yet.')
    found = {name: _path(where) for name, (signs, where) in BROWSERS[system].items()
             if any(os.path.isdir(_path(s)) for s in signs)}
    if not found:
        raise InstallError('No browser of this user was found. Open one once, then try again.')
    program = os.path.abspath(os.path.join(folder, PROGRAM))
    line = shlex.join([sys.executable, '-I', '-c', START, HOST, os.path.abspath(home), store])
    _write(program, f'#!/bin/sh\nexec {line} "$@"\n', 0o700)
    out = {}
    for name, where in found.items():
        out[name] = os.path.join(where, NAME + '.json')
        _write(out[name], json.dumps(manifest(name, program), indent=1) + '\n', 0o600)
    return out


def uninstall(folder: str, system: str = sys.platform) -> list:
    """The files removed.  The list of sites and the keys stay."""
    if system not in ('linux', 'darwin'):
        raise InstallError('This system cannot be set up from here yet.')
    gone = []
    for path in [*(os.path.join(_path(where), NAME + '.json') for _, where in BROWSERS[system].values()),
                 os.path.join(folder, PROGRAM)]:
        try:
            os.unlink(path)
            gone.append(path)
        except FileNotFoundError:
            pass
    return gone
