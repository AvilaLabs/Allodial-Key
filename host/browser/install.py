"""Telling the browsers of this user where the helper is, and taking that back.

Each browser looks in a folder of its own, or on Windows in the registry, for a small file with the helper's name, its
program, and the extension that may start it.  The program is a line of shell that starts this copy of the code with
this Python."""

import glob
import json
import os
import re
import shlex
import sys

from authority.system import replace

from .helper import CHROMIUM_ID, FIREFOX_ID, NAME, PASSKEYS_ID

HOST = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXTENSION = os.path.join(HOST, 'browser', 'extension')
PASSKEYS = os.path.join(HOST, 'browser', 'passkeys')
PROGRAM = 'browser-helper'
START = ('import sys; sys.path.insert(0, sys.argv[1]); from browser.helper import main; '
         'main(sys.argv[4:], *sys.argv[2:4])')

# By system: the folders that show the browser is used here, and the folder for the file, or on Windows the registry key
# for its path, under HKEY_CURRENT_USER.  {config} is ~/.config, {local} and {roaming} the two AppData folders.  Only
# Linux has been tried with real browsers.  Brave and Vivaldi get Chrome's key on Windows: all that is built on Chromium
# looks there (its launch_context_win.cc).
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
    'darwin': {
        'Chrome': (['~/Library/Application Support/Google/Chrome'],
                   '~/Library/Application Support/Google/Chrome/NativeMessagingHosts'),
        'Chromium': (['~/Library/Application Support/Chromium'],
                     '~/Library/Application Support/Chromium/NativeMessagingHosts'),
        'Brave': (['~/Library/Application Support/BraveSoftware/Brave-Browser'],
                  '~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts'),
        'Edge': (['~/Library/Application Support/Microsoft Edge'],
                 '~/Library/Application Support/Microsoft Edge/NativeMessagingHosts'),
        'Vivaldi': (['~/Library/Application Support/Vivaldi'],
                    '~/Library/Application Support/Vivaldi/NativeMessagingHosts'),
        'Firefox': (['~/Library/Application Support/Firefox'],
                    '~/Library/Application Support/Mozilla/NativeMessagingHosts'),
    },
    'win32': {
        'Chrome': (['{local}/Google/Chrome'], r'Software\Google\Chrome\NativeMessagingHosts'),
        'Chromium': (['{local}/Chromium'], r'Software\Chromium\NativeMessagingHosts'),
        'Brave': (['{local}/BraveSoftware/Brave-Browser'], r'Software\Google\Chrome\NativeMessagingHosts'),
        'Edge': (['{local}/Microsoft/Edge'], r'Software\Microsoft\Edge\NativeMessagingHosts'),
        'Vivaldi': (['{local}/Vivaldi'], r'Software\Google\Chrome\NativeMessagingHosts'),
        'Firefox': (['{roaming}/Mozilla/Firefox'], r'Software\Mozilla\NativeMessagingHosts'),
    },
}


# Tor Browser is a folder of its own that can be anywhere, and looks for the file inside it.  Only on Linux so far
TOR = 'Tor Browser'
TOR_INSIDE = os.path.join('Browser', 'TorBrowser', 'Data', 'Browser')
TOR_FOLDERS = ('~/tor-browser', '~/Downloads/tor-browser', '~/Desktop/tor-browser', '~/.local/opt/*/tor-browser',
               '~/.local/share/torbrowser/tbb/*/tor-browser')
TOR_ENTRY = '~/.local/share/applications/start-tor-browser.desktop'     # its own --register-app writes this


class InstallError(Exception):
    pass


def _path(text: str) -> str:
    for name, variable, usual in (('{config}', 'XDG_CONFIG_HOME', '~/.config'),
                                  ('{local}', 'LOCALAPPDATA', '~/AppData/Local'),
                                  ('{roaming}', 'APPDATA', '~/AppData/Roaming')):
        text = text.replace(name, os.environ.get(variable) or usual)
    return os.path.expanduser(text)


def tor_browsers(folder: str = '') -> list:
    """The folders of Tor Browser: the one given, or those found."""
    if folder:
        folder = os.path.abspath(os.path.expanduser(folder))
        if not os.path.isdir(os.path.join(folder, TOR_INSIDE)):
            raise InstallError(f'{folder} is not a folder of Tor Browser that has been opened once. It has a folder named '
                               'Browser in it.')
        return [folder]
    found = [d for pattern in TOR_FOLDERS for d in sorted(glob.glob(os.path.expanduser(pattern)))]
    try:
        with open(os.path.expanduser(TOR_ENTRY), encoding='utf-8') as f:
            found += re.findall(r'(/[^"\n]*)/Browser/start-tor-browser', f.read())[:1]
    except (OSError, UnicodeError):
        pass
    return [d for d in dict.fromkeys(map(os.path.realpath, found)) if os.path.isdir(os.path.join(d, TOR_INSIDE))]


def _in_tor(folder: str) -> str:
    return os.path.join(folder, TOR_INSIDE, '.mozilla', 'native-messaging-hosts', NAME + '.json')


def _write(path: str, text: str, mode: int):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with os.fdopen(os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path + '.new', mode)
    replace(path + '.new', path)


def manifest(browser: str, program: str) -> dict:
    out = {'name': NAME, 'description': 'Allodial Key passwords', 'path': program, 'type': 'stdio'}
    if browser in ('Firefox', TOR):
        return dict(out, allowed_extensions=[FIREFOX_ID])
    return dict(out, allowed_origins=[f'chrome-extension://{i}/' for i in (CHROMIUM_ID, PASSKEYS_ID)])


def _found(system: str) -> dict:
    return {name: where for name, (signs, where) in BROWSERS[system].items()
            if any(os.path.isdir(_path(s)) for s in signs)}


def _program(home: str, store: str, folder: str, system: str) -> tuple:
    """(where the program goes, what is in it)"""
    path = os.path.abspath(os.path.join(folder, PROGRAM))
    line = [sys.executable, '-I', '-c', START, HOST, os.path.abspath(home), store]
    if system == 'win32':
        # a path has no quotation mark in it.  65001 is UTF-8, for a user whose name is not in English letters
        line = ' '.join(f'"{word}"' for word in line).replace('%', '%%')
        return path + '.bat', f'@echo off\n"%SystemRoot%\\System32\\chcp.com" 65001 >nul\n{line} %*\n'
    return path, f'#!/bin/sh\nexec {shlex.join(line)} "$@"\n'


def installed(home: str, store: str, folder: str, system: str = sys.platform) -> list:
    """The browsers that start this copy of the code.  None if it was moved since, and Tor Browser is not looked for."""
    if system not in BROWSERS:
        return []
    program, text = _program(home, store, folder, system)
    try:
        with open(program, encoding='utf-8') as f:
            if f.read() != text:
                return []
    except (OSError, UnicodeError):
        return []
    out = []
    for name, where in _found(system).items():
        try:
            with open(os.path.join(folder, f'{NAME}.{_kind(name)}.json') if system == 'win32'
                      else os.path.join(_path(where), NAME + '.json'), encoding='utf-8') as f:
                if json.load(f) == manifest(name, program):     # an earlier version let fewer extensions in
                    out.append(name)
        except (OSError, ValueError):
            pass
    return out


def install(home: str, store: str, folder: str, system: str = sys.platform, tor: str | None = '') -> dict:
    """The files written, by browser.  `folder` is where the program goes; `home` and `store` are the app's.  `tor`: where
    Tor Browser is, if it is not found, or None to leave it out."""
    if system not in BROWSERS:
        raise InstallError('This system cannot be set up from here yet.')
    found = _found(system)
    tors = [] if tor is None else _tors(tor, system)
    if not found and not tors:
        raise InstallError('No browser of this user was found. Open one once, then try again.')
    program, text = _program(home, store, folder, system)
    _write(program, text, 0o700)
    if system == 'win32':
        return _install_windows(found, program)
    out = {}
    for name, where in found.items():
        out[name] = os.path.join(_path(where), NAME + '.json')
        _write(out[name], json.dumps(manifest(name, program), indent=1) + '\n', 0o600)
    for i, place in enumerate(tors, 1):
        name = TOR if i == 1 else f'{TOR} {i}'
        out[name] = _in_tor(place)
        _write(out[name], json.dumps(manifest(TOR, program), indent=1) + '\n', 0o600)
    return out


def _tors(folder: str, system: str) -> list:
    if system == 'linux':
        return tor_browsers(folder)
    if folder:
        raise InstallError('Tor Browser can be connected only on Linux so far.')
    return []


def _kind(browser: str) -> str:
    return 'firefox' if browser == 'Firefox' else 'chromium'


def _install_windows(found: dict, program: str) -> dict:
    import winreg
    out = {}
    for name, where in found.items():
        out[name] = os.path.join(os.path.dirname(program), f'{NAME}.{_kind(name)}.json')
        _write(out[name], json.dumps(manifest(name, program), indent=1) + '\n', 0o600)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f'{where}\\{NAME}') as key:
            winreg.SetValueEx(key, '', 0, winreg.REG_SZ, out[name])
    return out


def uninstall(folder: str, system: str = sys.platform, tor: str = '') -> list:
    """The files removed.  The list of sites and the keys stay."""
    if system not in BROWSERS:
        raise InstallError('This system cannot be set up from here yet.')
    gone, places = [], [where for _, where in BROWSERS[system].values()]
    if system == 'win32':
        import winreg
        for where in dict.fromkeys(places):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, f'{where}\\{NAME}')
            except FileNotFoundError:
                pass
        ours = [PROGRAM + '.bat', *(f'{NAME}.{kind}.json' for kind in ('chromium', 'firefox'))]
    else:
        ours = [*(os.path.join(_path(where), NAME + '.json') for where in places),
                *map(_in_tor, _tors(tor, system)), PROGRAM]
    for path in [os.path.join(folder, name) for name in ours]:
        try:
            os.unlink(path)
            gone.append(path)
        except FileNotFoundError:
            pass
    return gone
