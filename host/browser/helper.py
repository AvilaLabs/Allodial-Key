"""The program a browser starts for the extension (native messaging): JSON on standard input and output, each message
behind its length in 4 bytes.  It is given the address of a page and answers for that one only:

  {ask: look, address}                       {is: accounts, accounts: [{id, site, login, kind, changing}], name}
  {ask: password, address, id, which}        {is: password, password}          which: now or before
  {ask: add, address, login, device}         {is: accounts, ...}, with the one that was added
  {ask: sign, address, link}                 {is: signed, url, body}               link: in the page, to the app

`name` is what the site would be called in the list.  The other extension, for passkeys (docs/PASSKEYS.md), asks only:

  {ask: make, address, site, challenge, crossed, user, login, exclude, usb, props}
                                             {is: passkey, passkey}, or {is: have}: the account has one of ours
  {ask: use, address, site, challenge, crossed, ids, sure}
                                             {is: passkey, passkey}, {is: which, accounts: [{id, login, weak}]}, or
                                             {is: none, maybe}: not in the list, and whether `sure` could still find it

`site` is the name the passkey is for, which has to belong to the address, and `passkey` what the page gets.  Before the answer there may be {is: device, phase}: something
has to be done on the device.  Instead of it there may be {is: error, text}."""

import json
import os
import queue
import struct
import sys
import threading

from authority import passwords

from . import address
from .vault import Vault, spoken

NAME = 'org.avilalabs.allodial_key'
CHROMIUM_ID = 'alghninobpkoahjobgfejhjjhggpafpo'       # from the public key in the extension's manifest
PASSKEYS_ID = 'knkbmfjnjpgkhlkapekfoekojegnffjl'         # and of the extension for passkeys
FIREFOX_ID = 'passwords@avilalabs.org'
REQUEST_MAX = 30000
ACCOUNTS_MAX = 50
FIELDS = {'look': {}, 'password': {'id': str, 'which': str}, 'add': {'login': str, 'device': bool},
          'sign': {'link': str}}
PASSKEY = {'site': str, 'challenge': str, 'crossed': bool}
PASSKEY_FIELDS = {'make': {**PASSKEY, 'user': str, 'login': str, 'exclude': list, 'usb': bool, 'props': bool},
                  'use': {**PASSKEY, 'ids': list, 'sure': bool, 'check': bool}}


class BadRequest(Exception):
    pass


def known(args: list):
    """What the extension that a browser started this for may ask, or None if it is not ours.  Chromium names it first,
    Firefox after its own file."""
    if args[:1] == [f'chrome-extension://{PASSKEYS_ID}/']:
        return PASSKEY_FIELDS
    return FIELDS if args[:1] == [f'chrome-extension://{CHROMIUM_ID}/'] or args[1:2] == [FIREFOX_ID] else None


def receive(source, asks: dict = FIELDS):
    """The next request, or None at the end.  BadRequest for anything that is not exactly one."""
    head = source.read(4)
    if len(head) < 4:
        return None
    n = struct.unpack('=I', head)[0]
    if not 0 < n <= REQUEST_MAX:
        raise BadRequest
    raw = source.read(n)
    if len(raw) < n:
        return None
    try:
        d = json.loads(raw)
        fields = {'ask': str, 'address': str, **asks[d['ask']]}
    except (ValueError, TypeError, KeyError, RecursionError):
        raise BadRequest from None
    if d.keys() != fields.keys() or any(type(d[k]) is not t for k, t in fields.items()) \
            or d.get('which', 'now') not in ('now', 'before') \
            or any(type(i) is not str for i in d.get('ids', d.get('exclude', []))):
        raise BadRequest
    return d


def send(sink, d: dict):
    raw = json.dumps(d).encode()
    sink.write(struct.pack('=I', len(raw)) + raw)
    sink.flush()


def answer(d: dict, vault: Vault) -> dict:
    if d['ask'] in PASSKEY_FIELDS:
        return getattr(vault, d.pop('ask') + '_passkey')(**d)
    name = address.host(d['address'])
    if d['ask'] == 'sign':
        url, body = vault.sign(d['address'], d['link'])
        return {'is': 'signed', 'url': url, 'body': json.dumps(body)}
    if d['ask'] == 'password':
        return {'is': 'password', 'password': vault.password(name, d['id'], d['which'])}
    found = [vault.add(name, d['login'], d['device'])] if d['ask'] == 'add' else vault.accounts(name)
    try:
        listed = passwords.site_name(name)
    except ValueError:      # longer than a name in the list may be
        listed = ''
    return {'is': 'accounts', 'name': listed, 'accounts': [
        {'id': e['id'], 'site': e['site'], 'login': e['login'], 'signs_in': e.get('signs_in', e['login']), 'kind': e['now']['kind'],
         'changing': e['before'] is not None} for e in found[:ACCOUNTS_MAX]]}


def serve(source, sink, make_vault, asks: dict = FIELDS):
    """Answer until the browser closes the line, which it does with the extension's window.  What the device is still
    asked then is let go: it goes on showing it, and its answer reaches nobody."""
    asked = queue.Queue()
    vault = make_vault(lambda phase: send(sink, {'is': 'device', 'phase': phase}))

    def work():
        while (d := asked.get()) is not None:
            try:
                out = answer(d, vault)
            except Exception as e:      # never a window that waits for ever, and never a traceback
                out = {'is': 'error', 'text': spoken(e)}
            try:
                send(sink, out)
            except OSError:
                return
    worker = threading.Thread(target=work, daemon=True)
    worker.start()
    try:
        while (d := receive(source, asks)) is not None:
            asked.put(d)
    except BadRequest:
        pass        # not from our extension: no answer
    asked.put(None)
    worker.join(2)      # for a list that is being written


def main(args: list, home: str, store: str, **device):
    # only messages may go out, and an error's details not even to the browser's log
    sink = os.fdopen(os.dup(1), 'wb')
    nowhere = os.open(os.devnull, os.O_WRONLY)
    os.dup2(nowhere, 1)
    os.dup2(nowhere, 2)
    asks = known(args)
    if asks:
        serve(sys.stdin.buffer, sink, lambda say: Vault(home, store, say, **device), asks)
    os._exit(0)         # a thread may still be waiting for the device
