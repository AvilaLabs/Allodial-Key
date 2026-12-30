"""Coming from another password manager (docs/PASSWORDS.md section 8).

From its export this takes the names of the sites and what one signs in with there, and never a password.  Each site
waits here until its password has been changed to one of ours, and only then is it like the others.  What still waits is
kept sealed as the list is, and stays on this computer."""

import base64
import csv
import io
import json
import os
import urllib.parse

from authority import aead, passwords
from authority import sites as S

NAME, KIND = 'moving.sealed', 'allodial-key moving 1'
FILE_MAX = 50_000_000
# what the columns are called by Chrome and its like, Firefox, Safari, Bitwarden, 1Password, LastPass, KeePassXC, Dashlane,
# NordPass and Proton Pass
_ADDRESS = 'url', 'login_uri', 'website', 'web site', 'uri', 'urls', 'websites', 'website address', 'site'
_LOGIN = 'username', 'login_username', 'login', 'user name', 'user', 'email', 'e-mail'


class MovingError(S.SitesError):
    pass


AS_CSV = 'Export as CSV, and delete this file if your passwords are in it.'
NOT_ONE = 'That file is not an export this app can read. ' + AS_CSV


def read_export(raw: bytes) -> tuple:
    """([{'site', 'login', 'host'}, ...], how many rows have no site that can be used)"""
    if len(raw) > FILE_MAX:
        raise MovingError('That file is too large to be an export.')
    try:
        text = raw.decode('utf-16' if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else 'utf-8-sig')
    except UnicodeError:
        raise MovingError(NOT_ONE) from None
    first = text.lstrip().partition('\n')[0]
    csv.field_size_limit(FILE_MAX)
    try:
        rows = csv.reader(io.StringIO(text, newline=''), delimiter=max(',;\t', key=first.count))
        names = [n.strip().lower() for n in next(rows, [])]
        address = next((names.index(n) for n in _ADDRESS if n in names), None)
        logins = [names.index(n) for n in _LOGIN if n in names]
        if address is None or not logins:
            raise MovingError('That file has no columns for the site and the username. ' + AS_CSV)
        out, seen, skipped = [], set(), 0
        for row in rows:
            if not any(c.strip() for c in row):
                continue
            host = _host(row[address]) if address < len(row) else ''
            if not host:
                skipped += 1
                continue
            one = {'site': passwords.site_name(host), 'login': next(filter(None, (_login(row[i]) for i in logins if i < len(row))), ''),
                   'host': host}
            if (one['site'], one['login']) not in seen:
                seen.add((one['site'], one['login']))
                out.append(one)
        return out, skipped
    except csv.Error:
        raise MovingError(NOT_ONE) from None


def _host(text: str) -> str:
    """The first address of a site in a field, as a host, or ''.  An app, an IP address or this computer is none."""
    for part in text.replace(',', ' ').split():
        if '://' in part and not part.lower().startswith(('http://', 'https://')):
            continue
        try:
            name = passwords.site_name(part)
            host = (urllib.parse.urlsplit(part if '://' in part else '//' + part).hostname or '').rstrip('.')
        except ValueError:
            continue
        if '.' in name and not name.rpartition('.')[2].isdigit() and not name.endswith(('.local', '.localhost', '.internal')):
            return host if host.isascii() else name
    return ''


def _login(text: str) -> str:
    try:
        return S.clean_login(text)
    except S.SitesError:
        return ''


def change_page(host: str) -> str:
    """Where many sites have the page for a new password (W3C, A Well-Known URL for Changing Passwords)."""
    return f'https://{host}/.well-known/change-password'


def _aad(generation: int) -> bytes:
    return f'{KIND}|{generation}'.encode()


def head(raw: bytes) -> int:
    """The number of the everyday key it is sealed with."""
    try:
        d = json.loads(raw)
        if d['kind'] != KIND or not isinstance(d['generation'], int) or isinstance(d['generation'], bool):
            raise ValueError('kind')
        return d['generation']
    except (ValueError, KeyError, TypeError, RecursionError):
        raise MovingError('damaged') from None


def read(home: str):
    try:
        with open(os.path.join(home, NAME), 'rb') as f:
            return f.read(S.SIZE_MAX + 1)
    except FileNotFoundError:
        return None


def opened(raw: bytes, branches) -> list:
    """[{'site', 'login', 'host', 'id'}, ...]: `id` is that of the entry in the list, once it has its new password."""
    try:
        d = json.loads(raw)
        inside = aead.decrypt(passwords.list_key(branches), bytes.fromhex(d['nonce']), _aad(head(raw)), base64.b64decode(d['sealed'], validate=True))
        out = json.loads(inside)
        if not all(set(e) == {'site', 'login', 'host', 'id'} and all(isinstance(v, str) for v in e.values())
                   and _host(e['host']) == e['host'] for e in out):
            raise ValueError('entry')
        return out
    except (aead.BadTag, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise MovingError('damaged') from None


def join(waiting: list, more: list) -> list:
    """What waits, and what of another export does not wait yet."""
    have = {(e['site'], e['login']) for e in waiting}
    return waiting + [dict(e, id='') for e in more if (e['site'], e['login']) not in have]


def row_id(e: dict) -> str:
    return e['id'] or f'move {e["site"]} {e["login"]}'


def keep(home: str, waiting: list, branches, generation: int):
    path = os.path.join(home, NAME)
    if not waiting:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        return
    nonce, inside = os.urandom(12), json.dumps(waiting, separators=(',', ':')).encode()
    inside += b' ' * (-len(inside) % 4096)
    sealed = aead.encrypt(passwords.list_key(branches), nonce, _aad(generation), inside)
    raw = json.dumps({'kind': KIND, 'generation': generation, 'nonce': nonce.hex(), 'sealed': base64.b64encode(sealed).decode()}).encode()
    if len(raw) > S.SIZE_MAX:
        raise MovingError('That is more than fits.')
    S.write(path, raw)


def settled(waiting: list, sites: S.Sites) -> list:
    """Without what the list has by now, and with what was begun and then taken out of it back at its start."""
    mine = {e['id'] for e in sites.shown()}
    have = {(e['site'], e['login']): e['id'] for e in sites.shown()}
    out = []
    for e in waiting:
        if e['id'] in mine:
            out.append(e)
        elif (e['site'], e['login']) not in have:
            out.append(dict(e, id=''))
        elif e['id']:       # another computer began with it too, and the two entries became one under the other's name
            out.append(dict(e, id=have[e['site'], e['login']]))
    return out
