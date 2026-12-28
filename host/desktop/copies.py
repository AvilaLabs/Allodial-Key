"""Copies of the list of sites that are kept elsewhere (docs/PASSWORDS.md section 3).

The seed words bring back every key and not the list.  A copy is the sealed list as it is, which the words open, so it may
lie anywhere: in a folder, where the app writes a new one after each change, or on paper.  copies.json says where, and which
entries each copy has, by their ids, which are random and tell nothing."""

import hashlib
import json
import os
import time

from authority import sites as S

NAME = 'copies.json'
_KINDS = 'folder', 'file', 'paper'      # kept up by the app, saved once by hand, printed


def _name() -> str:
    return f'allodial-key-{os.urandom(4).hex()}.sealed'     # two computers may share the folder


def load(home: str) -> dict:
    """{'folder': the path or '', 'name': of the file there, 'made': {kind: {'at', 'hash', 'has': {id: changed}}}}"""
    try:
        with open(os.path.join(home, NAME), encoding='utf-8') as f:
            d = json.load(f)
        made = {k: {'at': int(m['at']), 'hash': str(m['hash']), 'has': {str(i): int(c) for i, c in m['has'].items()}}
                for k, m in d['made'].items() if k in _KINDS}
        name = str(d['name'])
        if not isinstance(d['folder'], str) or not name or os.path.basename(name) != name:
            raise ValueError('folder')
        return {'folder': d['folder'], 'name': name, 'made': made}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        # nothing is lost with it but the note itself: the app says that there is no copy, and makes one again
        return {'folder': '', 'name': _name(), 'made': {}}


def _save(home: str, d: dict):
    S.write(os.path.join(home, NAME), (json.dumps(d) + '\n').encode())


def _entries(sites: S.Sites) -> dict:
    """What would be missed: {id: changed}, of the sites and the passkeys."""
    return {e['id']: e['changed'] for e in sites.shown() + sites.shown_passkeys()}


def note(home: str, kind: str, sites: S.Sites, raw: bytes = b''):
    """This copy was made just now."""
    with S.locked(home, NAME):
        _note(home, kind, sites, raw)


def _note(home: str, kind: str, sites: S.Sites, raw: bytes):
    d = load(home)
    d['made'][kind] = {'at': int(time.time()), 'hash': hashlib.sha256(raw).hexdigest(), 'has': _entries(sites)}
    _save(home, d)


def choose(home: str, folder: str):
    """Where the app writes one after each change, or '' for nowhere.  A copy that is there already stays there."""
    with S.locked(home, NAME):
        d = load(home)
        d['folder'] = folder
        d['made'].pop('folder', None)
        _save(home, d)


def keep(home: str, sites: S.Sites, raw) -> dict:
    """Bring the copy in the folder up to date, and say how things stand: {'folder', 'file', 'away', 'at', 'paper',
    'missing'}.  `missing`: how many sites are in no copy as they are now.  `away`: the folder is not there, or takes nothing."""
    with S.locked(home, NAME):
        return _keep(home, sites, raw)


def _keep(home: str, sites: S.Sites, raw) -> dict:
    d, away = load(home), False
    if d['folder'] and raw is not None and S.read(home) == raw:     # else somebody has changed it since, and sees to it
        last, new = d['made'].get('folder'), hashlib.sha256(raw).hexdigest()
        if last and last['has'] and not last['has'].keys() & {*sites.entries, *sites.passkeys}:
            # this list was begun anew, and the copy of the one before may be all there is of it: leave that alone
            d['name'], last = _name(), None
            _save(home, d)
        path = os.path.join(d['folder'], d['name'])
        try:
            if not os.path.isdir(d['folder']):      # a stick that is not plugged in: it is not made up for with a new folder
                raise FileNotFoundError(d['folder'])
            if not last or last['hash'] != new or not os.path.exists(path):
                S.write(path, raw)
                with open(path, 'rb') as f:
                    if f.read(S.SIZE_MAX + 1) != raw:
                        raise OSError('not what was written')
                _note(home, 'folder', sites, raw)
                d = load(home)
        except OSError:
            away = True
    now, made = _entries(sites), d['made']
    missing = sum(all(m['has'].get(i) != c for m in made.values()) for i, c in now.items())
    return {'folder': d['folder'], 'file': os.path.join(d['folder'], d['name']) if d['folder'] else '', 'away': away,
            'at': made.get('folder', {}).get('at', 0), 'paper': made.get('paper', {}).get('at', 0), 'missing': missing}
