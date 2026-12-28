"""Copies of the list of sites that are kept elsewhere (docs/PASSWORDS.md section 3).

The seed words bring back every key and not the list.  A copy is the sealed list as it is, which the words open, so it may
lie anywhere: in a folder, where the app writes a new one after each change, or on paper.  copies.json says where, and
which entries each copy has.  That part is sealed as the list is: how many there are, when each was changed and the ids of
passkeys, which their sites know, are nobody's business."""

import hashlib
import json
import os
import time

from authority import aead, passwords
from authority import sites as S

NAME = 'copies.json'
_KINDS = 'folder', 'file', 'paper'      # kept up by the app, saved once by hand, printed


def _name() -> str:
    return f'allodial-key-{os.urandom(4).hex()}.sealed'     # two computers may share the folder


class Box:
    """Seals with the everyday key of now, and opens what was sealed with it or, through `earlier`, one before it."""

    def __init__(self, branches, generation: int, earlier=lambda generation: None):
        self.branches, self.generation, self.earlier = branches, generation, earlier

    @staticmethod
    def _aad(generation: int) -> bytes:
        return f'allodial-key copies 1|{generation}'.encode()

    def seal(self, d: dict) -> dict:
        nonce, inside = os.urandom(12), json.dumps(d, separators=(',', ':')).encode()
        inside += b' ' * (-len(inside) % 4096)
        return {'generation': self.generation, 'nonce': nonce.hex(),
                'sealed': aead.encrypt(passwords.list_key(self.branches), nonce, self._aad(self.generation), inside).hex()}

    def open(self, d: dict) -> dict:
        g = d['generation']
        branches = self.branches if g == self.generation else self.earlier(g)
        if not isinstance(g, int) or not branches:
            raise ValueError('its key is gone')
        nonce, sealed = bytes.fromhex(d['nonce']), bytes.fromhex(d['sealed'])

        def one(b):
            try:
                return json.loads(aead.decrypt(passwords.list_key(b), nonce, self._aad(g), sealed))
            except aead.BadTag:
                raise S.SitesError('damaged') from None
        return S.fitted(branches, one)[1]


def load(home: str, box: Box) -> dict:
    """{'folder': the path or '', 'name': of the file there, 'made': {kind: {'at', 'hash', 'generation', 'seeds', 'has': {id: changed}}}}"""
    folder = ''
    try:
        with open(os.path.join(home, NAME), encoding='utf-8') as f:
            d = json.load(f)
        name = str(d['name'])
        if not isinstance(d['folder'], str) or not name or os.path.basename(name) != name:
            raise ValueError('folder')
        folder = d['folder']
        made = {k: {'at': int(m['at']), 'hash': str(m['hash']), 'generation': int(m['generation']), 'seeds': int(m['seeds']), 'has': {str(i): int(c) for i, c in m['has'].items()}}
                for k, m in box.open(d['made']).items() if k in _KINDS}
        return {'folder': folder, 'name': name, 'made': made}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        # nothing is lost with it but the note itself: the app says that there is no copy, and makes one again, under a new
        # name, as nobody can tell any more what the one there has
        return {'folder': folder, 'name': _name(), 'made': {}}


def _save(home: str, d: dict, box: Box):
    S.write(os.path.join(home, NAME), (json.dumps(dict(d, made=box.seal(d['made']))) + '\n').encode())


def _hash(path: str):
    """Of the file there now, or None if there is none."""
    try:
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read(S.SIZE_MAX + 1)).hexdigest()
    except FileNotFoundError:
        return None


def _entries(sites: S.Sites) -> dict:
    """What would be missed: {id: changed}, of the sites and the passkeys."""
    return {e['id']: e['changed'] for e in sites.shown() + sites.shown_passkeys()}


def note(home: str, kind: str, sites: S.Sites, box: Box, raw: bytes = b''):
    """This copy was made just now."""
    with S.locked(home, NAME):
        _note(home, kind, sites, box, raw)


def _note(home: str, kind: str, sites: S.Sites, box: Box, raw: bytes):
    d = load(home, box)
    d['made'][kind] = {'at': int(time.time()), 'hash': hashlib.sha256(raw).hexdigest(), 'generation': box.generation,
                       'seeds': len(box.branches), 'has': _entries(sites)}
    _save(home, d, box)


def choose(home: str, folder: str, box: Box):
    """Where the app writes one after each change, or '' for nowhere.  A copy that is there already stays there."""
    with S.locked(home, NAME):
        d = load(home, box)
        d['folder'] = folder
        d['made'].pop('folder', None)
        _save(home, d, box)


def keep(home: str, sites: S.Sites, raw, box: Box) -> dict:
    """Bring the copy in the folder up to date, and say how things stand: {'folder', 'file', 'away', 'at', 'paper',
    'missing'}.  `missing`: how many sites are in no copy as they are now.  `away`: the folder is not there, or takes nothing."""
    with S.locked(home, NAME):
        return _keep(home, sites, raw, box)


def _keep(home: str, sites: S.Sites, raw, box: Box) -> dict:
    d, away = load(home, box), False
    if d['folder'] and raw is not None and S.read(home) == raw:     # else somebody has changed it since, and sees to it
        last, new = d['made'].get('folder'), hashlib.sha256(raw).hexdigest()
        if last and last['has'] and not last['has'].keys() & {*sites.entries, *sites.passkeys}:
            # this list was begun anew, and the copy of the one before may be all there is of it: leave that alone
            d['name'], last = _name(), None
            _save(home, d, box)
        path = os.path.join(d['folder'], d['name'])
        try:
            if not os.path.isdir(d['folder']):      # a stick that is not plugged in: it is not made up for with a new folder
                raise FileNotFoundError(d['folder'])
            there = _hash(path)
            if there != new or not last or last['hash'] != new:
                if there not in (None, new, last and last['hash']):
                    # not what this computer wrote last: it was put back from a backup itself, or somebody else writes there.
                    # That file may have sites which are nowhere else
                    d['name'] = _name()
                    path = os.path.join(d['folder'], d['name'])
                    _save(home, d, box)
                S.write(path, raw)
                with open(path, 'rb') as f:
                    if f.read(S.SIZE_MAX + 1) != raw:
                        raise OSError('not what was written')
                _note(home, 'folder', sites, box, raw)
                d = load(home, box)
        except OSError:
            away = True
    if d['made'] and not _is_of(home, box):         # under the newest key, before the one it was sealed with is forgotten
        _save(home, d, box)
    # one from before a seed was replaced needs the words of then
    now, made = _entries(sites), {k: m for k, m in d['made'].items() if not sites.gone(m['generation'], m['seeds'])}
    missing = sum(all(m['has'].get(i) != c for m in made.values()) for i, c in now.items())
    return {'folder': d['folder'], 'file': os.path.join(d['folder'], d['name']) if d['folder'] else '', 'away': away,
            'at': made.get('folder', {}).get('at', 0), 'paper': made.get('paper', {}).get('at', 0), 'missing': missing}


def _is_of(home: str, box: Box) -> bool:
    try:
        with open(os.path.join(home, NAME), encoding='utf-8') as f:
            return json.load(f)['made']['generation'] == box.generation
    except (OSError, ValueError, KeyError, TypeError):
        return False
