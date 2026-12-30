"""Showing the list of sites to the program that asks for it, Allodial Suite (docs/PROTOCOL.md section 13).

A small file says which requests were answered, so that none counts twice, and whether the program may have the list
without a question.  That holds until the everyday key is replaced, as the program needs a new key for its requests then."""

import json
import os
import time

from authority import asking, encryption
from authority import sites as S
from authority.secret_store import get_everyday, record_branches

from . import moving, replace
from .setup import SetupError

IDENTITY = 0
NAME = 'shown.json'
ANSWER_MAX = 900000     # characters.  A browser takes about a million


def _load(home: str, now: float) -> tuple:
    """(the requests that were answered, the number of the everyday key the yes is for, or None)"""
    try:
        with open(os.path.join(home, NAME), encoding='utf-8') as f:
            d = json.load(f)
        seen, floor, allowed = d['used']['seen'], d['used']['floor'], d['allowed']
        if not all(isinstance(k, str) and type(v) is int for k, v in seen.items()) or type(floor) is not int \
                or not (allowed is None or type(allowed) is int):
            raise ValueError('fields')
        return asking.Used({'seen': seen, 'floor': floor}), allowed
    except FileNotFoundError:
        return asking.Used(), None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):      # which ones were answered is lost, so none made until now counts
        return asking.Used({'floor': int(now) + asking.FRESH}), None


def _save(home: str, used: asking.Used, allowed):
    S.write(os.path.join(home, NAME), (json.dumps({'used': used.inside(), 'allowed': allowed}) + '\n').encode())


def asked(home: str, store, query: str, clock=time.time):
    """What a request asks for, or None if it does not come from the program, came before, or is too old: nobody is told which.
    ProtocolError if the program asks for what there is not."""
    record = get_everyday(store, IDENTITY)
    if not record:
        return None
    key = encryption.key_for(record_branches(record), asking.NAME)
    if not asking.proved(query, key):
        return None
    request = asking.read(query, key)
    with S.locked(home, NAME):
        now = clock()
        used, allowed = _load(home, now)
        fresh = used.take(request, now)
        _save(home, used, allowed)      # also if not: a damaged file is whole again, and its time runs from now
    return request if fresh else None


def allowed(home: str, store) -> bool:
    record = get_everyday(store, IDENTITY)
    return bool(record) and _load(home, time.time())[1] == record['generation']


def allow(home: str, store, yes: bool):
    with S.locked(home, NAME):
        used, _ = _load(home, time.time())
        _save(home, used, get_everyday(store, IDENTITY)['generation'] if yes else None)


def answer(home: str, store, request: dict, gone: bool = False) -> dict:
    """The list, with what the program's own copies of it had and this one did not.  Those are merged into this one first.
    `gone`: the entry it asked for is not there any more."""
    now = replace.current(home, store)
    if not now:
        raise SetupError('Put the everyday key on this computer first, on the Device page of the app.')
    unread = damaged = 0
    with S.locked(home):
        raw = S.read(home)
        try:
            ours = S.Sites() if raw is None else replace.open_list(store, raw)
        except S.NewerApp:
            raise
        except S.SitesError as e:
            raise SetupError(f'{e} Open the passwords page of the app.') from None
        if ours is None:
            raise SetupError('Open the passwords page of the app first: the list there needs an earlier key.')
        before = ours.inside()
        for theirs in asking.lists_of(request):
            what, found = _opened(store, theirs)
            unread, damaged = unread + (what == 'unread'), damaged + (what == 'damaged')
            if found:
                ours.take(found, earlier=found.generation < now.generation)
        if ours.inside() != before:
            S.write(os.path.join(home, S.NAME), ours.seal(now.branches, IDENTITY, now.generation))
    packed = ours.carry(now.branches, now.generation)
    shown = {'entries': rows(ours, now), 'waiting': _waiting(home, store, ours), 'unread': unread, 'damaged': damaged}
    if gone:
        shown['gone'] = True
    if len(packed) > asking.LIST_MAX:
        packed, shown['unpacked'] = b'', 'too long'
    out = asking.seal(request, packed, shown)
    if len(out) > ANSWER_MAX:
        raise SetupError('The list is too long to be shown there. It is all in this app, on the passwords page.')
    return {'answer': out}


def _opened(store, raw) -> tuple:
    """('', the list), or why it was not read: 'unread' without a key of its number here, else 'damaged'"""
    try:
        generation = S.Sites.carried_generation(raw or b'', asking.LIST_MAX)
    except S.SitesError:
        return 'damaged', None
    keys = replace.keys(store, generation)
    if not keys:
        return 'unread', None
    try:
        found = S.opened_by(keys, lambda b: S.Sites.carried(raw, b, asking.LIST_MAX))[1]
    except S.NewerApp:
        return 'unread', None
    except S.SitesError:
        return 'damaged', None
    found.generation = generation
    return '', found


def _waiting(home: str, store, sites) -> int:
    """How many sites still have to be moved from an old app"""
    raw = moving.read(home)
    if raw is None:
        return 0
    try:
        return len(moving.settled(S.opened_by(replace.keys(store, moving.head(raw)), lambda b: moving.opened(raw, b))[1], sites))
    except S.SitesError:
        return 0


def rows(sites, now) -> list:
    """What the program shows of each entry.  No password, and not how one is made."""
    out = [{'id': e['id'], 'site': e['site'], 'login': e['login'], 'kind': e['now']['kind'], 'changed': e['changed'] & S.ENDLESS,
            'changing': bool(e['before']), 'old': S.Sites.is_due(e, now) and not e['before'], 'passkey': False} for e in sites.shown()]
    out += [{'id': e['id'], 'site': e['site'], 'login': e['login'], 'kind': S.kind_of(e), 'changed': e['changed'] & S.ENDLESS,
             'changing': False, 'old': now.is_old(e, S.kind_of(e)), 'passkey': True} for e in sites.shown_passkeys()]
    return sorted(out, key=lambda r: (r['site'], r['login'], r['passkey']))


def has(home: str, store, entry: str) -> bool:
    raw = S.read(home)
    sites = replace.open_list(store, raw) if raw is not None else None
    return sites is not None and any(e['id'] == entry for e in (*sites.shown(), *sites.shown_passkeys()))


def remembered(home: str) -> bool:
    """Whether the program was told that it may, with this everyday key or with an earlier one"""
    return _load(home, time.time())[1] is not None
