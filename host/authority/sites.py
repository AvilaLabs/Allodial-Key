"""The list of sites this person has passwords for (docs/PASSWORDS.md).  It holds no password: only what is needed to
make each one again, so losing it loses convenience.  It says where someone has accounts, so it is kept sealed, with a
key from the everyday branch that the device can always give again, and a copy of the file is a backup as it is.

An entry:
  id       names it on every computer that has the list
  site, login      as shown.  The login is a note and changes no password
  now      how its password is made: {kind: everyday | device, style, generation, number, seeds, of}.  `seeds`: from
           how many, the first ones.  The device may have got more since.  `of`: a mark of the very key, or for one the
           device makes of those seeds.  Numbers are given out by computers that may not know of each other, and seeds
           are replaced, so only this says whether a key at hand is the one that made it
  before   the same for the password it is being changed from, until the site has the new one, or null
  changed  when: the number of the everyday key that computer had, and in the lower 43 bits the seconds of its clock.  Of
           two versions the later one counts, so somebody with an earlier key never comes after what is done with a later
           one, whatever time they write.  The clock may be wrong, and that is no harm: what is changed next is later than
           what it replaces (_later)
  gone     removed.  Kept, so that its number is never given out again.  One that a change ended with (_answer) also says so

A passkey (docs/PASSKEYS.md) is an entry of its own kind: its id and site, the `user` number the site gave the account,
which a sign-in has to bring and the seed cannot give again, the login, `generation`, `seeds` and `of` when it was made,
and `changed` and `gone` as above.  One made from the everyday key also has `kind`, "everyday".
"""

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import sys
import time
import zlib

from . import aead, passkeys, passwords
from . import protocol as P
from .message import context_valid
from .system import patiently, write

KIND = 'allodial-key sites 1'
NAME = 'sites.sealed'
EVERYDAY, DEVICE = 'everyday', 'device'
SIZE_MAX, SITES_MAX, LOGIN_MAX = 4_000_000, 5000, 100
PASSKEYS_MAX, USER_MAX = 1000, 64
CLOCK, ENDLESS = 43, (1 << 43) - 1      # the seconds in `changed`, and the last one there is
EARLIER_NUMBER_MAX = 100    # what a list made with an earlier key may take of a site's numbers
UNKNOWN = '00' * passwords.ID       # in the place of `of`, where only the number counts (_used)
CARRIED, CARRIED_MAX = b'AKL1', 28608        # as the device keeps it (main/list_store.h)
UNKNOWN_METHOD = -32601     # from a device whose software cannot carry a list


class SitesError(ValueError):
    pass


class NewerApp(SitesError):
    pass


class OtherKey(SitesError):
    """Sealed for another generation of the everyday key, or another identity."""
    def __init__(self, identity: int, generation: int):
        super().__init__('this list was sealed with another everyday key')
        self.identity, self.generation = identity, generation


def _int(v, top: int) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= top:
        raise ValueError('number')
    return v


def _how(d) -> dict:
    if set(d) != {'kind', 'style', 'generation', 'number', 'seeds', 'of'} or d['kind'] not in (EVERYDAY, DEVICE) \
            or d['style'] not in passwords.STYLES:
        raise ValueError('how')
    _int(d['number'], passwords.NUMBER_MAX)
    _made_with(d)
    return {k: d[k] for k in ('kind', 'style', 'generation', 'number', 'seeds', 'of')}


def _made_with(d):
    _int(d['generation'], P.GENERATION_MAX)
    _hex(d['of'], passwords.ID, passwords.ID)
    if not _int(d['seeds'], P.SLOTS_MAX):
        raise ValueError('seeds')


# Characters that do not print: control and format characters, surrogates, and those for private use.  They are written out here
# and in Sites.java, because Python and Java learn of new ones at different times, and then one could not read the other's list.
_HIDDEN = re.compile('[\0-\x1f\x7f-\x9f\xad\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f'
                     '\ud800-\uf8ff\ufeff\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001345f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a'
                     '\U000e0000-\U0010ffff]')


def _prints(text: str) -> bool:
    return not _HIDDEN.search(text)


def clean_login(text: str) -> str:
    text = ' '.join(str(text).split())
    if len(text) > LOGIN_MAX or not _prints(text):
        raise SitesError(f'A name to sign in with has at most {LOGIN_MAX} characters.')
    return text


def _entry(d) -> dict:
    if set(d) != {'id', 'site', 'login', 'now', 'before', 'changed', 'gone'} or not context_valid(d['site']) or clean_login(d['login']) != d['login'] \
            or not isinstance(d['gone'], bool):
        raise ValueError('entry')
    _hex(d['id'], 8, 8)
    _int(d['changed'], P.GENERATION_MAX << CLOCK | ENDLESS)
    return dict(d, now=_how(d['now']), before=None if d['before'] is None else _how(d['before']))


def _hex(v, least: int, most: int) -> str:
    if not isinstance(v, str) or len(v) % 2 or not 2 * least <= len(v) <= 2 * most or set(v) - set('0123456789abcdef'):
        raise ValueError('hex')
    return v


def kind_of(passkey: dict) -> str:
    return passkey.get('kind', DEVICE)


def _passkey(d) -> dict:
    if set(d) - {'kind'} != {'id', 'site', 'user', 'login', 'generation', 'seeds', 'of', 'changed', 'gone'} \
            or d.get('kind', EVERYDAY) != EVERYDAY or not context_valid(d['site']) \
            or clean_login(d['login']) != d['login'] or not isinstance(d['gone'], bool):
        raise ValueError('passkey')
    _hex(d['id'], passkeys.ID, passkeys.ID)
    _hex(d['user'], 0, USER_MAX)
    _made_with(d)
    _int(d['changed'], P.GENERATION_MAX << CLOCK | ENDLESS)
    return dict(d)


def seeds_id(marks) -> str:
    """A mark of these seeds together, from the marks that the device gives of each."""
    return hashlib.sha256(bytes.fromhex(''.join(marks))).hexdigest()[:2 * passwords.ID]


class Now:
    """What a password would be made with at this moment: the everyday key of this computer, and the seeds that its device
    had when it was last seen."""
    def __init__(self, generation: int, branches, marks=()):
        self.generation, self.branches, self.marks, self._known = generation, branches, marks, {}

    def has(self, kind: str) -> bool:
        return bool(self.branches if kind == EVERYDAY else self.marks)

    def _of(self, kind: str, seeds: int) -> str:
        """'' if it is not known"""
        if (kind, seeds) not in self._known:
            have = self.branches if kind == EVERYDAY else self.marks
            self._known[kind, seeds] = '' if len(have) < seeds else (passwords.key_id if kind == EVERYDAY else seeds_id)(have[:seeds])
        return self._known[kind, seeds]

    def how(self, kind: str) -> dict:
        seeds = len(self.branches if kind == EVERYDAY else self.marks)
        if not seeds:
            raise SitesError('This computer has not seen the device yet. Plug it in with the app open, then try again.')
        return {'generation': self.generation, 'seeds': seeds, 'of': self._of(kind, seeds)}

    def is_made(self, how: dict, kind: str) -> bool:
        """Whether it was made with this very key, or these seeds."""
        return self._of(kind, how['seeds']) == how['of']

    def is_old(self, how: dict, kind: str) -> bool:
        """Whether it was made with a key or a seed that has been replaced since."""
        # one from more seeds than there were when the key here came, and from before that, is of a device that had others
        if how['generation'] < self.generation and (kind == EVERYDAY or 0 < len(self.marks) < how['seeds']):
            return True
        return self._of(kind, how['seeds']) not in ('', how['of'])


def fitted(branches, opened) -> tuple:
    """(those of these branches that open a list, the list).  The device gives an everyday key made from all the seeds it
    has now, and a list from before some were added was sealed with the one from the first of them."""
    error = None
    for n in range(len(branches), 0, -1):
        try:
            return branches[:n], opened(branches[:n])
        except NewerApp as e:
            e.branches = branches[:n]       # they were the right ones
            raise
        except SitesError as e:
            error = error or e
    raise error


def opened_by(keys, opened) -> tuple:
    """The same, where several keys have the number that the list was sealed with."""
    error = SitesError('This list was sealed with another key.')
    for branches in keys:
        try:
            return fitted(branches, opened)
        except NewerApp:
            raise
        except SitesError as e:
            error = e
    raise error


def _text(h) -> str:
    return f'{h["kind"]}|{h["style"]}|{h["generation"]}|{h["number"]}|{h["seeds"]}|{h["of"]}' if h else '-'


def _rank(e: dict) -> tuple:
    """Of two versions the later counts.  Of two made in the same second, one that is still there, and else either, as
    long as every computer picks the same."""
    how = [e['site'], e['login'], _text(e['now']), _text(e['before'])]
    return e['changed'], not e['gone'], hashlib.sha256('\n'.join(how).encode()).digest()


def _passkey_rank(e: dict) -> tuple:
    text = f'{e["site"]}\n{e["user"]}\n{e["login"]}\n{e["generation"]}|{e["seeds"]}|{e["of"]}' + ('|everyday' if 'kind' in e else '')
    return e['changed'], not e['gone'], hashlib.sha256(text.encode()).digest()


def _addable(e: dict) -> bool:
    """Whether a list made with an earlier key may add this one.  A made-up one could use up all the numbers of its site."""
    return not e['gone'] and max(h['number'] for h in (e['now'], e['before']) if h) <= EARLIER_NUMBER_MAX


def _id(what: str, e: dict, how: dict) -> str:
    """Of an entry that belongs to this one and this password, the same on every computer"""
    return hashlib.sha256(f'{what} {e["id"]} {_text(how)}'.encode()).hexdigest()[:16]


def _beside(e: dict) -> dict:
    """The same as a second entry for the site"""
    return dict(e, id=_id('beside', e, e['now']),
                login=f'{_cut(e["login"])} (2)'.strip(), changed=e['changed'] - (e['changed'] & ENDLESS == ENDLESS))


def _cut(login: str) -> str:
    return login[:LOGIN_MAX - 4].rstrip()


def signs_in(e: dict, others) -> str:
    """The name for the site's own form: without the mark of one that stands beside another (_beside)."""
    return next((o['login'] for o in others if e['id'] != o['id'] and e['site'] == o['site'] and e['login'] == f'{_cut(o["login"])} (2)'.strip()), e['login'])


def _hows(e: dict) -> list:
    """The one or two passwords that the site may have by this version"""
    return [h for h in (e['now'], e['before']) if h]


def _in(how: dict, hows) -> bool:
    """Whether one of these is the same password.  The number of the everyday key tells nothing of that which `of` does not."""
    return any(all(h[k] == how[k] for k in ('kind', 'style', 'number', 'seeds', 'of')) for h in hows)


def _answer(e: dict, how: dict) -> dict:
    """An entry that says of this version that the site does not have this password.  It has the very date of the version,
    so it says nothing of what another computer did with the same password (_untold)."""
    return dict(e, id=_id('answer', e, how), now=how, before=None, gone=True, login='')


def _untold(won: dict, lost: dict, answers) -> list:
    """The passwords that the site may have by the version that lost, and that the other tells nothing of.  The version that
    won may only have another name, or have gone back to the password before, on a computer that had not heard of the later
    one.  Numbers go up, so one that is lower than that of the password it had is an old one.  `answers`: _answer() of what was
    given up, by id and date.
    A computer that did not have the newer everyday key yet may also have set one later than the winner, whatever its number."""
    if lost['gone'] or any((_id('answer', lost, h), lost['changed']) in answers for h in _hows(lost)):
        return []
    newer_key = won['changed'] >> CLOCK > lost['changed'] >> CLOCK
    after = (lost['changed'] & ENDLESS) - (won['changed'] & ENDLESS)
    if won['gone']:         # later than all that was known of when it was removed (_later)
        return _hows(lost) if newer_key and (after > 0 or after == 0 and won['changed'] & ENDLESS != ENDLESS) else []
    later = newer_key and after > 0 or _rank(lost) > _rank(won)     # the second only for one with an earlier key (merge)
    had = (won['before'] or won['now'])['number']
    return [h for h in _hows(lost) if not _in(h, _hows(won)) and (h['number'] >= had or later and h is lost['now'])]


def _both(won: dict, untold: list):
    """The version that won, as one whose password is being changed: the site has the later or the earlier one, and only the
    person can say which.  None if there are more than two."""
    hows = sorted(_hows(won) + untold, key=lambda h: (h['number'], h['generation'], _text(h)), reverse=True)
    if len(hows) > 2:
        return None
    return dict(won, now=hows[0], before=hows[1], changed=min(won['changed'] + 1, won['changed'] | ENDLESS))


def _numbers(entries, most: int = passwords.NUMBER_MAX) -> dict:
    """{site: the highest number used there}, of those up to `most`"""
    out = {}
    for e in entries:
        for h in (e['now'], e['before']):
            if h and out.get(e['site'], -1) < h['number'] <= most:
                out[e['site']] = h['number']
    return out


def _used(site: str, number: int) -> dict:
    """An entry that only keeps this number from being given out again, the same on every computer"""
    how = {'kind': EVERYDAY, 'style': passwords.LONG, 'generation': 0, 'number': number, 'seeds': 1, 'of': UNKNOWN}
    return {'id': hashlib.sha256(f'used {site} {number}'.encode()).hexdigest()[:16], 'site': site, 'login': '', 'now': how,
            'before': None, 'gone': True, 'changed': 1}


def _later(e: dict, generation: int, **changes) -> dict:
    """A new version of an entry, later than the one it replaces whatever the clock says.  When it is removed the seconds
    are later too, also with a newer key: the clock may have been ahead before, and _untold() would bring it back each time.  Not
    otherwise, or a date from the end of time would outlast the key."""
    was, key = e.get('changed', 0), generation << CLOCK
    seconds = min(max(0, int(time.time()), (was & ENDLESS) + 1 if changes.get('gone') else 0), ENDLESS)
    return dict(e, **changes, changed=min(max(key | seconds, was + 1), max(key, was) | ENDLESS))


class Sites:
    """`generation`: the number of the everyday key that whoever changes it now has."""
    def __init__(self, entries=(), passkeys=(), generation: int = 0):
        self.generation = generation
        self.entries = {e['id']: e for e in entries}
        self.passkeys = {e['id']: e for e in passkeys}

    # -- what is in it

    def empty(self) -> bool:
        return not (self.entries or self.passkeys)

    def shown(self) -> list:
        return sorted((e for e in self.entries.values() if not e['gone']), key=lambda e: (e['site'], e['login']))

    def due(self, now: Now) -> list:
        """The sites whose password comes from a key or a seed that was replaced, or is being changed."""
        return [e for e in self.shown() if self.is_due(e, now)]

    @staticmethod
    def is_due(e: dict, now: Now) -> bool:
        return e['before'] is not None or now.is_old(e['now'], e['now']['kind'])

    def _next(self, site: str) -> int:
        """The lowest number never used at this site, whatever it was used for.  Nobody changes a password so often that the last
        one is reached, but somebody with the everyday key could write it into the list.  Then it is any free one of the upper
        half: those that the list tells of no more were low."""
        used = {h['number'] for e in self.entries.values() if e['site'] == site for h in (e['now'], e['before']) if h}
        n = max(used, default=-1) + 1
        if n <= passwords.NUMBER_MAX:
            return n
        free = sorted(set(range(passwords.NUMBER_MAX)) - used)
        if not free:
            raise SitesError('This site has had too many passwords.')
        return secrets.choice([n for n in free if n > passwords.NUMBER_MAX // 2] or free)

    def _given_up(self, e: dict, how: dict, left: dict):
        """The site has the password `left` and not `how`.  That is written down unless the numbers say it (_untold), also so
        that the number is not given out again."""
        if (how['number'] >= left['number'] or _numbers(self.entries.values()).get(e['site']) == passwords.NUMBER_MAX) \
                and len(self.entries) < SITES_MAX:
            answer = _answer(e, how)
            self.entries[answer['id']] = answer

    def shown_passkeys(self) -> list:
        return sorted((e for e in self.passkeys.values() if not e['gone']), key=lambda e: (e['site'], e['login'], e['id']))

    # -- changing it

    def _put(self, e: dict, **changes) -> dict:
        e = _later(e, self.generation, **changes)
        self.entries[e['id']] = e
        return e

    def add_passkey(self, passkey_id: bytes, site: str, user: bytes, login: str, now: Now, kind: str = DEVICE) -> dict:
        """One that was just made.  An earlier one of the same account and kind is of no more use in the list: a site asks
        for it by its id if it wants it, and that is enough."""
        if len([e for e in self.passkeys.values() if not e['gone']]) >= PASSKEYS_MAX or len(self.passkeys) >= 2 * PASSKEYS_MAX:
            raise SitesError('The list has no room for another passkey.')
        for e in self.shown_passkeys():
            if (e['site'], e['user'], kind_of(e)) == (site, user.hex(), kind):
                self.remove_passkey(e['id'])
        self.generation = max(self.generation, now.generation)
        login = ' '.join(''.join(c if _prints(c) else ' ' for c in login).split())[:LOGIN_MAX].strip()   # the site's own words
        e = _later(_passkey({'id': passkey_id.hex(), 'site': site, 'user': user.hex(), 'login': login, **now.how(kind),
                             'changed': 0, 'gone': False, **({'kind': EVERYDAY} if kind == EVERYDAY else {})}), self.generation)
        self.passkeys[e['id']] = e
        return e

    def remove_passkey(self, passkey_id: str) -> dict:
        self.passkeys[passkey_id] = e = _later(self.passkeys[passkey_id], self.generation, gone=True, login='', user='')
        return e

    def add(self, site: str, now: Now, login: str = '', kind: str = EVERYDAY, style: str = passwords.LONG) -> dict:
        self.generation = max(self.generation, now.generation)
        login = clean_login(login)
        if any(e['site'] == site and e['login'] == login for e in self.shown()):
            raise SitesError(f'{site} is in the list already. For a second account there, add the name it signs in with.')
        if len(self.entries) >= SITES_MAX:
            raise SitesError('The list is full.')
        how = _how({'kind': kind, 'style': style, 'number': self._next(site), **now.how(kind)})
        return self._put({'id': os.urandom(8).hex(), 'site': site, 'login': login, 'now': how, 'before': None,
                          'gone': False})

    def change(self, entry_id: str, now: Now, kind: str = None, style: str = None) -> dict:
        """Give a site a new password, and keep how to make the one it has until done() or undo()."""
        e = self.entries[entry_id]
        if e['before']:
            raise SitesError('Its password is being changed already.')
        self.generation = max(self.generation, now.generation)
        kind = kind or e['now']['kind']
        new = {'kind': kind, 'style': style or e['now']['style'], 'number': self._next(e['site']), **now.how(kind)}
        return self._put(e, now=_how(new), before=e['now'])

    def done(self, entry_id: str) -> dict:
        e = self.entries[entry_id]
        if e['before']:
            self._given_up(e, e['before'], e['now'])
        return self._put(e, before=None)

    def undo(self, entry_id: str) -> dict:
        """Back to the password it had.  Somebody may have seen the new one, so its number stays used up."""
        e = self.entries[entry_id]
        if not e['before']:
            return e
        self._given_up(e, e['now'], e['before'])
        return self._put(e, now=e['before'], before=None)

    def could_be(self, entry_id: str, now: Now, more=()):
        """How each password is made that the site could have, the likeliest first: what the list says, what it says no more, and
        then every number that was ever used there, with each key that this list or this computer knows of.  After those come the
        numbers past them, for a list that was lost and begun anew.  `more`: such keys, as Now.how() gives them, each with its
        `kind`."""
        e, given = self.entries[entry_id], []
        there = [h for x in self.entries.values() if x['site'] == e['site'] for h in _hows(x)]
        for h in _hows(e) + sorted((h for h in there if h['of'] != UNKNOWN), key=lambda h: h['number'], reverse=True):
            if not _in(h, given):
                given.append(h)
                yield h
        keys = []
        for h in [*_hows(e), *there, *(dict(now.how(k), kind=k) for k in (EVERYDAY, DEVICE) if now.has(k)), *more,
                  *(h for x in self.entries.values() for h in _hows(x))]:
            if h['of'] != UNKNOWN and h['of'] not in [k['of'] for k in keys]:
                keys.append({k: h[k] for k in ('kind', 'generation', 'seeds', 'of')})
        keys.sort(key=lambda k: k['kind'] != e['now']['kind'])
        styles, top = sorted(passwords.STYLES, key=lambda s: s != e['now']['style']), max(h['number'] for h in there)
        for key in keys:
            for s in styles:
                for n in range(top, -1, -1):
                    if not _in(how := _how(dict(key, style=s, number=n)), given):
                        yield how
        for n in range(top + 1, passwords.NUMBER_MAX + 1):
            for key in keys:
                for s in styles:
                    yield _how(dict(key, style=s, number=n))

    def settle(self, entry_id: str, how: dict) -> dict:
        """The site has this password, whatever the list said."""
        e = self.entries[entry_id]
        for h in _hows(e):
            if not _in(h, [how]):
                self._given_up(e, h, how)
        e = self._put(e, now=_how(how), before=None)
        self._tidy()
        return e

    def rename(self, entry_id: str, login: str) -> dict:
        return self._put(self.entries[entry_id], login=clean_login(login))

    def remove(self, entry_id: str) -> dict:
        e = self.entries[entry_id]
        out = self._put(e, gone=True, before=None, login='')
        for o in self.shown():      # one that stood beside it (_beside) stands alone now
            if o['login'] != e['login'] and signs_in(o, [e]) == e['login']:
                self._put(o, login=e['login'])
        return out

    def merge(self, other: 'Sites', earlier: bool = False) -> int:
        """Take what the other list has that this one has not, or has older.  How many sites that adds or changes.
        `earlier`: it was sealed with an earlier everyday key.  That one was replaced perhaps because somebody else has
        it, so such a list may add sites, and changes nothing about one that is here already.  If it says that one got
        another password, that may be so, and it is added beside the one here.  So is one that was set on a computer
        before it had the newer key, or it would be lost.  Of two that were set with the same key both are kept in the one
        entry, until the person says which one the site has."""
        # of a site that is neither here nor added, an earlier key tells nothing: it could fill the list unseen
        n, sites = 0, {e['site'] for e in self.entries.values()} | {e['site'] for e in other.entries.values() if _addable(e)}
        used = _numbers([e for e in other.entries.values() if not earlier or e['site'] in sites],
                        EARLIER_NUMBER_MAX if earlier else passwords.NUMBER_MAX)
        for site, most in _numbers(self.entries.values()).items():
            used[site] = max(most, used.get(site, 0))
        same = {(e['site'], e['login'], str(e['now'])): e['id'] for e in self.shown()}
        answers = {(e['id'], e['changed']) for s in (self, other) for e in s.entries.values() if e['gone']}
        beside, had = [], set(self.entries)
        for i, e in other.entries.items():
            mine, both = self.entries.get(i), None
            if mine and not (earlier and mine['gone']):
                won, lost = (mine, e) if earlier else sorted((mine, e), key=_rank, reverse=True)
                if untold := _untold(won, lost, answers):
                    if not earlier and not won['gone'] and won['changed'] >> CLOCK == lost['changed'] >> CLOCK:
                        both = _both(won, untold)
                    second = _beside(lost if lost['now'] in untold else dict(lost, now=untold[0], before=None))
                    if both:
                        e = both
                    elif earlier:
                        e = second
                        i, mine = e['id'], self.entries.get(e['id'])
                    else:
                        beside.append(second)
            if earlier and (mine or not _addable(e) or (e['site'], e['login'], str(e['now'])) in same):
                continue
            twin = None if e['gone'] else same.get((e['site'], e['login'], str(e['now'])))
            if mine is None and twin and twin not in other.entries:
                # the same site, added on two computers.  Both settle on one name for it, or they would never agree
                e = max(self.entries.pop(twin), e, key=lambda e: (e['changed'], e['id']))
                twin = same[(e['site'], e['login'], str(e['now']))] = min(twin, i)
                self.entries[twin] = dict(e, id=twin)
                continue
            if mine is None and len(self.entries) >= SITES_MAX:
                continue
            if mine is None or _rank(e) > _rank(mine) or both and e != mine:      # at the end of time no date is later
                self.entries[i] = e
                n += not (e['gone'] and (mine is None or mine['gone']))
        for e in beside:
            if e['id'] not in self.entries and len(self.entries) < SITES_MAX:
                self.entries[e['id']] = e
                n += 1
        n -= sum(i not in had for i in self._tidy())
        for i, e in other.passkeys.items():
            mine = self.passkeys.get(i)
            if mine is None and len(self.passkeys) >= 2 * PASSKEYS_MAX or earlier and (mine or e['gone']):       # the one change there is takes it away
                continue
            if mine is None or _passkey_rank(e) > _passkey_rank(mine):
                self.passkeys[i] = e
                n += not (e['gone'] and (mine is None or mine['gone']))
        left = _numbers(self.entries.values())
        for site, most in used.items():
            if most > left.get(site, -1) and len(self.entries) < SITES_MAX:
                e = _used(site, most)       # it was in a version that has lost to another
                self.entries[e['id']] = e
        return n

    def _tidy(self) -> list:
        """What was put beside an entry for safety is of no more use while the entry itself has it.  It is not marked as removed: on
        another computer the entry may have another password, and there it still is.  The ids of what went."""
        out = [_id('beside', e, how) for e in self.shown() for how in _hows(e)]
        return [i for i in out if i in self.entries and not self.entries[i]['gone'] and self.entries.pop(i)]

    def take(self, carried: 'Sites', earlier: bool) -> int:
        """merge() with the list on the device.  Whoever has an earlier key could fill this one until the device can carry it no
        more, so past half of that nothing sealed with one is taken.  Nothing is lost: the computer it came from brings its
        sites itself, once it has the new key."""
        had = dict(self.entries), dict(self.passkeys)
        n = self.merge(carried, earlier)
        if earlier and len(self._packed()) > CARRIED_MAX // 2:
            self.entries, self.passkeys = had
            return 0
        return n

    # -- keeping it

    def seal(self, branches, identity: int, generation: int) -> bytes:
        head = {'kind': KIND, 'identity': identity, 'generation': generation, 'nonce': os.urandom(12).hex()}
        inside = json.dumps(self._inside(self.entries.values()), separators=(',', ':')).encode()
        self._read(inside, generation)      # what could not be read again is not written
        inside += b' ' * (-len(inside) % 4096)      # so that the size says little about how many there are
        ct = aead.encrypt(passwords.list_key(branches), bytes.fromhex(head['nonce']), _aad(head), inside)
        out = (json.dumps(dict(head, sealed=base64.b64encode(ct).decode()), indent=1) + '\n').encode()
        if len(out) > SIZE_MAX:
            raise SitesError('The list is full.')
        return out

    @staticmethod
    def head(raw: bytes) -> dict:
        """The part anyone can read: the identity and the generation of the everyday key that opens the rest."""
        try:
            d = json.loads(raw) if len(raw) <= SIZE_MAX else None
            if d['kind'] != KIND or set(d) != {'kind', 'identity', 'generation', 'nonce', 'sealed'} \
                    or len(bytes.fromhex(d['nonce'])) != 12:
                raise ValueError('kind')
            _int(d['identity'], P.INDEX_MAX)
            _int(d['generation'], P.GENERATION_MAX)
            return d
        except (ValueError, KeyError, TypeError, RecursionError):
            raise SitesError('That is not a list of sites, or it is damaged.') from None

    @classmethod
    def open(cls, raw: bytes, branches, identity: int, generation: int) -> 'Sites':
        d = cls.head(raw)
        if (d['identity'], d['generation']) != (identity, generation):
            raise OtherKey(d['identity'], d['generation'])
        try:
            inside = aead.decrypt(passwords.list_key(branches), bytes.fromhex(d['nonce']), _aad(d),
                                  base64.b64decode(d['sealed'], validate=True))
        except (aead.BadTag, ValueError, TypeError):
            raise SitesError('This list was sealed with the key of other seed words, or it is damaged.') from None
        return cls._read(inside, generation)

    @classmethod
    def _read(cls, inside: bytes, generation: int) -> 'Sites':
        try:
            d = json.loads(inside)
            if not isinstance(d['sites'], list) or not isinstance(d.get('passkeys', []), list):
                raise ValueError('lists')
            entries = [_entry(e) for e in d['sites']]
            keys = [_passkey(e) for e in d.get('passkeys', [])]
            if len(entries) > SITES_MAX or len({e['id'] for e in entries}) != len(entries) \
                    or len(keys) > 2 * PASSKEYS_MAX or len({e['id'] for e in keys}) != len(keys):
                raise ValueError('entries')
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise NewerApp('That list is from a newer version of the app, or it is damaged.') from None
        # nothing in a list comes from a later key than the one it is sealed with
        if max([0] + [h['generation'] for e in entries for h in (e['now'], e['before']) if h]
               + [e['generation'] for e in keys] + [e['changed'] >> CLOCK for e in entries + keys]) > generation:
            raise SitesError('That list is damaged.')
        return cls(entries, keys, generation)

    # -- carried by the device, which has little room and sends it slowly: the same, packed

    def inside(self) -> dict:
        return self._inside(sorted(self.entries.values(), key=lambda e: e['id']))

    def _inside(self, entries) -> dict:
        return {'sites': list(entries),
                **({'passkeys': sorted(self.passkeys.values(), key=lambda e: e['id'])} if self.passkeys else {})}

    def _packed(self) -> bytes:
        return zlib.compress(json.dumps(self.inside(), separators=(',', ':')).encode(), 9)

    def carry(self, branches, generation: int) -> bytes:
        plain = self._packed()
        self._read(zlib.decompress(plain), generation)
        plain += bytes(-len(plain) % 512)
        nonce = os.urandom(12)
        return CARRIED + generation.to_bytes(4, 'big') + nonce \
            + aead.encrypt(passwords.list_key(branches), nonce, _carried_aad(generation), plain)

    @staticmethod
    def carried_generation(raw: bytes, most: int = CARRIED_MAX) -> int:
        generation = int.from_bytes(raw[4:8], 'big')
        if raw[:4] != CARRIED or not 36 <= len(raw) <= most or generation > P.GENERATION_MAX:
            raise SitesError('The device has no list of sites, or it is damaged.')
        return generation

    @classmethod
    def carried(cls, raw: bytes, branches, most: int = CARRIED_MAX) -> 'Sites':
        """`most`: another program may keep a longer list than the device does."""
        generation = cls.carried_generation(raw, most)
        try:
            plain = aead.decrypt(passwords.list_key(branches), raw[8:20], _carried_aad(generation), raw[20:])
        except (aead.BadTag, ValueError):
            raise SitesError('The list on the device was sealed with another key, or it is damaged.') from None
        unpack = zlib.decompressobj()
        try:
            inside = unpack.decompress(plain, SIZE_MAX)
            if not unpack.eof or any(unpack.unused_data):
                raise ValueError('packed')
        except (zlib.error, ValueError):
            raise NewerApp('The list on the device is from a newer version of the app.') from None
        return cls._read(inside, generation)


def _aad(head: dict) -> bytes:
    return f'{head["kind"]}|{head["identity"]}|{head["generation"]}'.encode()


def _carried_aad(generation: int) -> bytes:
    return f'allodial-key carried list 1|0|{generation}'.encode()


def read(home: str):
    """The file's bytes, or None."""
    try:
        with patiently(open, os.path.join(home, NAME), 'rb') as f:
            return f.read(SIZE_MAX + 1)
    except FileNotFoundError:
        return None


@contextlib.contextmanager
def locked(home: str, name: str = NAME):
    """Hold the list from reading it to writing it: the app and the browser's helper may both be changing it."""
    os.makedirs(home, mode=0o700, exist_ok=True)
    with open(os.path.join(home, name + '.lock'), 'ab') as f:
        if sys.platform != 'win32':
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)       # let go when the file is closed
            yield
            return
        import msvcrt
        f.seek(0)
        while True:
            try:
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except PermissionError:     # held.  Its own way to wait looks once a second and gives up after ten
                time.sleep(0.02)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
