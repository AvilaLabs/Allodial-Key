"""Replacing a key, without the window (docs/DESIGN.md section 6).

The everyday key, when a computer that had it was lost or broken into: the device makes the next one, this computer
keeps it, every place that takes the key itself is told, and the passwords made with the old one are due for a change.

A seed is replaced on the device.  Then this computer does the same, and tells those places the new seed's keys too;
the passwords that the device makes are due as well.  Until all is done the device keeps the old seed.

An account can also move to other keys altogether, another number of them maybe: from the seed on this computer to a
device (hot.py), or on a device to the seeds that were added to its first ones."""

import contextlib
import copy
import os
import threading
import types

from authority import cli, passwords
from authority import sites as S
from authority.device import DeviceError
from authority.holder import HolderError, SoftwareHolder
from authority.protocol import DEVICE_SEQUENCE_MAX, GENERATION_MAX
from authority.secret_store import everyday_record, get_everyday, put_everyday, record_branches

from . import hot, words
from .computers import Book, _seeds
from .setup import SetupError

IDENTITY = 0
UNSURE = 16     # more than any computer is likely to have replaced its everyday key without this one hearing of it
STATE = threading.RLock()     # held from reading what is known of the accounts to writing it
SAME, NEW, GROWN, OTHER = 'same', 'new', 'grown', 'other'


class Refused(SetupError):
    pass


def heal(home: str, store):
    """What the everyday key's own record says counts, if this computer was stopped while it was replaced or computers.json was
    lost.  Without it every place would seem to have the newest key, and a replaced seed would seem to be the one known."""
    with STATE:
        book, record = Book(home), get_everyday(store, IDENTITY)
        if not record:
            return
        try:
            marks = _seeds(record['marks'])
        except (KeyError, ValueError, TypeError):
            marks = book.seeds
            if marks:       # one from before they were written there
                put_everyday(store, IDENTITY, dict(record, marks=marks, unsure=book.unsure))
        unsure = record['unsure'] is True if 'unsure' in record else book.unsure
        if (book.generation, book.seeds, book.unsure) != (record['generation'], marks, unsure):
            book.heard = book.known
            book.generation, book.seeds, book.unsure = record['generation'], marks, unsure
            book.save()


def compare(book: Book, now: list, old: dict) -> str:
    """Whether the device has the seeds this computer last saw: the same, some replaced by a new one, the same and
    more after them, or others."""
    if not book.seeds or book.seeds == now:
        return SAME
    if len(book.seeds) == len(now) and all(a == b or old.get(slot) == a
                                           for slot, (a, b) in enumerate(zip(book.seeds, now), 1)):
        return NEW
    if now[:len(book.seeds)] == book.seeds:
        return GROWN
    return OTHER


def known(dev, home: str, fine=(SAME, GROWN)):
    """Refuse to go on with a device that has other seeds than this computer saw last: what it made then would not come back.
    A mistyped passphrase gives other seeds too."""
    seen = SAME if isinstance(dev, hot.Seed) else compare(Book(home), *dev.seed_marks())
    if seen not in fine:
        raise SetupError(words.NOT_ITS_SEED if seen == OTHER else words.CONTINUE_FIRST)


def keys(store, generation: int) -> list:
    """Every key this computer has with this number, as its branches, the one in use first.  More than one if two computers
    gave the number out before they heard of each other, or a seed was replaced between."""
    now = get_everyday(store, IDENTITY)
    found = [now] if now else []
    found += [get_everyday(store, n, 'earlier') for n in store.names('earlier') if n.startswith(f'{IDENTITY}-{generation}-')]
    return [record_branches(r) for r in found if r and r['generation'] == generation]


def key_of(store, how: dict):
    """The branches of the everyday key that made a password (sites.py), or None."""
    return next((b[:how['seeds']] for b in keys(store, how['generation']) if _is_of(b, how)), None)


def _is_of(branches, how: dict) -> bool:
    return len(branches) >= how['seeds'] and passwords.key_id(branches[:how['seeds']]) == how['of']


def key_from_device(dev, store, how: dict) -> list:
    """The same from the device, which gives any of its seeds' keys again, and it is kept."""
    branches = dev.get_everyday_branches(how['generation'], IDENTITY)
    if not _is_of(branches, how):
        raise SetupError(words.KEY_GONE)
    keep(store, how['generation'], branches[:how['seeds']])
    return branches[:how['seeds']]


def keep(store, generation: int, branches):
    """An everyday key that is not the one in use"""
    put_everyday(store, f'{IDENTITY}-{generation}-{passwords.key_id(branches)}',
                 everyday_record(IDENTITY, generation, branches), 'earlier')


def kept(store) -> list:
    """The generations of the earlier everyday keys on this computer."""
    return [int(n.split('-')[1]) for n in store.names('earlier') if n.startswith(f'{IDENTITY}-')]


def current(home: str, store) -> S.Now:
    """What a password would be made with now, or None before there is a key."""
    record = get_everyday(store, IDENTITY)
    return record and S.Now(record['generation'], record_branches(record), Book(home).seeds)


def open_list(store, raw: bytes) -> S.Sites:
    """The list in the file, or None if this computer has no key with its number."""
    generation = S.Sites.head(raw)['generation']
    have = keys(store, generation)
    return S.opened_by(have, lambda b: S.Sites.open(raw, b, IDENTITY, generation))[1] if have else None


def set_aside(home: str):
    """A list that cannot be read makes room for one that can.  It is not deleted: perhaps somebody can still read it."""
    path, n = os.path.join(home, 'sites.damaged'), 1
    while os.path.exists(path):
        n += 1
        path = os.path.join(home, f'sites.damaged{n}')
    os.rename(os.path.join(home, S.NAME), path)


def _holder(dev, home: str, store, held: bool = False, **beside_key):
    """`held`: the caller has S.locked already."""
    seed = dev.seed if isinstance(dev, hot.Seed) else None
    a = types.SimpleNamespace(wallet=IDENTITY, software_seed=None, home=home, open_device=lambda: dev, hot_seed=seed,
                              beside_key=beside_key)
    holder, save = cli.open_holder(a, cli.Home(home), lambda: store)
    from . import telling
    holder.signed = {w['generation'] for w in telling.load(home)['waiting'].values()}
    was = copy.deepcopy(holder.known)

    def keep_changes():
        """Of the accounts only what changed here, as another window may have written meanwhile."""
        with contextlib.nullcontext() if held else S.locked(home):
            there = cli.Home(home).load_optional(f'protocol-{IDENTITY}.json').get('recognizers', {})
            for c in {*was, *there}:
                if holder.known.get(c) == was.get(c):
                    holder.known.pop(c, None)
                    if c in there:
                        holder.known[c] = there[c]
            save()
            was.clear()
            was.update(copy.deepcopy(holder.known))
    return holder, keep_changes


def aside(home: str) -> list:
    """The files that set_aside() made."""
    try:
        return sorted(os.path.join(home, n) for n in os.listdir(home) if n.startswith('sites.damaged'))
    except OSError:
        return []


def following(store, book: Book, now: int) -> int:
    """The number of the next everyday key, for a computer that has this one.  One that never learned how far the lost
    computer had got goes past all it is likely to have had."""
    return max(now, book.known, UNSURE - 1 if book.unsure else 0, *kept(store)) + 1


def move(dev, home: str, store, generation: int = None, branches=None, unsure: bool = False, theirs=(None, None)):
    """Get the next everyday key from the device, or the one of `generation`, and use it here from now on.  Everything old
    is kept as long as something needs it.  `branches`: that key, when the device has given it already.  `unsure`: nothing
    told its number (Book).  `theirs`: a list to merge with the one here, and the number of its key.  It is done before the
    new key counts, or what another computer changed would be of an earlier one."""
    book, record = Book(home), get_everyday(store, IDENTITY)
    seeds, old = dev.seed_marks()
    now = record['generation'] if record else -1
    if generation is None:
        generation = following(store, book, now) if record else book.known
    if not now < generation <= GENERATION_MAX:
        raise SetupError(f'This computer has number {now + 1} already.')
    if not isinstance(dev, hot.Seed):
        hot.refuse_twin(home, store, seeds, old)
    branches = branches or dev.get_everyday_branches(generation, IDENTITY)
    raw = S.read(home)
    with contextlib.suppress(S.SitesError):
        g = S.Sites.head(raw)['generation'] if raw and not record else generation
        if g != generation and not keys(store, g):      # the key was lost and the list was not
            theirs_too = S.fitted(dev.get_everyday_branches(g, IDENTITY), lambda b: S.Sites.open(raw, b, IDENTITY, g))[0]
            if g > generation:
                generation, branches = g, theirs_too
            else:
                keep(store, g, theirs_too)
    seeds = seeds[:len(branches)]       # fewer, if that key is from before some were added.  The next one is due then
    with STATE, S.locked(home):
        raw, sites = S.read(home), None
        try:
            g = S.Sites.head(raw)['generation'] if raw else -1
            have = keys(store, g) + ([branches] if g == generation else [])
            if raw and not have:
                raise SetupError('Open the passwords page first: the list there needs an earlier key.')
            sites = S.opened_by(have, lambda b: S.Sites.open(raw, b, IDENTITY, g))[1] if raw else None
        except S.NewerApp:
            raise
        except S.SitesError:        # a list nobody can read is no reason to go on with a key that somebody else may have
            if not record:          # but a first key that does not open it may be of a mistyped passphrase
                raise
            set_aside(home)
        if theirs[1]:
            sites = sites or S.Sites()
            sites.take(theirs[1], earlier=theirs[0] < now)
            if record and theirs[0] <= now:     # if this ends before the new key's list is written, it has been taken
                S.write(os.path.join(home, S.NAME), sites.seal(record_branches(record), IDENTITY, now))
        if record:      # stopped anywhere from here on, it can be begun again: whatever opens or made something is kept
            keep(store, now, record_branches(record))
            holder, save = _holder(dev, home, store, held=True, marks=seeds, unsure=unsure)
            holder.move_to(generation, branches)
            save()
        else:
            put_everyday(store, IDENTITY, dict(everyday_record(IDENTITY, generation, branches), marks=seeds, unsure=unsure))
        if sites:
            S.write(os.path.join(home, S.NAME), sites.seal(branches, IDENTITY, generation))
        book.generation, book.seeds, book.unsure = generation, seeds, unsure
        book.save()


def password_key(dev, site: str, how: dict) -> bytes:
    """What the device makes a password from: the seeds it has, or with every old seed it still keeps in its place.  If the
    password was made from neither, it would be another one."""
    seeds, old = dev.seed_marks()
    n = how['seeds']
    for before, marks in ((False, seeds), (True, [old.get(i, m) for i, m in enumerate(seeds, 1)])):
        if len(marks) >= n and S.seeds_id(marks[:n]) == how['of']:
            return dev.get_password_key(site, how['number'], IDENTITY, before, n)
    raise SetupError(words.SEEDS_GONE)


def leave_computer(dev, home: str, store):
    """Take the everyday key of a device that is to have the accounts of the seed on this computer.  From here on that seed
    only signs their moves."""
    hot.refuse_twin(home, store, *dev.seed_marks())
    try:
        carried = dev.get_list()[1]
        if carried:     # made with everyday keys whose numbers this computer has used for others, unless it is from here
            S.Sites.carried(carried, record_branches(get_everyday(store, IDENTITY)))
    except DeviceError:
        pass            # its software carries none
    except S.SitesError:
        raise SetupError('This device is in use with another computer already. Take one that was just set up.') from None
    generation = max(get_everyday(store, IDENTITY)['generation'], Book(home).known) + 1
    branches = dev.get_everyday_branches(generation, IDENTITY)      # refused on the device, nothing has begun
    hot.begin(home)
    move(dev, home, store, generation, branches)


def told(home: str) -> list:
    """The places that take the key itself: [(context, address, whether it has the newest everyday key)].  An inbox has
    no address here: its own program tells it, and seals the mail anew."""
    known = cli.Home(home).load_optional(f'protocol-{IDENTITY}.json').get('recognizers', {})
    newest = Book(home).generation
    return [(c, r.get('url', ''), r.get('generation', 0) >= newest) for c, r in sorted(known.items())]


def fewer(home: str, store) -> list:
    """The places where the account still answers to fewer seeds than this computer's everyday key is made from."""
    known, record = cli.Home(home).load_optional(f'protocol-{IDENTITY}.json').get('recognizers', {}), get_everyday(store, IDENTITY)
    return sorted(c for c, r in known.items() if record and len(r['keys']) < len(record_branches(record)))


def steps(dev, holder, context: str, info, seed: hot.Seed = None):
    """What the device signs for a place that has an earlier everyday key: ('swap', body) for each seed replaced since it was
    last told, then ('replace', body).  Whoever gets a swap calls holder.swap_applied before asking for the next.
    Where the account answers to `seed`, the one on this computer, or to fewer seeds than the device has now, ('move', body)
    does it all.  `info` gives what the place says of itself."""
    known = holder.known[context]
    if seed and seed.owns(context, known):
        here = SoftwareHolder(seed.seed, IDENTITY, known['generation'])
        here.known = holder.known
        yield 'move', _ours(holder, context, here.move(info(), context, holder, holder.generation))
        return
    if len(known['keys']) < holder.slot_count:
        yield 'move', _ours(holder, context, holder.grow(info(), context, holder.generation))
        return
    for slot in dev.key_set_info()[3]:
        keys = dev.get_owner_keys(context, IDENTITY, slot)
        rec = holder.known[context]['keys'][slot - 1]
        if (rec['curve'], rec['hash']) != tuple(k.hex() for k in keys):
            yield 'swap', holder.swap(info(), context, slot)
    yield 'replace', holder.replace(info(), context, holder.generation)


def _ours(holder, context: str, body: dict) -> dict:
    """A move, if this computer can sign in with the everyday key it names."""
    if body['everyday'] + body['everyday_hash'] != holder.everyday_key(context, body['generation']).public.hex():
        raise HolderError('the device gave another everyday key than this computer has')
    return body


def tell(dev, home: str, store, context: str, place, seed: hot.Seed = None):
    """Give the inbox, which `place` reaches, the newest everyday key.  Everywhere else telling.py does it."""
    with STATE:
        holder, save = _holder(dev, home, store)
        try:
            for name, body in steps(dev, holder, context, lambda: _reach(context, place.info), seed):
                try:
                    _reach(context, place.post, name, body)
                except Refused:
                    body = there(place, holder.known[context], name, body)
                    if not body:
                        raise
                applied(holder, context, name, body)
                save()
        except (HolderError, ValueError) as e:
            raise SetupError(f'{context}: {e}.') from None


def applied(holder, context: str, name: str, body: dict):
    """The place has accepted a step: write it down with the account."""
    if name == 'swap':
        return holder.swap_applied(context, body)
    if name == 'move':
        more = {k: v for k, v in holder.known[context].items() if k == 'url'}
        holder.moved(context, body)
        holder.known[context].update(more)
    return holder.replaced(context, body['generation'])


def there(place, record: dict, name: str, body: dict):
    """The step as a place has it that now refuses it, because it took it before and the answer was lost, or another computer
    told it.  None if it has not."""
    try:
        for key in [body['curve']] if name == 'swap' else [k['curve'] for k in (body if name == 'move' else record)['keys']]:
            for a in place.post('find', {'curve': key})['accounts']:
                if a['account'] != body['account']:
                    continue
                if name == 'swap':
                    return body if a['keys'][body['slot'] - 1]['curve'] == key else None
                if name == 'move':
                    return _moved_there(a, record, body)
                return body if all(a[f] == body[f] for f in ('generation', 'everyday', 'everyday_hash')) else None
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        pass
    return None


def _moved_there(a: dict, record: dict, body: dict):
    """Moved to those keys, if with an everyday key of theirs that came between, as another computer or a lost answer leaves
    it: the numbers are then the place's own."""
    generation, sequence = a['generation'], a['swap_sequence']
    if (a['keys'], a['threshold']) != (body['keys'], body['threshold']) or type(generation) is not int or type(sequence) is not int \
            or not record['generation'] <= generation <= GENERATION_MAX or not 0 < sequence <= DEVICE_SEQUENCE_MAX:
        return None
    return dict(body, generation=generation, sequence=sequence)


def plain(text) -> str:
    """What another computer said, fit to be shown: one line of its first characters"""
    return ''.join(c if c.isprintable() else ' ' for c in str(text)[:200])


def _reach(context: str, call, *what) -> dict:
    try:
        reply = call(*what)
    except (OSError, ValueError):
        raise SetupError(f'{context} could not be reached. Try again later: the old key works there until then.') from None
    if what and not (isinstance(reply, dict) and reply.get('ok')):
        raise Refused(f'{context} did not take the new key: {plain(reply.get("error", "no reason given"))}.')
    return reply


def unfinished(home: str, store) -> int:
    """How many passwords and passkeys still come from a key that was replaced, or -1 if the list cannot be opened now."""
    raw, now = S.read(home), current(home, store)
    if raw is None or not now:
        return 0
    try:
        sites = open_list(store, raw)
        return -1 if sites is None else len(sites.due(now)) + sum(now.is_old(e, S.kind_of(e)) for e in sites.shown_passkeys())
    except S.SitesError:
        return -1


def prune(store, sites: S.Sites):
    """Forget the earlier everyday keys that nothing in the list needs."""
    needed = [h for e in sites.shown() for h in (e['now'], e['before']) if h and h['kind'] == S.EVERYDAY]
    needed += [e for e in sites.shown_passkeys() if S.kind_of(e) == S.EVERYDAY]
    for name in store.names('earlier'):
        identity, generation, _ = name.split('-')
        if identity == str(IDENTITY):
            branches = record_branches(get_everyday(store, name, 'earlier'))
            if not any(_is_of(branches, h) for h in needed if h['generation'] == int(generation)):
                store.delete('earlier', name)
