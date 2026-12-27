"""Replacing a key, without the window (docs/DESIGN.md section 6).

The everyday key, when a computer that had it was lost or broken into: the device makes the next one, this computer
keeps it, every place that takes the key itself is told, and the passwords made with the old one are due for a change.

A seed is replaced on the device.  Then this computer does the same, and tells those places the new seed's keys too;
the passwords that the device makes are due as well.  Until all is done the device keeps the old seed."""

import os
import threading
import types

from authority import cli
from authority import sites as S
from authority.holder import HolderError
from authority.protocol import GENERATION_MAX
from authority.secret_store import everyday_record, get_everyday, put_everyday, record_branches

from .computers import Book
from .setup import SetupError

IDENTITY = 0
STATE = threading.RLock()     # held from reading what is known of the accounts to writing it
SAME, NEW, OTHER = 'same', 'new', 'other'


def compare(book: Book, now: list, old: dict) -> str:
    """Whether the device has the seeds this computer last saw: the same, some replaced by a new one, or others."""
    if not book.seeds or book.seeds == now:
        return SAME
    if len(book.seeds) == len(now) and all(a == b or old.get(slot) == a
                                           for slot, (a, b) in enumerate(zip(book.seeds, now), 1)):
        return NEW
    return OTHER


def earlier(store, generation: int):
    """The branches of the everyday key of a generation this computer has, or None."""
    for kind, name in (('everyday', str(IDENTITY)), ('earlier', f'{IDENTITY}-{generation}')):
        record = get_everyday(store, name, kind)
        if record and record['generation'] == generation:
            return record_branches(record)
    return None


def _holder(dev, home: str, store):
    a = types.SimpleNamespace(wallet=IDENTITY, software_seed=None, home=home, open_device=lambda: dev)
    return cli.open_holder(a, cli.Home(home), lambda: store)


def move(dev, home: str, store, generation: int = None, branches=None):
    """Get the next everyday key from the device, or the one of `generation`, and use it here from now on.  Everything old
    is kept as long as something needs it.  `branches`: that key, when the device has given it already."""
    book, record = Book(home), get_everyday(store, IDENTITY)
    now = record['generation'] if record else -1
    if generation is None:
        generation = max(now, book.generation) + 1 if record else book.generation
    if not now < generation <= GENERATION_MAX:
        raise SetupError(f'This computer has number {now + 1} already.')
    seeds, old = dev.seed_marks()
    branches = branches or dev.get_everyday_branches(generation, IDENTITY)
    with STATE, S.locked(home):
        raw = S.read(home)
        head = S.Sites.head(raw) if raw else None
        have = head and (branches if head['generation'] == generation else earlier(store, head['generation']))
        if head and not have:
            raise SetupError('Open the passwords page first: the list there needs an earlier key.')
        sites = S.Sites.open(raw, have, IDENTITY, head['generation']) if head else None
        if record:
            put_everyday(store, f'{IDENTITY}-{now}', record, 'earlier')
            holder, save = _holder(dev, home, store)
            holder.move_to(generation, branches)
            save()
        else:
            put_everyday(store, IDENTITY, everyday_record(IDENTITY, generation, branches))
        if sites:
            if compare(book, seeds, old) != SAME:
                sites.seed_replaced(generation)
            S.write(os.path.join(home, S.NAME), sites.seal(branches, IDENTITY, generation))
        book.generation = generation
        book.seeds = seeds
        book.save()


def told(home: str) -> list:
    """The places that take the key itself: [(context, address, whether it has the newest everyday key)].  An inbox has
    no address here: its own program tells it, and seals the mail anew."""
    known = cli.Home(home).load_optional(f'protocol-{IDENTITY}.json').get('recognizers', {})
    newest = Book(home).generation
    return [(c, r.get('url', ''), r.get('generation', 0) >= newest) for c, r in sorted(known.items())]


def steps(dev, holder, context: str, info):
    """What the device signs for a place that has an earlier everyday key: ('swap', body) for each seed replaced since it was
    last told, then ('replace', body).  Whoever gets a swap calls holder.swap_applied before asking for the next.
    `info` gives what the place says of itself."""
    for slot in dev.key_set_info()[3]:
        keys = dev.get_owner_keys(context, IDENTITY, slot)
        rec = holder.known[context]['keys'][slot - 1]
        if (rec['curve'], rec['hash']) != tuple(k.hex() for k in keys):
            yield 'swap', holder.swap(info(), context, slot)
    yield 'replace', holder.replace(info(), context, holder.generation)


def tell(dev, home: str, store, context: str, place):
    """Give the inbox, which `place` reaches, the newest everyday key.  Everywhere else telling.py does it."""
    with STATE:
        holder, save = _holder(dev, home, store)
        try:
            for name, body in steps(dev, holder, context, lambda: _reach(context, place.info)):
                _reach(context, place.post, name, body)
                if name == 'swap':
                    holder.swap_applied(context, body)
                save()
        except (HolderError, ValueError) as e:
            raise SetupError(f'{context}: {e}.') from None


def plain(text) -> str:
    """What another computer said, fit to be shown: one line of its first characters"""
    return ''.join(c if c.isprintable() else ' ' for c in str(text)[:200])


def _reach(context: str, call, *what) -> dict:
    try:
        reply = call(*what)
    except (OSError, ValueError):
        raise SetupError(f'{context} could not be reached. Try again later: the old key works there until then.') from None
    if what and not (isinstance(reply, dict) and reply.get('ok')):
        raise SetupError(f'{context} did not take the new key: {plain(reply.get("error", "no reason given"))}.')
    return reply


def unfinished(home: str, store) -> int:
    """How many passwords still come from a key that was replaced, or -1 if the list cannot be opened now."""
    raw, record = S.read(home), get_everyday(store, IDENTITY)
    if raw is None or not record:
        return 0
    try:
        generation = S.Sites.head(raw)['generation']
        branches = earlier(store, generation)
        return len(S.Sites.open(raw, branches, IDENTITY, generation).due(record['generation'])) if branches else -1
    except S.SitesError:
        return -1


def prune(store, sites: S.Sites):
    """Forget the earlier everyday keys that no password in the list needs."""
    needed = {h['generation'] for e in sites.shown() for h in (e['now'], e['before']) if h and h['kind'] == S.EVERYDAY}
    for name in store.names('earlier'):
        identity, generation = (int(x) for x in name.split('-'))
        if identity == IDENTITY and generation not in needed:
            store.delete('earlier', name)
