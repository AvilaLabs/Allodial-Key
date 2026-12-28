"""Replacing a key, without the window (docs/DESIGN.md section 6).

The everyday key, when a computer that had it was lost or broken into: the device makes the next one, this computer
keeps it, every place that takes the key itself is told, and the passwords made with the old one are due for a change.

A seed is replaced on the device.  Then this computer does the same, and tells those places the new seed's keys too;
the passwords that the device makes are due as well.  Until all is done the device keeps the old seed.

An account can also move to other keys altogether, another number of them maybe: from the seed on this computer to a
device (hot.py), or on a device to the seeds that were added to its first ones."""

import os
import threading
import types

from authority import cli
from authority import sites as S
from authority.device import DeviceError
from authority.holder import HolderError, SoftwareHolder
from authority.protocol import DEVICE_SEQUENCE_MAX, GENERATION_MAX, REPLACE_STEP
from authority.secp import xonly_pubkey
from authority.secret_store import everyday_record, get_everyday, put_everyday, record_branches

from . import hot, words
from .computers import Book
from .setup import SetupError

IDENTITY = 0
STATE = threading.RLock()     # held from reading what is known of the accounts to writing it
SAME, NEW, GROWN, OTHER = 'same', 'new', 'grown', 'other'


class Refused(SetupError):
    pass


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


def earlier(store, generation: int, seeds: int = 1):
    """The branches of the everyday key of a generation this computer has, or None.  `seeds`: at least from so many."""
    for kind, name in (('everyday', str(IDENTITY)), ('earlier', f'{IDENTITY}-{generation}')):
        record = get_everyday(store, name, kind)
        if record and record['generation'] == generation and len(record_branches(record)) >= seeds:
            return record_branches(record)
    return None


def kept(store) -> list:
    """The generations of the earlier everyday keys on this computer."""
    return [int(g) for i, _, g in (n.partition('-') for n in store.names('earlier')) if i == str(IDENTITY)]


def _holder(dev, home: str, store):
    seed = dev.seed if isinstance(dev, hot.Seed) else None
    a = types.SimpleNamespace(wallet=IDENTITY, software_seed=None, home=home, open_device=lambda: dev, hot_seed=seed)
    holder, save = cli.open_holder(a, cli.Home(home), lambda: store)
    from . import telling
    holder.signed = {w['generation'] for w in telling.load(home)['waiting'].values()}
    return holder, save


def _listed(dev, now: int) -> int:
    """The number on the device's list, unless it is one that no key can have got to."""
    try:
        g = S.Sites.carried_generation(dev.get_list()[1])
        return g if g <= now + REPLACE_STEP else now
    except (DeviceError, S.SitesError):
        return now


def following(book: Book, now: int) -> int:
    """The number of the next everyday key, for a computer that has this one.  One that never learned how far the lost
    computer had got goes past all it is likely to have had, as far as a place lets it."""
    return max(now, book.generation, REPLACE_STEP - 1 if book.unsure else 0) + 1


def move(dev, home: str, store, generation: int = None, branches=None, unsure: bool = False):
    """Get the next everyday key from the device, or the one of `generation`, and use it here from now on.  Everything old
    is kept as long as something needs it.  `branches`: that key, when the device has given it already.  `unsure`: nothing
    told its number (Book)."""
    book, record = Book(home), get_everyday(store, IDENTITY)
    seeds, old = dev.seed_marks()
    now = record['generation'] if record else -1
    if generation is None:
        # past the one on the device's list too: another computer may have given that number to a key this one never heard of
        generation = max(following(book, now), _listed(dev, now) + 1) if record else book.generation
        # another computer may have got the next one from the old seeds, and been stopped before the device could note that
        generation += bool(record) and compare(book, seeds, old) == NEW
    if not now < generation <= GENERATION_MAX:
        raise SetupError(f'This computer has number {now + 1} already.')
    if not isinstance(dev, hot.Seed):
        hot.refuse_twin(home, store, seeds, old)
    branches = branches or dev.get_everyday_branches(generation, IDENTITY)
    seeds = seeds[:len(branches)]       # fewer, if that key is from before some were added.  The next one is due then
    with STATE, S.locked(home):
        raw = S.read(home)
        head = S.Sites.head(raw) if raw else None
        have = head and (branches if head['generation'] == generation else earlier(store, head['generation']))
        if head and not have:
            raise SetupError('Open the passwords page first: the list there needs an earlier key.')
        sites = S.fitted(have, lambda b: S.Sites.open(raw, b, IDENTITY, head['generation']))[1] if head else None
        last = now
        if record:
            if book.moving and book.moving[1] == seeds:     # it was stopped half way, and the key here is from these already
                last = book.moving[0]
            book.moving = last, seeds
            book.save()
            put_everyday(store, f'{IDENTITY}-{now}', record, 'earlier')
            holder, save = _holder(dev, home, store)
            holder.move_to(generation, branches)
            save()
        else:
            put_everyday(store, IDENTITY, everyday_record(IDENTITY, generation, branches))
        if sites:
            sites.seed_replaced(last + 1, [n for n, mark in enumerate(book.seeds, 1) if seeds[n - 1:n] != [mark]])
            S.write(os.path.join(home, S.NAME), sites.seal(branches, IDENTITY, generation))
        book.generation, book.seeds, book.unsure, book.moving = generation, seeds, unsure, None
        book.save()


def password_key(dev, site: str, how: dict, gone: list) -> bytes:
    """What the device makes a password from.  `gone`: the slots whose seed was replaced since (Sites.gone).  It uses every old
    seed it has, so they have to be those, or the password would be another one."""
    if how['old'] and gone and [n for n in sorted(dev.seed_marks()[1]) if n <= how['seeds']] != gone:
        raise SetupError('This password was made from seeds that the device no longer has together. Use the site\'s own way to '
                         'reset it.')
    return dev.get_password_key(site, how['number'], IDENTITY, how['old'], how['seeds'])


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
    generation = max(get_everyday(store, IDENTITY)['generation'], Book(home).generation) + 1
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
    if body['everyday'] != xonly_pubkey(holder.everyday_seckey(context, body['generation'])).hex():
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
                return body if (a['generation'], a['everyday']) == (body['generation'], body['everyday']) else None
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
    """How many passwords still come from a key that was replaced, or -1 if the list cannot be opened now."""
    raw, record = S.read(home), get_everyday(store, IDENTITY)
    if raw is None or not record:
        return 0
    try:
        generation = S.Sites.head(raw)['generation']
        branches = earlier(store, generation)
        if not branches:
            return -1
        sites = S.fitted(branches, lambda b: S.Sites.open(raw, b, IDENTITY, generation))[1]
        return len(sites.due(record['generation']))
    except S.SitesError:
        return -1


def prune(store, sites: S.Sites):
    """Forget the earlier everyday keys that no password in the list needs."""
    needed = {h['generation'] for e in sites.shown() for h in (e['now'], e['before']) if h and h['kind'] == S.EVERYDAY}
    for name in store.names('earlier'):
        identity, generation = (int(x) for x in name.split('-'))
        if identity == IDENTITY and generation not in needed:
            store.delete('earlier', name)
