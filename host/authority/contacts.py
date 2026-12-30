"""The keys that a contact has of you, and the rows that replace them (docs/PROTOCOL.md section 15).

A contact gets two things for each app on the first day: the curve owner key for the name you have there, and a hash that hides
the hash-based owner key of the whole wallet.  Nothing public leads to such a key, so there can't be one for each contact that
an app makes by itself.  The blind keeps two contacts from finding out that they know the same person.

    hash_owner   public half of the hash-based key of m/P'/w'/7'
    blind        TH("authority/v0/owner-hash-blind", chain code of the watch-only key || name)
    owner_hash   TH("authority/v0/owner-hash", blind || hash_owner)

A row tells one contact of a new everyday key.  The curve signature is over `change`, for that contact alone.  The hash-based
one is over the top of a tree that all rows of a wallet are in, so one signature is enough for all of them:

    leaf    TH("authority/v0/rows-leaf", change)
    node    TH("authority/v0/rows-node", smaller child || larger child)
    signed  TH("authority/v0/rows", be32(wallet) || top)

    row 2   2 || generation || everyday key (64) || height (1) || way up || seeds (1) || for each seed:
            hash_owner (32) || blind (32) || curve signature (64) || hash-based signature (17,088)

A row 3 moves you to other seeds.  What its signatures are over in place of `change` is the hash of the sentence that a site gets
too (`move_statement`), with a list of owners for each of its key sets.  At least the threshold of the old seeds sign, and all of
the new ones:

    list    TH("authority/v0/owner-list", threshold (1) || n (1) || n times: curve owner key (32) || owner_hash (32))
    row 3   3 || sequence || generation || everyday key (64) || threshold || n || n times (64)
            || for the old seeds and then for the new ones: height || way up || seeds || for each seed as in a row 2

A row that is too long for one record is sent as several, each with some of the signers and one of the old ones at least.  So a
contact notes nothing that wasn't signed by one of your seeds, and what they note is a few bytes for each (`split`, `Kept`).
"""

import os
import typing

from . import hashsig
from . import keys as K
from . import protocol as P
from .message import message_hash
from .secp import is_xonly_pubkey, schnorr_sign, schnorr_verify, tagged_hash

NAMES = {67726584: 'chat/', 806589: 'pay/', 70737669: 'file/'}      # what the names in each wallet begin with
HASH_OWNER = 7                                                      # beside the owner, everyday and other branches
HEIGHT_MAX, ROWS_MAX = 8, 1 << 8
SIGNER = 32 + 32 + 64 + hashsig.SIG_LEN
BOTH, MOVED = 2, 3                                                  # the first byte: a replacement or a move


class RowError(ValueError):
    pass


class Newer(RowError):
    """A kind of row that this version doesn't know.  Nothing of it was read."""


def hash_owner_key(seed: bytes, wallet: int) -> hashsig.Key:
    return hashsig.Key(K.derive(seed, [K.PURPOSE | K.HARDENED, wallet | K.HARDENED, HASH_OWNER | K.HARDENED])[0].to_bytes(32, 'big'))


def blind(chain_code: bytes, context: str) -> bytes:
    return tagged_hash('authority/v0/owner-hash-blind', chain_code + context.encode('ascii'))


def owner_hash(blinded: bytes, hash_owner: bytes) -> bytes:
    return tagged_hash('authority/v0/owner-hash', blinded + hash_owner)


def entry(seeds, wallet: int, context: str) -> list:
    """What the contact by this name gets on the first day: (curve owner key, owner_hash) of each seed."""
    return [(K.owner_pubkey(s, wallet, context),
             owner_hash(blind(K.watchonly_key(s, wallet)[0], context), hash_owner_key(s, wallet).public)) for s in seeds]


def leaf(change: bytes) -> bytes:
    return tagged_hash('authority/v0/rows-leaf', change)


def node(a: bytes, b: bytes) -> bytes:
    return tagged_hash('authority/v0/rows-node', min(a, b) + max(a, b))


def signed(wallet: int, top: bytes) -> bytes:
    return tagged_hash('authority/v0/rows', wallet.to_bytes(4, 'big') + top)


def tree(changes) -> tuple:
    """(the top, the way up of each) for the hashes that the rows of one wallet change something with.  Neighbors are joined,
    level by level, and one that is left over goes up as it is."""
    if not 1 <= len(changes) <= ROWS_MAX:
        raise RowError(f'1 to {ROWS_MAX} rows')
    level, ways, under = [leaf(c) for c in changes], [[] for _ in changes], [[i] for i in range(len(changes))]
    while len(level) > 1:
        for i in range(0, len(level) - 1, 2):
            for side, other in (i, i + 1), (i + 1, i):
                for n in under[side]:
                    ways[n].append(level[other])
        level = [node(*level[i:i + 2]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
        under = [sum(under[i:i + 2], []) for i in range(0, len(under), 2)]
    return level[0], ways


def owner_list(threshold: int, owners) -> bytes:
    """One hash for what a contact has of you: how many of the seeds sign, and (curve owner key, owner_hash) of each"""
    return tagged_hash('authority/v0/owner-list', bytes([threshold, len(owners)]) + b''.join(a + b for a, b in owners))


def move_hash(context: str, old, new, everyday: bytes, generation: int, sequence: int) -> bytes:
    """What both sides of a move sign.  `old` and `new`: (threshold, owners)"""
    return message_hash(context, P.move_statement(owner_list(*old), owner_list(*new), everyday, generation, sequence))


def _number(n: int) -> bytes:
    out = b''
    while n >= 0x80:
        out, n = out + bytes([n & 0x7f | 0x80]), n >> 7
    return out + bytes([n])


def _signed(way, signers) -> bytes:
    return bytes([len(way)]) + b''.join(way) + bytes([len(signers)]) + b''.join(b''.join(s) for s in signers)


def write(generation: int, everyday: bytes, way, signers) -> bytes:
    """`signers`: (hash_owner, blind, curve signature, hash-based signature) of each, in any order"""
    return bytes([BOTH]) + _number(generation) + everyday + _signed(way, signers)


def write_move(sequence: int, generation: int, everyday: bytes, new, by_old, by_new) -> bytes:
    """`new`: (threshold, owners); `by_old` and `by_new`: (way, signers) as in `write`"""
    row = bytes([MOVED]) + _number(sequence) + _number(generation) + everyday + bytes([new[0], len(new[1])])
    return row + b''.join(a + b for a, b in new[1]) + _signed(*by_old) + _signed(*by_new)


class _Reader:
    def __init__(self, raw: bytes):
        self.raw, self.at = raw, 0

    def take(self, n: int) -> bytes:
        if len(self.raw) - self.at < n:
            raise RowError('the row ends too early')
        self.at += n
        return self.raw[self.at - n:self.at]

    def byte(self) -> int:
        return self.take(1)[0]

    def number(self) -> int:
        """Three bytes hold more than any generation or sequence, and each number has one way to write it."""
        n = 0
        for shift in 0, 7, 14:
            b = self.byte()
            n |= (b & 0x7f) << shift
            if b < 0x80:
                if shift and not b:
                    break
                return n
        raise RowError('bad number')

    def signers(self, who, change: bytes) -> dict:
        """place in the list of `who` -> what `_Row.verify` needs, for one side of a row with its way up.  Nothing is checked yet."""
        height = self.byte()
        if height > HEIGHT_MAX:
            raise RowError('bad way up')
        top, out = leaf(change), {}
        for _ in range(height):
            top = node(top, self.take(32))
        hidden = [h for _, h in who.owners]
        for _ in range(self.byte()):
            public, blinded, curve, other = self.take(32), self.take(32), self.take(64), self.take(hashsig.SIG_LEN)
            try:
                place = hidden.index(owner_hash(blinded, public))
            except ValueError:
                raise RowError('signed by a key that is not in the list') from None
            if place in out:
                raise RowError('signed by one key twice')
            out[place] = who.owners[place][0], curve, public, signed(who.wallet, top), other
        return out


class Contact(typing.NamedTuple):
    """What somebody has kept of you, from the first day on.  Nothing of this is ever taken from a row before that row counts."""
    wallet: int
    context: str
    threshold: int
    owners: list            # (curve owner key, owner_hash) of each seed
    generation: int = 0
    sequence: int = 0
    everyday: bytes = b''   # your everyday key with that generation


def above(a: tuple, b: tuple) -> bool:
    """Which of two changes counts, each (generation or sequence, hash that is signed): the higher number, and with the same number
    the smaller hash.  So it doesn't matter which of them came first."""
    return a[0] > b[0] or a[0] == b[0] and a[1] < b[1]


def _header(r: _Reader, have: Contact):
    """(what the contact would have after this row, what is signed)"""
    if not NAMES.get(have.wallet) or not have.context.startswith(NAMES[have.wallet]) or not 1 <= have.threshold <= len(have.owners):
        raise RowError('no such contact')
    kind = r.byte()
    if kind not in (BOTH, MOVED):
        raise Newer('this row needs a newer version')
    sequence = r.number() if kind == MOVED else have.sequence
    generation, everyday = r.number(), r.take(K.EVERYDAY_LEN)
    if not 1 <= generation <= P.GENERATION_MAX or not is_xonly_pubkey(everyday[:32]):
        raise RowError('bad everyday key')
    if kind == BOTH:
        change = K.replace_hash(have.context, generation, everyday)
        if not above((generation, change), _now(have)):
            raise RowError('the generation has to be higher')
        return have._replace(generation=generation, everyday=everyday), change
    if not have.sequence < sequence <= P.DEVICE_SEQUENCE_MAX:
        raise RowError('the sequence has to be higher')
    threshold, n = r.byte(), r.byte()
    if not 1 <= threshold <= n <= P.SLOTS_MAX:
        raise RowError('bad list of owners')
    owners = [(r.take(32), r.take(32)) for _ in range(n)]
    if not all(is_xonly_pubkey(a) for a, _ in owners) or any(len(set(x)) < n for x in zip(*owners)):
        raise RowError('bad list of owners')
    old, new = (have.threshold, have.owners), (threshold, owners)
    if owner_list(*old) == owner_list(*new):
        raise RowError('these are the keys that the contact has')
    return (have._replace(threshold=threshold, owners=owners, generation=generation, sequence=sequence, everyday=everyday),
            move_hash(have.context, old, new, everyday, generation, sequence))


def _now(have: Contact) -> tuple:
    return have.generation, K.replace_hash(have.context, have.generation, have.everyday) if have.everyday else b''


class _Row:
    """A row, or one with some of its signers.  Reading it takes a few hashes, and checking the signatures some thousands for each."""

    def __init__(self, raw: bytes, have: Contact):
        r = _Reader(raw)
        self.new, self.change = _header(r, have)
        self.kind, self.threshold = raw[0], have.threshold
        self.at = self.new.sequence if self.kind == MOVED else self.new.generation, self.change
        self.by_old = r.signers(have, self.change)
        self.by_new = r.signers(self.new, self.change) if self.kind == MOVED else {}
        if r.at != len(raw):
            raise RowError('there is something behind the row')
        if not self.by_old:
            raise RowError('none of the seeds that the contact knows has signed')

    def enough(self, old=(), new=()) -> bool:
        """With the seeds at these places too, whose signatures were checked before"""
        return len({*self.by_old, *old}) >= self.threshold and (self.kind == BOTH or len({*self.by_new, *new}) == len(self.new.owners))

    def verify(self):
        some = [*self.by_old.values(), *self.by_new.values()]
        if not all(schnorr_verify(self.change, key, curve) for key, curve, *_ in some) \
                or not all(hashsig.verify(public, message, other) for *_, public, message, other in some):
            raise RowError('a signature is wrong')


def check(row: bytes, have: Contact) -> Contact:
    """What the contact has of you from now on if enough of the seeds signed, and RowError in every other case.  After a move, whose
    row begins with MOVED, ask before you take it: see docs/PROTOCOL.md section 15."""
    r = _Row(row, have)
    if not r.enough():
        raise RowError('not enough signatures')
    r.verify()
    return r.new


class Mine(typing.NamedTuple):
    """What your app has of one of your wallets, for the generation that contacts are to get"""
    generation: int
    branches: list          # the everyday branch of each seed, or None if another app has them
    seeds: dict             # slot -> what Device.get_contacts_key gives
    last: dict = None       # an earlier curve signature, for the device: name, generation, key, slot, signature
    sequence: int = 0       # of a move


def tell(device, names: dict, mine: dict, slots=(1,), old=(), before=None):
    """New keys for many contacts with one approval on the device.  `names`: what follows the first part of a name -> the wallets
    that this person is in.  `mine`: wallet -> Mine.  `old`: signers that sign with their old seed, whose keys `seeds` then has.
    Yields (name, row) as they come, and a row that came out counts even if the rest never does.  The new keys come from the
    device.  They have to be the ones that you work out from the branches, or an app that has these must compare them later.

    To move them to the seeds of this device give `before`: ({name: (threshold, owners)} as they have it, the threshold from now on,
    {wallet: {slot: keys}} of the old seeds on the device that sign, and seeds whose words were typed in)."""
    wallets = [w for w in NAMES if any(w in some for some in names.values())]
    order = sorted(names, key=str.encode)
    which = [[n, sum(1 << i for i, w in enumerate(NAMES) if w in names[n])] for n in order]
    contexts = [(w, NAMES[w] + n) for w in wallets for n in order if w in names[n]]
    had, needed, gone, typed = before or ({}, 0, {}, ())
    if before:
        slots, old = tuple(range(1, len(mine[wallets[0]].seeds) + 1)), tuple(sorted({s for g in gone.values() for s in g}))
    signers = [(s, False) for s in slots] + [(s, True) for s in old] if before else [(s, False) for s in slots]

    def keys_of(wallet, slot, was=False):
        return (gone if was else {w: m.seeds for w, m in mine.items()})[wallet][slot]

    def own(wallet, context, slot, was=False):
        cc, pk, hash_owner = keys_of(wallet, slot, was)
        return K.owner_pubkey_from_watchonly(cc, pk, context), owner_hash(blind(cc, context), hash_owner)

    new, lists = {}, []
    if before:
        for w, c in contexts:
            new[c] = needed, [own(w, c, s) for s in slots]
            lists.append(owner_list(*had[c]))
            here = {own(w, c, *s) for s in signers} | {tuple(e) for s in typed for e in entry([s], w, c)}
            if len(here & {tuple(o) for o in had[c][1]}) < had[c][0]:
                raise RowError(f'too few of the old seeds are here to sign for {c}')
    everyday, changes, ways, tops = {}, [], [], []

    def rows(keys):
        for (w, c), key in zip(contexts, keys):
            m = mine[w]
            if m.branches and K.EverydayKey.of(m.branches, c).public != key:
                raise RowError('the device gave another everyday key')
            everyday[c] = key
            changes.append(move_hash(c, had[c], new[c], key, m.generation, m.sequence) if before
                           else K.replace_hash(c, m.generation, key))
        for w in wallets:
            top, some = tree([change for (wallet, _), change in zip(contexts, changes) if wallet == w])
            tops.append(signed(w, top))
            ways.extend(some)
        return ([(t, [keys_of(w, *s)[2] for s in signers]) for w, t in zip(wallets, tops)],
                [(change, [own(w, c, *s)[0] for s in signers]) for (w, c), change in zip(contexts, changes)])

    asked = [dict({'wallet': w, 'generation': mine[w].generation}, **({'last': mine[w].last} if mine[w].last else {}),
                  **({'sequence': mine[w].sequence} if before else {})) for w in wallets]
    got = device.replace_many(which, asked, len(contexts), rows, slots, old, lists if before else None)
    hashes = dict(zip(wallets, next(got)))
    also = {}
    for (w, c), change, way, curve in zip(contexts, changes, ways, got):
        made = [(keys_of(w, *s)[2], blind(keys_of(w, *s)[0], c), sig, h) for s, sig, h in zip(signers, curve, hashes[w])]
        if not before:
            yield c, write(mine[w].generation, everyday[c], way, made)
            continue
        for s in typed:
            if (w, s) not in also:
                key = hash_owner_key(s, w)
                also[w, s] = key.public, hashsig.sign(key, tops[wallets.index(w)], os.urandom(hashsig.N))
            made.append((also[w, s][0], blind(K.watchonly_key(s, w)[0], c), schnorr_sign(change, K.owner_seckey(s, w, c), os.urandom(32)),
                         also[w, s][1]))
        there = [h for _, h in had[c][1]]
        by_old = {owner_hash(b, public): (public, b, sig, h) for public, b, sig, h in made if owner_hash(b, public) in there}
        yield c, write_move(mine[w].sequence, mine[w].generation, everyday[c], new[c],
                            (way, list(by_old.values())[:had[c][0]]), (way, made[:len(slots)]))


def split(row: bytes, most: int = 2) -> list:
    """The same row as several with at most `most` signers each, for records that can't hold more.  They can be read in any order."""
    if most < 2:
        raise ValueError('a move has an old and a new signer in one row')
    r = _Reader(row)
    if r.byte() == MOVED:
        r.number()
    r.number()
    r.take(K.EVERYDAY_LEN)
    if row[0] == MOVED:
        r.byte()
        r.take(64 * r.byte())
    head, sides = row[:r.at], []
    for _ in range(row[0] - 1):
        way = [r.take(32) for _ in range(r.byte())]
        sides.append((way, [[r.take(SIGNER)] for _ in range(r.byte())]))
    (way, old), (new_way, new) = sides[0], sides[1] if row[0] == MOVED else ([], [])
    if len(old) + len(new) <= most:
        return [row]
    beside = [new[i:i + most - 1] for i in range(0, len(new), most - 1)]
    left = old[len(beside):]
    pairs = [([old[i % len(old)]], some) for i, some in enumerate(beside)] + [(left[i:i + most], []) for i in range(0, len(left), most)]
    return [head + _signed(way, a) + (_signed(new_way, b) if row[0] == MOVED else b'') for a, b in pairs]


class Marks(typing.NamedTuple):
    """What a contact notes of one person's rows that don't have enough signers yet.  No signature is in here and no key, because every
    row brings the whole change along."""
    signed: dict            # (kind, entry in the list) -> (number, change): the one that counts of those this seed signed
    added: dict             # change -> places of the new seeds that signed it too, for a change that is in `signed`
    waits: tuple = None     # (sequence, change) of a move with enough signatures, until the person says yes or no
    no: bytes = None        # the change that they said no to last


class Kept:
    """The marks of all contacts.  For each seed and kind of row there is one, so whoever has one of the seeds can write over that one
    and no other.  Everybody else can only repeat what your seeds signed."""

    def __init__(self, marks: dict = None):
        self.marks = {} if marks is None else marks                 # contact -> Marks

    def take(self, who, row: bytes, have: Contact):
        """What `check` gives, once enough of the seeds have signed the same change, and None before that.  RowError if nothing of
        this row counts.  A row that says nothing new costs no check of a signature.  `who`: the contact, by any name that stays"""
        r = _Row(row, have)
        m = self.marks.get(who) or Marks({}, {})
        if r.kind == MOVED:
            if r.change == m.no:
                raise RowError('the answer to this move was no')
            if m.waits == r.at:
                return r.new
            if m.waits and above(m.waits, r.at):
                raise RowError('a newer move waits for an answer')
        old = {i for i, o in enumerate(have.owners) if m.signed.get((r.kind, o)) == r.at}
        new = m.added.get(r.change, set())
        enough = r.enough(old, new)
        if not (r.by_old.keys() <= old and r.by_new.keys() <= new):
            places = [i for i in r.by_old if (r.kind, have.owners[i]) not in m.signed or above(r.at, m.signed[r.kind, have.owners[i]])]
            if not (enough or places or old and r.by_new.keys() - new):
                raise RowError('this seed has signed something newer')
            r.verify()
            signed = {**m.signed, **{(r.kind, have.owners[i]): r.at for i in places}}
            m = m._replace(signed=signed, added=_still({**m.added, r.change: {*new, *r.by_new}}, signed))
        if enough and r.kind == MOVED:
            m = m._replace(waits=r.at)
        self.marks[who] = m
        return r.new if enough else None

    def after(self, who, had: Contact, has: Contact):
        """The contact has something new of you: what can't count any more goes."""
        m = self.marks.pop(who, None)
        if not m:
            return
        moved = owner_list(had.threshold, had.owners) != owner_list(has.threshold, has.owners)
        signed = {(kind, o): at for (kind, o), at in m.signed.items()
                  if (above(at, _now(has)) if kind == BOTH else not moved) and o in has.owners}
        m = Marks(signed, _still(m.added, signed)) if moved else m._replace(signed=signed)
        if any(m):
            self.marks[who] = m

    def said_no(self, who):
        """The person doesn't take the move that waits.  It isn't asked again, and another one can come, with a lower number too."""
        m = self.marks[who]
        signed = {k: at for k, at in m.signed.items() if at != m.waits}
        self.marks[who] = Marks(signed, _still(m.added, signed), None, m.waits[1])


def _still(added: dict, signed: dict) -> dict:
    changes = {change for _, change in signed.values()}
    return {change: some for change, some in added.items() if some and change in changes}
