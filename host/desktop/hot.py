"""A seed on this computer, for somebody who has no device yet, without the window (docs/DESIGN.md).

Whoever breaks into the computer can take it, so the app says so before it makes one and for as long as it is here.  It is
kept with the other secrets, sealed with a password that is asked for whenever the owner signs, as a device asks for its
PIN.  Everyday sign-ins and passwords need only the everyday key, as ever.

It goes to a device by moving every account to keys the device made (replace.py, telling.py).  From the moment the device's
key is taken, the seed here signs those moves and nothing else, and it can be erased once every account has moved."""

import base64
import hashlib
import json
import os
import re
import secrets
import unicodedata

from authority import aead, cli, locks, p256
from authority import keys as K
from authority import passkeys as PK
from authority import sites as S
from authority.device import DeviceError
from authority.protocol import NO_CONTACT

from .computers import Book
from .setup import SetupError

IDENTITY = 0
NAME = str(IDENTITY)
KIND = 'allodial-key seed 1'
MARK = 'allodial-key.mark'      # the device's own (main/process/authority_rpc.c)
WORDS = 24
ROUNDS = 1_200_000              # somewhat over half a second on a laptop
ROUNDS_MAX = 100 * ROUNDS
PASSWORD_MIN = 12
BAD_PARAMETERS = -32602         # as a device refuses
MOVING = 'moving.json'          # {'places': {context: the curve key that the seed here has there}, 'behind': [context]}


class Seed:
    """The opened seed, in the place of a device: what replace.py and telling.py ask one for.  What an owner signs is
    signed by SoftwareHolder (replace._holder)."""

    def __init__(self, seed: bytes):
        self.seed = seed

    def seed_marks(self):
        return [mark_of(self.seed)], {}

    def key_set_info(self):
        return 1, 1, [], []

    def get_everyday_branches(self, generation: int, wallet: int = IDENTITY) -> list:
        return [K.everyday_branch(self.seed, wallet, generation)]

    def get_lock_key(self, name: str, file: bytes, label: str, wallet: int = IDENTITY, old: bool = False, seeds: int = None) -> bytes:
        """`old` makes no difference: there is only this one."""
        if seeds not in (None, 1):
            raise DeviceError(BAD_PARAMETERS, 'Invalid seeds')
        return locks.file_key([self.seed], wallet, name, file, label)

    # -- passkeys, the same ones that a device with this seed makes (docs/PASSKEYS.md)

    def new_passkey(self, site: str, exclude=(), wallet: int = IDENTITY) -> tuple:
        """(id, public key), or (id, None) if one of `exclude` is of this seed."""
        b = PK.secret([self.seed], wallet, site)
        for i in exclude:
            if _ours(b, i):
                return i, None
        while True:
            passkey_id = PK.id_of(b, os.urandom(PK.SALT))
            try:
                return passkey_id, p256.public(PK.key_of(b, passkey_id))
            except ValueError:
                pass            # one salt in four thousand million gives no key

    def use_passkey(self, site: str, ids, client_hash: bytes, wallet: int = IDENTITY) -> tuple:
        """(the id that was used, the authenticator data, the signature)"""
        b = PK.secret([self.seed], wallet, site)
        mine = next((i for i in ids if _ours(b, i)), None)
        if mine is None or len(client_hash) != 32:
            raise DeviceError(BAD_PARAMETERS, 'No passkey of this seed')
        data = PK.use_data(site)
        return mine, data, p256.sign(PK.key_of(b, mine), data + client_hash)

    def get_list(self, unless=None):
        raise DeviceError(S.UNKNOWN_METHOD, 'no list is carried here')

    def owns(self, context: str, record: dict) -> bool:
        """Whether an account answers to this seed, by what is known of it here."""
        return [k['curve'] for k in record['keys']] == [K.owner_pubkey(self.seed, IDENTITY, context).hex()]


def _ours(b: bytes, passkey_id: bytes) -> bool:
    return len(passkey_id) == PK.ID and PK.id_of(b, passkey_id[:PK.SALT]) == passkey_id


def mark_of(seed: bytes) -> str:
    return K.owner_pubkey(seed, IDENTITY, MARK)[:8].hex()


# -- the words -----------------------------------------------------------------------

def new_words() -> list:
    """From the operating system's random source."""
    return K.new_mnemonic(WORDS).split()


def typed_words(text: str) -> list:
    """The words somebody typed, or SetupError that says what is wrong with them."""
    words = [w for w in re.split(r'[\s,.\d]+', unicodedata.normalize('NFKD', text).lower()) if w]
    unknown = [i for i, w in enumerate(words, 1) if w not in K.wordlist()]
    if unknown:
        raise SetupError(f'Word {unknown[0]} is not one of the words that seeds are written with.')
    if len(words) not in (12, 15, 18, 21, 24):
        raise SetupError(f'Those are {len(words)} words. A seed has 12 or 24.')
    if not K.mnemonic_valid(' '.join(words)):
        raise SetupError('These words do not belong together. One of them is wrong, or two have changed places.')
    return words


# -- keeping it ----------------------------------------------------------------------

def _key(password: str, salt: bytes, rounds: int) -> bytes:
    return hashlib.pbkdf2_hmac('sha512', unicodedata.normalize('NFKD', password).encode(), salt, rounds, 32)


def _aad(d: dict) -> bytes:
    return '|'.join(str(d[k]) for k in ('kind', 'mark', 'salt', 'rounds', 'nonce')).encode()


def seal(seed: bytes, password: str) -> bytes:
    d = {'kind': KIND, 'mark': mark_of(seed), 'salt': os.urandom(16).hex(), 'rounds': ROUNDS, 'nonce': os.urandom(12).hex()}
    ct = aead.encrypt(_key(password, bytes.fromhex(d['salt']), ROUNDS), bytes.fromhex(d['nonce']), _aad(d), seed)
    return json.dumps(dict(d, sealed=base64.b64encode(ct).decode())).encode()


def _head(raw: bytes) -> dict:
    try:
        d = json.loads(raw)
        if set(d) != {'kind', 'mark', 'salt', 'rounds', 'nonce', 'sealed'} or d['kind'] != KIND \
                or not re.fullmatch('[0-9a-f]{16}', d['mark']) or type(d['rounds']) is not int \
                or not ROUNDS // 100 <= d['rounds'] <= ROUNDS_MAX or len(bytes.fromhex(d['salt'])) != 16 \
                or len(bytes.fromhex(d['nonce'])) != 12:
            raise ValueError('head')
        base64.b64decode(d['sealed'], validate=True)
        return d
    except (ValueError, KeyError, TypeError, RecursionError):
        raise SetupError('The seed kept on this computer is damaged. Its words bring it back.') from None


def unseal(raw: bytes, password: str) -> bytes:
    d = _head(raw)
    try:
        return aead.decrypt(_key(password, bytes.fromhex(d['salt']), d['rounds']), bytes.fromhex(d['nonce']), _aad(d),
                            base64.b64decode(d['sealed']))
    except aead.BadTag:
        raise SetupError('That is not the password.') from None


def strong(password: str) -> str:
    """The password, if it is long enough to be one."""
    if len(password) < PASSWORD_MIN:
        raise SetupError(f'Take at least {PASSWORD_MIN} characters. A few words that nobody would guess are good.')
    if len(set(password)) < 5:
        raise SetupError('That one is too easy to guess.')
    return password


def keep(home: str, store, words: list, password: str) -> Seed:
    """Seal the seed and keep it.  Never in the place of another one, nor beside a device's key.  The words of the one
    that is here give it a new password."""
    seed = K.bip39_seed(' '.join(words))
    strong(password)
    with S.locked(home):
        again = check_free(home, store, seed)
        if not again:
            if os.path.exists(os.path.join(home, MOVING)):
                os.unlink(os.path.join(home, MOVING))       # of a seed that has been erased
            book = Book(home)       # in this order, so that wherever this stops the same words can be given again
            book.seeds = []
            book.save()
        store.put('seed', NAME, seal(seed, password))
        if not again:
            book.seeds = [mark_of(seed)]
            book.save()
    return open_it(store, password)


def check_free(home: str, store, seed: bytes = None) -> bool:
    """SetupError if a seed may not be kept here: there is another one or a device's key, or a device that this computer
    knows has this very seed.  True if it is the one that is here."""
    raw, seeds = store.get('seed', NAME), Book(home).seeds
    if raw is not None:
        try:
            mine = seed and mark_of(seed) == _head(raw)['mark']
        except SetupError:
            mine = seed and _fits(home, seed, seeds)
        if mine:
            return True
        raise SetupError('This computer has a seed already.' if not seed else 'These are not the words of the seed on this '
                         'computer.')
    if store.get('everyday', NAME) is not None:
        raise SetupError('This computer has the everyday key of a device already. Go on with that device.')
    if seed and mark_of(seed) in seeds:
        raise SetupError('These words are on the device that this computer knows. Go on with that device.')
    return False


def _fits(home: str, seed: bytes, seeds: list) -> bool:
    """Whether this is the seed whose record was damaged, by what else is here of it."""
    curves = {c: r['keys'][0]['curve'] for c, r in _known(home).items()}
    try:
        curves |= cli.Home(home).load_optional(MOVING)['places']
    except (ValueError, KeyError, TypeError):
        pass
    if not curves:
        return mark_of(seed) in seeds or not seeds
    return any(k == K.owner_pubkey(seed, IDENTITY, c).hex() for c, k in curves.items())


def open_it(store, password: str) -> Seed:
    raw = store.get('seed', NAME)
    if raw is None:
        raise SetupError('There is no seed on this computer.')
    return Seed(unseal(raw, password))


# -- where it stands -------------------------------------------------------------------

NONE, HERE, BEGUN, LEAVING, DAMAGED = 'none', 'here', 'begun', 'leaving', 'damaged'


def state(home: str, store) -> tuple:
    """(how it stands with the seed on this computer, its mark).  HERE: it is the owner's.  BEGUN: a device's key was
    asked for, and perhaps not all of it was written down.  LEAVING: the device's key is in use, and accounts move to it."""
    raw = store.get('seed', NAME)
    if raw is None:
        return NONE, ''
    try:
        mark = _head(raw)['mark']
    except SetupError:
        return DAMAGED, ''
    seeds = Book(home).seeds        # none, if that file was damaged
    if seeds not in ([], [mark]):
        return LEAVING, mark
    return (BEGUN if os.path.exists(os.path.join(home, MOVING)) else HERE), mark


def refuse_twin(home: str, store, seeds: list, old: dict):
    """A device with the very seed that is on this computer: its words have been here, so nothing would be won."""
    mark = state(home, store)[1]
    if mark and mark in [*seeds, *old.values()]:
        raise SetupError('This device has the same seed as this computer. Set it up again with new words, made on the device.')


def begin(home: str):
    """Written before the device's key is taken: from now on nothing new is signed with the seed here."""
    if not os.path.exists(os.path.join(home, MOVING)):
        cli.Home(home).save(MOVING, {'places': {c: r['keys'][0]['curve'] for c, r in _known(home).items()}, 'behind': []})


def _known(home: str) -> dict:
    return cli.Home(home).load_optional(f'protocol-{IDENTITY}.json').get('recognizers', {})


def _moving(home: str) -> tuple:
    """(places, behind) of MOVING.  ValueError if it is not as it was written."""
    d = cli.Home(home).load_optional(MOVING)
    places, behind = d.get('places'), d.get('behind')
    if not isinstance(places, dict) or not isinstance(behind, list) or not all(isinstance(c, str) for c in behind):
        raise ValueError('places')
    return places, behind


def left(home: str) -> tuple:
    """([the places whose accounts still answer to the seed on this computer], [those of them the person gave up]), once a
    move has begun."""
    known = _known(home)
    try:
        places, behind = _moving(home)
        # one that is written down no more, or not yet, does not count as moved
        still = [c for c in sorted({*known, *places})
                 if c not in known or any(k['curve'] == places.get(c) for k in known[c]['keys'])]
        return [c for c in still if c not in behind], [c for c in still if c in behind]
    except (ValueError, KeyError, TypeError, AttributeError):
        return sorted(known), []        # not written down any more: then none counts as moved


def leave_behind(home: str, context: str):
    """A place that is no longer there, or never made the account: it no longer holds up erasing the seed."""
    with S.locked(home):
        if context in left(home)[0]:
            try:
                places, behind = _moving(home)
            except ValueError:      # damaged: from here on again, and none counts as moved
                places, behind = {c: r['keys'][0]['curve'] for c, r in _known(home).items()}, []
            cli.Home(home).save(MOVING, {'places': places, 'behind': sorted({*behind, context})})


def passkeys_left(home: str, store):
    """The passkeys in the list that only the seed on this computer can use, or None if the list cannot be opened now.  At
    its site each has to be replaced by one that the device makes, or it is taken out of the list and given up."""
    from . import replace
    mark = state(home, store)[1]
    try:
        raw = S.read(home)
        sites = S.Sites() if raw is None else replace.open_list(store, raw)
    except (S.SitesError, OSError):
        return None
    return None if sites is None or not mark else [e for e in sites.shown_passkeys() if of_seed(e, mark)]


def of_seed(passkey: dict, mark: str) -> bool:
    return passkey['of'] == S.seeds_id([mark])


def may_erase(home: str, store) -> bool:
    return state(home, store)[0] == LEAVING and os.path.exists(os.path.join(home, MOVING)) and not left(home)[0] \
        and passkeys_left(home, store) == []


def erase(home: str, store):
    """The seed, once no account needs it.  What was left behind stays written down."""
    with S.locked(home):
        if store.get('seed', NAME) is None:
            return
        if not may_erase(home, store):
            raise SetupError('Some places still need the seed on this computer, or a passkey does. Nothing was erased.')
        store.delete('seed', NAME)
        if store.get('seed', NAME) is not None:
            raise SetupError('The seed could not be erased.')


# -- what is approved: the lines a device would show (authority/screen.py), without the numbers that need the seed --------

def shows_request(request: dict, generation: int) -> list:
    """What a site asks for (authority/app.py)."""
    site = request['context']
    if request['action'] == 'lock':
        return [('Give the key of a file to', site), ('File', request['label'])]
    if request['action'] == 'key':
        return [('Give an encryption key to', site), *(('Generation', f'#{g}') for g in dict.fromkeys([generation, *request['earlier']]))]
    if request['action'] == 'signup':
        return [('Create an account at', site), ('Everyday key', f'generation #{generation}'),
                ('Challenge', request['challenge'])]
    gone = request['address'] == NO_CONTACT
    return [('Remove contact address at' if gone else 'Set contact address at', site),
            *([] if gone else [('Address', request['address'])]), ('Sequence', f'#{request["sequence"]}')]


def shows_passkey(making: bool, site: str, login: str = '') -> list:
    """`login` was written by the page."""
    login = ' '.join(''.join(c if c.isprintable() else ' ' for c in login).split())
    return [('Make a passkey for' if making else 'Sign in with your passkey at', site),
            *([('Account name from the page' if making else 'Account', login[:60] + '\u2026' * (len(login) > 60))] if login else [])]


def shows_text(context: str, message: str) -> list:
    return [('Sign for', context), ('Message', message)]


def shows_everyday(generation: int) -> list:
    return [('Give this computer', 'the everyday key'), ('Generation', f'#{generation}')]


def shows_phone(generation: int) -> list:
    return [('Give a phone', 'the everyday key'), ('Generation', f'#{generation}')]


def shows_places(contexts: list, generation: int, moving: bool = False) -> list:
    return [*(('Move to the device\'s keys' if moving else 'Replace for', c) for c in contexts),
            ('New everyday key', f'generation #{generation}')]


def some_places(n: int = 4) -> list:
    """Which of the words to ask for again."""
    return sorted(secrets.SystemRandom().sample(range(WORDS), n))
