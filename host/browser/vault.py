"""The list of sites and their passwords, without a window.  The everyday key is read anew for each thing done, and what
this computer cannot make is asked of the device, as the app's own page does it (desktop/sites_page.py)."""

import contextlib
import hashlib
import os
import urllib.parse

from authority import app as A
from authority import p256
from authority import passkeys as PK
from authority import passwords as W
from authority import sites as S
from authority.device import USER_CANCELLED, Device, DeviceBusy, DeviceError
from authority.holder import DeviceUnavailable
from authority.holder_store import HolderFileError, NotOurDevice
from authority.protocol import ProtocolError
from authority.secret_store import SecretStoreError, StoreHolder, make_store
from desktop import asking, carry, copies, hot, replace, setup, signing

from . import address

IDENTITY = 0
HW_LOCKED = -32002


class Vault:
    """`say` hears what the person has to do on the device: 'unlock', then 'password', 'site', 'make',
    'use', 'earlier' or 'seed', when a window of the app asks for the password of the seed on this computer."""

    def __init__(self, home: str, store: str, say=lambda phase: None, ports=setup.ports, open_device=Device.serial,
                 ask_seed=asking.ask):
        self._home, self._store_kind, self._say, self._ports, self._open = home, store, say, ports, open_device
        self._ask_seed = ask_seed

    def accounts(self, name: str) -> list:
        """The entries for this host, and no word of any other."""
        found = address.closest(self._list()[0].shown(), name)
        return [dict(e, signs_in=S.signs_in(e, found)) for e in found]

    def add(self, name: str, login: str, device_only: bool) -> dict:
        try:
            site = W.site_name(name)
        except ValueError:
            raise S.SitesError('This address is too long for the list.') from None
        self._list()        # if this needs the device, then before the app has to wait for the lock
        with S.locked(self._home):
            sites, now = self._list()
            entry = sites.add(site, now, login, S.DEVICE if device_only else S.EVERYDAY)
            raw = self._save(sites, now)
        self._copy(sites, raw, now)
        return entry

    def _save(self, sites, now) -> bytes:
        raw = sites.seal(now.branches, IDENTITY, now.generation)
        S.write(os.path.join(self._home, S.NAME), raw)
        return raw

    def _copy(self, sites, raw: bytes, now):
        """The copy that the person has the app keep in a folder.  If it cannot be made now, the app does it later."""
        with contextlib.suppress(OSError):
            store = self._store()
            copies.keep(self._home, sites, raw, copies.Box(now, lambda g: replace.keys(store, g)))

    def password(self, name: str, entry_id: str, which: str) -> str:
        """The password of an entry, `now` or `before`, if the entry is one of this host's."""
        sites = self._list()[0]
        entry = next((e for e in address.closest(sites.shown(), name) if e['id'] == entry_id), None)
        how = entry and entry[which]
        if not how:
            raise S.SitesError('The list has changed. Open this again.')
        if how['kind'] == S.DEVICE:
            key = self._ask('password', lambda dev: replace.password_key(dev, entry['site'], how))
        else:
            store = self._store()
            branches = replace.key_of(store, how) or self._ask('earlier', lambda dev: replace.key_from_device(dev, store, how))
            key = W.everyday_key(branches, entry['site'], how['number'])
        return W.write(key, how['style'])

    def sign(self, origin: str, link: str) -> tuple:
        """(address, body): the signed answer to a link in the page at this address, and where it goes.  The link is the
        page's own word, so it may ask only for the site the browser says it is."""
        try:
            u = urllib.parse.urlsplit(link)
            if (u.scheme, u.hostname in address.HERE, u.path) != ('http', True, '/authorize'):
                raise ProtocolError('it is not a link to the app')
            request = A.request_of(u.query)
        except ValueError as e:
            raise setup.SetupError(f'The site asks for this in a way that is not understood: {e}.') from None
        if A.origin_of(request['return']) != origin:
            raise setup.SetupError(f'This page asks for {request["context"]}, which is another site. Nothing was signed.')
        try:
            return request['return'], signing.sign(self._home, self._store(), request)
        except DeviceUnavailable:
            return request['return'], self._ask('site', lambda dev: signing.sign(self._home, self._store(), request, dev))

    # -- passkeys (docs/PASSKEYS.md)

    def make_passkey(self, address: str, site: str, challenge: str, crossed: bool, user: str, login: str, exclude: list,
                     usb: bool, props: bool) -> dict:
        """A new passkey for an account the page names.  It is in the list before the page hears of it."""
        client = _client(PK.CREATE, address, site, challenge, crossed)
        user, exclude, (sites, now) = PK.unb64(user), _ids(exclude), self._list()
        mine = [e for e in sites.shown_passkeys() if now.is_made(e, S.DEVICE)]
        if {bytes.fromhex(e['id']) for e in mine} & set(exclude):
            return {'is': 'have'}       # one from before a seed was replaced or added does not count

        def make(dev):
            marks = dev.seed_marks()[0]
            passkey_id, pubkey = dev.new_passkey(site, exclude, IDENTITY)
            if pubkey is None:
                return {'is': 'have'}
            with S.locked(self._home):
                sites, now = self._list()
                sites.add_passkey(passkey_id, site, user, login, S.Now(now.generation, now.branches, marks))
                raw = self._save(sites, now)
            self._copy(sites, raw, now)
            if isinstance(dev, _Window):
                return {'is': 'passkey', 'passkey': PK.created(site, passkey_id, pubkey, client, usb, props)}
            try:        # the device carries the account's number, which its seed cannot give again
                carry.sync(dev, self._home, self._store())
            except (DeviceError, OSError, S.SitesError, SecretStoreError, setup.SetupError):
                pass    # the app does it the next time the device is here
            return {'is': 'passkey', 'passkey': PK.created(site, passkey_id, pubkey, client, usb, props)}
        return self._ask('make', make, self._window(login))

    def use_passkey(self, address: str, site: str, challenge: str, crossed: bool, ids: list, sure: bool,
                    check: bool) -> dict:
        """Sign in with one of the passkeys the page names, or if it names none, with one of those in the list.  `check`: the
        site takes it only if somebody was checked, as by a PIN."""
        client = _client(PK.GET, address, site, challenge, crossed)
        try:
            listed = [e for e in self._list()[0].shown_passkeys() if e['site'] == site]
        except (S.SitesError, SecretStoreError):
            if not ids:
                raise
            listed = []         # the device knows its own without the list
        users = {bytes.fromhex(e['id']): bytes.fromhex(e['user']) for e in listed}
        if ids:
            ids = _ids(ids)
            if not ids or not sure and not users.keys() & ids:
                return {'is': 'none', 'maybe': bool(ids)}
            ids = sorted(ids, key=lambda i: i not in users)[:PK.IDS_MAX]
        elif len(listed) > 1:
            return _which(listed)
        elif not listed:
            return {'is': 'none', 'maybe': False}
        else:
            ids = list(users)
        meant = [e for e in listed if bytes.fromhex(e['id']) in ids]
        weak = [e for e in meant if S.kind_of(e) == S.EVERYDAY]
        if weak and (len(ids) > 1 or not sure):
            return _which(meant)        # nobody is asked on a device for these, so it takes a click here
        if weak:
            return self._use_everyday(weak[0], client, check)
        state, mark = hot.state(self._home, self._store())
        # after a move to a device, those that the seed here made still need it, until each is replaced at its site
        old = state == hot.LEAVING and any(hot.of_seed(e, mark) for e in listed if bytes.fromhex(e['id']) in ids)
        login = next((e['login'] for e in listed if bytes.fromhex(e['id']) == ids[0]), '')
        used, data, signature = self._ask('use', lambda dev: dev.use_passkey(site, ids, hashlib.sha256(client).digest(), IDENTITY),
                                          self._window(login), old)
        return {'is': 'passkey', 'passkey': PK.signed(used, data, signature, client, users.get(used, b''))}

    def _use_everyday(self, e: dict, client: bytes, check: bool) -> dict:
        """With one that was made from the everyday key, which is on this computer.  Nobody is checked, and the site is told."""
        if check:
            raise S.SitesError('This site wants proof that it is you, and a click here is none. Sign in on your phone, or with a '
                               'passkey of the device.')
        store = self._store()
        branches = replace.key_of(store, e) or self._ask('earlier', lambda dev: replace.key_from_device(dev, store, e))
        passkey_id, data = bytes.fromhex(e['id']), PK.use_data(e['site'], PK.UNCHECKED)
        key = PK.key_of(PK.everyday_secret(branches, e['site']), passkey_id, PK.EVERYDAY)
        signature = p256.sign(key, data + hashlib.sha256(client).digest())
        return {'is': 'passkey', 'passkey': PK.signed(passkey_id, data, signature, client, bytes.fromhex(e['user']))}

    # -- underneath

    def _list(self):
        """The list, and what a password would be made with now."""
        store = self._store()
        now = replace.current(self._home, store)
        if not now:
            raise S.SitesError('The everyday key is not on this computer yet. Open Passwords in the app.')
        raw = S.read(self._home)
        if raw is None:
            return S.Sites(), now
        head = S.Sites.head(raw)
        if head['identity'] != IDENTITY:
            raise S.SitesError('That list belongs to another identity.')
        generation = head['generation']
        keys = replace.keys(store, generation)
        if not keys and generation > now.generation:        # it becomes the one this computer uses
            raise S.SitesError('This needs a newer everyday key than this computer has. Open Passwords in the app.')
        # one before it comes from the device again, and is kept as far as the list was sealed with it
        new = [] if keys else [self._ask('earlier', lambda dev: dev.get_everyday_branches(generation, IDENTITY))]
        branches, sites = S.opened_by(keys or new, lambda b: S.Sites.open(raw, b, IDENTITY, generation))
        if new:
            replace.keep(store, generation, branches)
        sites.generation = now.generation
        return sites, now

    def _store(self):
        return make_store(self._store_kind, self._home)

    def _window(self, login: str):
        return _Window(self._home, self._store_kind, login, self._ask_seed)

    def _ask(self, phase: str, act, window=None, old: bool = False):
        """Do something with the device, unlocking it first if need be.  Or with the seed on this computer, if it is a passkey
        and `window` can ask for it.  `old`: the device is here, and this still needs that seed."""
        state = hot.state(self._home, self._store())[0]
        if state in (hot.HERE, hot.BEGUN, hot.DAMAGED) or old:
            if window:
                if state == hot.DAMAGED:
                    raise S.SitesError('The seed kept on this computer is damaged. Open the app, where its words bring it back.')
                if state == hot.BEGUN and phase == 'make':
                    raise S.SitesError('The move to the device is not finished. Finish it in the app, and then make the passkey.')
                self._say('seed')
                return act(window)
            raise S.SitesError('The seed is on this computer, and only the app asks for its password. Open the app and '
                               'choose the key on the page itself.')
        found = self._ports()
        if len(found) != 1:
            raise S.SitesError('Several devices are plugged in. Leave only one.' if found else
                               'This needs the device. Plug it in, then try again.')
        holder = StoreHolder(self._store())
        with self._open(found[0]) as dev:
            dev.expect(holder)
            if dev.call('get_version_info', timeout=5).get('JADE_STATE') == 'LOCKED':
                if not dev.auth_user(holder=holder, asking=lambda: self._say('unlock')):
                    raise S.SitesError('The device did not unlock. Three wrong PINs in a row erase it.')
            if phase != 'use':      # the device looks for a passkey of its own by itself
                replace.known(dev, self._home, (replace.SAME,) if phase == 'make' else (replace.SAME, replace.GROWN))
            self._say(phase)
            return act(dev)


class _Window:
    """In the place of a device, for passkeys of the seed on this computer: a window of the app asks for the password of the
    seed, each time, and does what is asked there.  Neither the password nor the seed gets here, and the browser has no part in it."""
    def __init__(self, home: str, store: str, login: str, ask):
        self._ask, self._home, self._store, self._login = ask, home, store, login

    def seed_marks(self) -> tuple:
        return [hot.state(self._home, make_store(self._store, self._home))[1]], {}

    def _do(self, what: str, site: str, ids, client_hash: bytes = b'') -> dict:
        out = self._ask(self._home, self._store, {'do': what, 'site': site, 'login': self._login, 'ids': [i.hex() for i in ids],
                                                  'client': client_hash.hex()})
        if 'no' in out:
            raise S.SitesError(out['no'])
        return out

    def new_passkey(self, site: str, exclude=(), wallet: int = IDENTITY) -> tuple:
        out = self._do('make', site, exclude)
        return bytes.fromhex(out['id']), bytes.fromhex(out['key']) if out['key'] else None

    def use_passkey(self, site: str, ids, client_hash: bytes, wallet: int = IDENTITY) -> tuple:
        out = self._do('use', site, ids, client_hash)
        return tuple(bytes.fromhex(out[k]) for k in ('id', 'data', 'signature'))


def _client(kind: str, origin: str, site: str, challenge: str, crossed: bool) -> bytes:
    """What gets signed for the page, once it is sure that the site is the one at this address."""
    if not address.covers(site, address.host(origin)):
        raise S.SitesError(f'This page asks for {site[:80]}, which is another site. Nothing was signed.')
    return PK.client_data(kind, challenge, origin, crossed)


def _which(listed: list) -> dict:
    return {'is': 'which', 'accounts': [{'id': PK.b64(bytes.fromhex(e['id'])), 'login': e['login'],
                                         'weak': S.kind_of(e) == S.EVERYDAY} for e in listed]}


def _ids(texts: list) -> list:
    """Those that could be ours, which are all of one length."""
    return [i for i in dict.fromkeys(map(PK.unb64, texts)) if len(i) == PK.ID]


def spoken(e: Exception) -> str:
    """What went wrong, in words for the person (desktop/page.py)."""
    if isinstance(e, address.NoAddress):
        return 'Passwords are filled in only at an https address.'
    if isinstance(e, (S.SitesError, SecretStoreError, setup.SetupError)):
        return str(e)
    if isinstance(e, NotOurDevice):
        return 'This is not a device this computer knows. Do not enter a PIN on it.'
    if isinstance(e, HolderFileError):
        return 'This computer has no unlock secret for the device. No PIN try was used up.'
    if isinstance(e, DeviceBusy):
        return 'Another program is using the device. Finish there and try again.'
    if isinstance(e, DeviceError):
        return {USER_CANCELLED: 'Stopped on the device.',
                S.UNKNOWN_METHOD: 'The device has older software, which does not know this yet.',
                HW_LOCKED: 'The device has locked itself. Unlock it and try again.'}.get(
                    e.code, f'The device refused: {e.message}.')
    if isinstance(e, TimeoutError):
        return 'The device does not answer. Look at its screen, then try again.'
    if isinstance(e, PermissionError):
        return 'This user may not use the device or the list. The app says how to allow it.'
    if isinstance(e, OSError):
        return 'The device was unplugged, or the list cannot be read. Try again.'
    return f'Something went wrong in the helper: {type(e).__name__}.'
