"""The list of sites and their passwords, without a window.  The everyday key is read anew for each thing done, and what
this computer cannot make is asked of the device, as the app's own page does it (desktop/sites_page.py)."""

import contextlib
import hashlib
import os
import urllib.parse

from authority import app as A
from authority import passkeys as PK
from authority import passwords as W
from authority import sites as S
from authority.device import USER_CANCELLED, Device, DeviceBusy, DeviceError
from authority.holder import DeviceUnavailable
from authority.holder_store import HolderFileError, NotOurDevice
from authority.protocol import ProtocolError
from authority.secret_store import (SecretStoreError, StoreHolder, everyday_record, get_everyday, make_store,
                                    put_everyday, record_branches)
from desktop import carry, copies, hot, replace, setup, signing

from . import address

IDENTITY = 0
HW_LOCKED = -32002


class Vault:
    """`say` hears what the person has to do on the device: 'unlock', then 'password', 'site', 'make',
    'use' or 'earlier'."""

    def __init__(self, home: str, store: str, say=lambda phase: None, ports=setup.ports, open_device=Device.serial):
        self._home, self._store_kind, self._say, self._ports, self._open = home, store, say, ports, open_device

    def accounts(self, name: str) -> list:
        """The entries for this host, and no word of any other."""
        return address.closest(self._list()[0].shown(), name)

    def add(self, name: str, login: str, device_only: bool) -> dict:
        try:
            site = W.site_name(name)
        except ValueError:
            raise S.SitesError('This address is too long for the list.') from None
        self._list()        # if this needs the device, then before the app has to wait for the lock
        with S.locked(self._home):
            sites, record = self._list()
            branches = record_branches(record)
            entry = sites.add(site, record['generation'], login, S.DEVICE if device_only else S.EVERYDAY, seeds=len(branches))
            raw = sites.seal(branches, IDENTITY, record['generation'])
            S.write(os.path.join(self._home, S.NAME), raw)
        self._copy(sites, raw, record)
        return entry

    def _copy(self, sites, raw: bytes, record: dict):
        """The copy that the person has the app keep in a folder.  If it cannot be made now, the app does it later."""
        with contextlib.suppress(OSError):
            store = self._store()
            copies.keep(self._home, sites, raw, copies.Box(record_branches(record), record['generation'],
                                                           lambda g: replace.earlier(store, g)))

    def password(self, name: str, entry_id: str, which: str) -> str:
        """The password of an entry, `now` or `before`, if the entry is one of this host's."""
        sites = self._list()[0]
        entry = next((e for e in address.closest(sites.shown(), name) if e['id'] == entry_id), None)
        how = entry and entry[which]
        if not how:
            raise S.SitesError('The list has changed. Open this again.')
        if how['kind'] == S.DEVICE:
            gone = sites.gone(how['generation'], how['seeds'])
            key = self._ask('password', lambda dev: replace.password_key(dev, entry['site'], how, gone))
        else:
            branches = self._branches(how['generation'], how['seeds'], sites.gone(how['generation'], how['seeds']),
                                      lambda b: b[:how['seeds']])
            key = W.everyday_key(branches[:how['seeds']], entry['site'], how['number'])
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
        user, exclude, (sites, record) = PK.unb64(user), _ids(exclude), self._list()
        mine = [e for e in sites.shown_passkeys() if e['seeds'] == len(record_branches(record)) and not sites.old_passkey(e)]
        if {bytes.fromhex(e['id']) for e in mine} & set(exclude):
            return {'is': 'have'}       # one from before a seed was replaced or added does not count

        def make(dev):
            passkey_id, pubkey = dev.new_passkey(site, exclude, IDENTITY)
            if pubkey is None:
                return {'is': 'have'}
            with S.locked(self._home):
                sites, record = self._list()
                branches = record_branches(record)
                sites.add_passkey(passkey_id, site, user, login, record['generation'], len(branches))
                raw = sites.seal(branches, IDENTITY, record['generation'])
                S.write(os.path.join(self._home, S.NAME), raw)
            self._copy(sites, raw, record)
            try:        # the device carries the account's number, which its seed cannot give again
                carry.sync(dev, self._home, self._store())
            except (DeviceError, OSError, S.SitesError, SecretStoreError, setup.SetupError):
                pass    # the app does it the next time the device is here
            return {'is': 'passkey', 'passkey': PK.created(site, passkey_id, pubkey, client, usb, props)}
        return self._ask('make', make)

    def use_passkey(self, address: str, site: str, challenge: str, crossed: bool, ids: list, sure: bool) -> dict:
        """Sign in with one of the passkeys the page names, or if it names none, with one of those in the list."""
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
            return {'is': 'which', 'accounts': [{'id': PK.b64(bytes.fromhex(e['id'])), 'login': e['login']} for e in listed]}
        elif not listed:
            return {'is': 'none', 'maybe': False}
        else:
            ids = list(users)
        used, data, signature = self._ask('use', lambda dev: dev.use_passkey(site, ids, hashlib.sha256(client).digest(), IDENTITY))
        return {'is': 'passkey', 'passkey': PK.signed(used, data, signature, client, users.get(used, b''))}

    # -- underneath

    def _list(self):
        """The list, and the record of the everyday key as it is now."""
        record = get_everyday(self._store(), IDENTITY)
        if not record:
            raise S.SitesError('The everyday key is not on this computer yet. Open Passwords in the app.')
        raw = S.read(self._home)
        if raw is None:
            return S.Sites(), record
        head = S.Sites.head(raw)
        if head['identity'] != IDENTITY:
            raise S.SitesError('That list belongs to another identity.')
        def opened(branches):
            return S.fitted(branches, lambda b: S.Sites.open(raw, b, IDENTITY, head['generation']))
        return opened(self._branches(head['generation'], cut=lambda b: opened(b)[0]))[1], record

    def _store(self):
        return make_store(self._store_kind, self._home)

    def _branches(self, generation: int, seeds: int = 1, gone=(), cut=None) -> list:
        """An everyday key.  An earlier one may have to come from the device, and is then kept, as `cut` leaves it: the
        device gives it made from all the seeds it has now.  A later one is for the app to bring here: it becomes the one
        this computer uses."""
        store = self._store()
        found = replace.earlier(store, generation, seeds)
        if found:
            return found
        if gone:
            raise S.SitesError('That password was made from a seed that has since been replaced, on a computer this '
                               'one has not heard from. Use the site\'s own way to reset it.')
        if generation > get_everyday(store, IDENTITY)['generation']:
            raise S.SitesError('This needs a newer everyday key than this computer has. Open Passwords in the app.')
        branches = cut(self._ask('earlier', lambda dev: dev.get_everyday_branches(generation, IDENTITY)))
        put_everyday(store, f'{IDENTITY}-{generation}', everyday_record(IDENTITY, generation, branches), 'earlier')
        return branches

    def _ask(self, phase: str, act):
        """Do something with the device, unlocking it first if need be."""
        if hot.state(self._home, self._store())[0] in (hot.HERE, hot.BEGUN, hot.DAMAGED):
            if phase in ('make', 'use'):
                raise S.SitesError('Passkeys need the device, and the seed is on this computer.')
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


def _client(kind: str, origin: str, site: str, challenge: str, crossed: bool) -> bytes:
    """What gets signed for the page, once it is sure that the site is the one at this address."""
    if not address.covers(site, address.host(origin)):
        raise S.SitesError(f'This page asks for {site[:80]}, which is another site. Nothing was signed.')
    return PK.client_data(kind, challenge, origin, crossed)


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
