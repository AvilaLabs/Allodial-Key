"""An account of the AT Protocol, which Bluesky uses, at the server that has it (docs/PUBLIC.md).

This is for putting the device's key in the account's record the first time, which only the server can sign.  The
password goes to the server that the checked record names, and is kept nowhere."""

import re

from . import plc
from .plc import PlcError
from .transport import whole
from .xrpc import XrpcError, request

RESOLVER = 'https://bsky.social'        # asked for an account number only if the name's own address does not say it
_LABEL = r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
_HANDLE = re.compile(rf'({_LABEL}\.)+[a-z]([a-z0-9-]*[a-z0-9])?')


class NeedsCode(Exception):
    """The account has a second step, and the server has sent a code by email for it."""


def handle_of(text: str) -> str:
    """A name as typed, such as @alice.bsky.social, or ValueError."""
    name = text.strip().removeprefix('at://').removeprefix('@').lower().rstrip('.')
    if len(name) > 253 or not _HANDLE.fullmatch(name):
        raise ValueError('not a name')
    return name


def did_of_handle(opener, name: str, resolver: str = RESOLVER) -> str:
    """What the name says its account is.  That is only half of it: the record has to name it back (find).  A name that
    Bluesky gave out is looked up there and nowhere else, or the network would see it."""
    if not name.endswith('.bsky.social'):
        try:
            with whole(), opener.open(f'https://{name}/.well-known/atproto-did', timeout=20) as r:
                did = r.read(100).decode('ascii', 'replace').strip()
            if plc.did_valid(did):
                return did
        except (OSError, ValueError):
            pass                    # most names of one's own say it in DNS, which the resolver looks up
    try:
        said = request(opener, f'{resolver}/xrpc/com.atproto.identity.resolveHandle?handle={name}')
    except XrpcError as e:
        if e.status >= 500:
            raise
        raise PlcError(f'There is no account named {name}.') from None
    did = said.get('did') if isinstance(said, dict) else None
    if isinstance(did, str) and did.startswith('did:web:'):
        raise PlcError('This account is tied to a web address, and has no record that a key could take back.')
    if not plc.did_valid(did):
        raise PlcError(f'There is no account named {name}.')
    return did


def find(opener, who: str, directory: plc.Directory, resolver: str = RESOLVER) -> plc.History:
    """The checked record of an account, by its name or its number."""
    who = who.strip()
    if plc.did_valid(who):
        return directory.history(who)
    try:
        name = handle_of(who)
    except ValueError:
        raise PlcError('Enter the account\'s name, such as alice.bsky.social.') from None
    history = directory.history(did_of_handle(opener, name, resolver))
    if (plc.handle(history.now) or '').lower() != name:
        raise PlcError(f'{name} names an account that does not go by that name.')
    return history


class Account:
    """Signed in at the account's server, for as long as it takes."""

    def __init__(self, opener, history: plc.History, password: str, code: str = ''):
        self.opener, self.history = opener, history
        url = plc.server(history.now)
        if history.closed or not plc.host(url):
            raise PlcError('This account is closed, or its record names no server that could be asked.')
        self.url = url.rstrip('/')
        body = {'identifier': history.did, 'password': password}
        if code.strip():
            body['authFactorToken'] = code.strip()
        try:
            said = self._call('server.createSession', body)
        except XrpcError as e:
            if e.name == 'AuthFactorTokenRequired':
                raise NeedsCode() from None
            if e.status == 401 or e.name == 'ExpiredToken':
                raise PlcError('The server did not take the password' + (' or the code.' if code.strip() else '.')) from None
            raise
        try:
            self._access, self._refresh, did = said['accessJwt'], said['refreshJwt'], said['did']
            if not isinstance(self._access, str) or not isinstance(self._refresh, str):
                raise TypeError
        except (KeyError, TypeError):
            raise PlcError('The server gave an answer that cannot be read.') from None
        if did != history.did:
            raise PlcError('The server signed in to another account.')

    def _call(self, name: str, body=None, token: str = None):
        return request(self.opener, f'{self.url}/xrpc/com.atproto.{name}', body, token, post=True)

    def ask_code(self):
        """Have the server send the code that it wants before it signs, by email."""
        try:
            self._call('identity.requestPlcOperationSignature', token=self._access)
        except XrpcError as e:
            if e.status in (401, 403):
                raise PlcError('That may be an app password. This takes the account\'s main password.') from None
            raise

    def put_first(self, key: str, code: str) -> dict:
        """Have the server sign that `key` comes before the other keys in control, and nothing else, then have that put in
        the record.  Returns the operation."""
        now = self.history.now
        want = plc.after(now, rotationKeys=plc.with_first(now, key))
        try:
            said = self._call('identity.signPlcOperation', {'token': code.strip(), 'rotationKeys': want['rotationKeys']}, self._access)
        except XrpcError as e:
            if e.name in ('InvalidToken', 'ExpiredToken'):
                raise PlcError('The server did not take the code from the email.') from None
            raise
        op = said.get('operation') if isinstance(said, dict) else None
        if not isinstance(op, dict) or 'sig' not in op or plc.unsigned(plc.check(op)) != want:
            raise PlcError('The server signed something else than was asked for. Nothing was changed.')
        plc.signer(op, plc.keys_of(now))
        self._call('identity.submitPlcOperation', {'operation': op}, self._access)
        return op

    def close(self):
        """Sign out.  If that fails the session runs out by itself."""
        try:
            self._call('server.deleteSession', token=self._refresh)
        except (XrpcError, OSError, ValueError):
            pass
