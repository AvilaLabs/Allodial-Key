"""Signing what a site asks for, for the app's window and for the browser's helper, which are two programs."""

import hashlib
import json
import types

from authority import app as A
from authority import asking, cli, encryption
from authority import sites as S
from authority.device import DeviceError
from authority.holder import DeviceUnavailable, HolderError
from authority.protocol import ProtocolError
from authority.secret_store import get_everyday

from . import hot, replace, telling, words
from .setup import SetupError

IDENTITY = 0
GIVEN = 'issued'       # made from the everyday secret.  'given' has those of the kind before, which nobody gets any more


def sign(home: str, store, request: dict, dev=None) -> dict:
    """The signed answer to a request (authority/app.py, request_of).  An everyday sign-in needs only this computer.
    DeviceUnavailable if it takes the device and `dev` is not there."""
    def device():
        if dev is None:
            raise DeviceUnavailable('later')
        return dev
    if not get_everyday(store, IDENTITY):
        raise SetupError('Put the everyday key on this computer first, on the Device page of the app.')
    context, action = request['context'], request['action']
    if action == asking.LOCK:
        return _lock(request, device())
    if action == A.KEY:
        return _key(store, request, device)
    info = {'context': context, 'challenge': request['challenge'], 'cutoff': None}
    with replace.STATE:
        seed = dev.seed if isinstance(dev, hot.Seed) else None
        if action == 'contact' and hot.state(home, store)[0] == hot.LEAVING and context in sum(hot.left(home), []):
            raise SetupError(f'{context} still has the key of the seed on this computer. Give it the device\'s first, on the '
                             'Device page.')
        a = types.SimpleNamespace(wallet=IDENTITY, software_seed=None, home=home, open_device=device, hot_seed=seed)
        holder, _ = cli.open_holder(a, cli.Home(home), lambda: store)
        try:
            if action == 'signin':
                return holder.signin(info, context)
            if action == 'contact':
                return holder.set_contact(info, context, request['address'], request['sequence'])
            body = holder.signup(info, context)
        except DeviceUnavailable:
            raise
        except (HolderError, ProtocolError, ValueError) as e:
            raise SetupError(f'It could not be signed: {e}.') from None
        _keep(home, context, dict(holder.known[context], url=A.origin_of(request['return'])))
    return body


def _key(store, request: dict, device) -> dict:
    """The encryption key for a site or a program.  An earlier one that is not on this computer comes from the device.  What is
    given is written down first: the everyday key it is made from goes away once no password needs it (replace.prune), and
    after a seed was replaced the device cannot make it either."""
    context, given = request['context'], []
    name = hashlib.sha256(context.encode()).hexdigest()[:32]

    def branches_of(generation: int) -> list:
        """One it asks for although it has all that are here is another with the same number, from another computer."""
        have = replace.keys(store, generation)
        if have and (generation not in request['earlier'] or set(encryption.keys_for(context, [(generation, b) for b in have])) - set(given)):
            return have
        return have + [device().get_everyday_branches(generation, IDENTITY)]
    try:
        with replace.STATE:
            raw = store.get(GIVEN, name) or b'[]'
            try:
                given = [(int(g), bytes.fromhex(k)) for g, k in json.loads(raw)]
            except (ValueError, TypeError):     # damaged: set aside, as perhaps somebody can still read it
                store.put(GIVEN, hashlib.sha256(raw).hexdigest()[:32], raw)
            keys = encryption.keys_asked(request, get_everyday(store, IDENTITY)['generation'], branches_of, given)
            if set(keys) - set(given):
                store.put(GIVEN, name, json.dumps([(g, k.hex()) for g, k in keys]).encode())
            return encryption.answer(request, keys)
    except ProtocolError as e:
        raise SetupError(f'It could not be given: {e}.') from None


def _lock(request: dict, dev) -> dict:
    """The key of one file.  Only the seed gives it, so it takes the device, or the password of the seed here, each time.  There is
    nothing in its place: what the everyday key could make, a thief who has that could make too."""
    try:
        seeds = request['seeds'] or len(dev.seed_marks()[0])
        key = dev.get_lock_key(request['context'], bytes.fromhex(request['id']), request['label'], IDENTITY, request['old'], seeds)
    except DeviceError as e:
        if e.code == S.UNKNOWN_METHOD:
            raise SetupError(words.LOCK_SOFTWARE) from None
        if e.code == hot.BAD_PARAMETERS:
            raise SetupError(words.LOCK_SEEDS) from None
        raise
    return asking.seal_file_key(request, seeds, key)


def _again(home: str, context: str, old: dict, new: dict) -> dict:
    """What is written down of an account that is here already, when a sign-up for it is signed.  The site may refuse
    that, and then it has the keys and the everyday key it had."""
    if (old['keys'], old['threshold']) == (new['keys'], new['threshold']):
        return dict(old, url=new['url'])
    if context in hot.left(home)[1] or telling.waiting(home).get(context):       # it took no others, so it may start anew
        return new
    raise SetupError(f'This computer has an account at {context} already, and it still has earlier keys. Give it the '
                     'device\'s on the Device page. If the place refuses them, it can be registered again.')


def _keep(home: str, context: str, record: dict):
    """Write down a new account.  Only that is changed, as the other program may have written meanwhile."""
    name = f'protocol-{IDENTITY}.json'
    with S.locked(home):
        state = cli.Home(home).load_optional(name)
        state.setdefault('chains', {})
        known = state.setdefault('recognizers', {})
        known[context] = _again(home, context, known[context], record) if context in known else record
        cli.Home(home).save(name, state)
