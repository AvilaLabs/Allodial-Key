"""Telling the places that take the key itself about a new one, without the window (docs/PROTOCOL.md section 5).

The device signs what each place has to be told, once and with a person at it.  None of it is secret, and it does not run
out, so it is kept in telling.json and sent when its time comes, with no device: all at once, or one by one over a week,
so that places that compare notes do not see the same evening everywhere.  A place has the old key until it is told, and
sign-ins there go on with that one."""

import contextlib
import random
import time
import urllib.parse

from authority import cli, transport
from authority import sites as S
from authority import keys as K
from authority.holder import Holder, HolderError
from authority.server import Client

from . import replace
from .setup import SetupError

NAME = 'telling.json'
WEEK = 7 * 86400
AGAIN = 3600            # seconds until another try, about, when nothing is spread
SOON = (60, 300)        # after the app was opened, and when Tor was not there
NO_TOR = 'Tor is not running on this computer. Start it, or open Tor Browser, and try again. Nothing was sent.'
ONLY_TOR = ('{} is an onion address, and only Tor gets there. Choose Go through Tor on the Device page, then try again. Nothing was '
            'sent or looked up. The old key works there until then.')
UNPROVED = 'signed by an earlier version of this app, for a key that is not on this computer any more'
_random = random.SystemRandom()


class NoTor(SetupError):
    pass


def only_tor(url: str) -> bool:
    return transport.is_onion(urllib.parse.urlsplit(url).hostname)


def load(home: str) -> dict:
    """{'tor', 'next', 'gap', 'waiting': {context: {'url', 'generation', 'steps': [[name, body]], 'refused'}}}.  `tor` is None
    if what was chosen cannot be read any more.
    What was signed for a key that has been replaced since is left out, but not a move to other keys: the place may have
    taken it and the answer been lost, and then only this says which keys it has."""
    newest = replace.Book(home).generation
    try:
        d = cli.Home(home).load_optional(NAME)
        tor = d.get('tor', False)
        return {'tor': tor if isinstance(tor, bool) else None, 'next': float(d.get('next', 0)), 'gap': float(d.get('gap', 0)),
                'waiting': {c: {k: w[k] for k in ('url', 'generation', 'steps', 'refused')}
                            for c, w in d.get('waiting', {}).items()
                            if w['generation'] == newest or w['steps'][0][0] == 'move'}}
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):       # damaged: the places are due again
        return {'tor': None, 'next': 0, 'gap': 0, 'waiting': {}}


def _save(home: str, d: dict):
    cli.Home(home).save(NAME, d)


@contextlib.contextmanager
def _held(home: str):
    """From reading the file to writing it, as two windows may be open."""
    with replace.STATE, S.locked(home, NAME):
        yield


def set_tor(home: str, tor: bool):
    with _held(home):
        _save(home, load(home) | {'tor': bool(tor)})


def sign(dev, home: str, store, context: str, seed=None):
    """Have the device sign all that this place has to be told, and keep it to be sent.  `seed` is the one on this computer,
    opened, for an account that moves from it to the device."""
    with replace.STATE:
        holder, _ = replace._holder(dev, home, store)       # not saved: the place has not been told
        url = holder.known[context].get('url')
        if not url:
            raise SetupError(f'The address of {context} is not known here.')
        steps = []
        try:
            for name, body in replace.steps(dev, holder, context, lambda: {'context': context}, seed):
                steps.append([name, body])
                if name == 'swap':
                    holder.swap_applied(context, body)      # as it will be when the next step gets there
        except (HolderError, ValueError) as e:
            raise SetupError(f'{context}: {e}.') from None
        with _held(home):
            d = load(home)
            d['waiting'][context] = {'url': url, 'generation': holder.generation, 'steps': steps, 'refused': ''}
            _save(home, d)


def spread(home: str, now: float = None):
    """Send what waits over the next week."""
    now = time.time() if now is None else now
    with _held(home):
        d = load(home)
        d['gap'] = WEEK / max(1, len(_ready(d)))
        d['next'] = now + _random.uniform(0, d['gap'])
        _save(home, d)


def _ready(d: dict) -> list:
    return [c for c, w in d['waiting'].items() if not w['refused']]


def _by_itself(d: dict) -> list:
    """Those that can go out without anybody asking for it: an onion address waits until Tor is chosen."""
    return [c for c in _ready(d) if d['tor'] or not only_tor(d['waiting'][c]['url'])]


def opened(home: str, now: float = None):
    """The app was started.  What came due while it was closed goes out a little later, and still one at a time."""
    now = time.time() if now is None else now
    with _held(home):
        d = load(home)
        if _by_itself(d):
            soonest, latest = now + _random.uniform(*SOON), now + 1.5 * max(d['gap'], AGAIN)
            d['next'] = min(max(d['next'], soonest), latest)        # latest: the clock may have been wrong
            _save(home, d)


def due(home: str, now: float = None) -> bool:
    d = load(home)
    return bool(_by_itself(d)) and (time.time() if now is None else now) >= d['next']


def send_due(home: str, store, now: float = None) -> bool:
    """Send one, if it is time, and set the time for the next.  True if a place was told."""
    now = time.time() if now is None else now
    with _held(home):
        d = load(home)
        ready = _by_itself(d)
        if not ready or now < d['next']:
            return False
        context = _random.choice(ready)
        d['next'] = now + max(d['gap'], AGAIN) * _random.uniform(0.5, 1.5)
        _save(home, d)
    try:
        send(home, store, context)
        return True
    except NoTor:
        with _held(home):
            _save(home, load(home) | {'next': now + _random.uniform(*SOON)})
    except SetupError:
        pass        # kept: tried again, or shown as refused
    return False


def ready(home: str):
    """The address of the Tor to go through, or None for the direct way.  Asked before the device signs anything too."""
    tor = load(home)['tor']
    if tor is None:
        raise SetupError('Whether to go through Tor cannot be read any more. Choose it again.')
    if not tor:
        return None
    proxy = transport.running_tor()
    if not proxy:
        raise NoTor(NO_TOR)
    return proxy


def _way(home: str, url: str) -> Client:
    proxy = ready(home)
    if not proxy:
        if only_tor(url):
            raise SetupError(ONLY_TOR.format(urllib.parse.urlsplit(url).hostname))
        return Client(url)
    try:
        transport.check_url(url, proxy)
    except ValueError:
        raise SetupError(f'{url} is not safe to reach through Tor: it has no https.') from None
    return Client(url, transport.opener(proxy))


def send(home: str, store, context: str):
    """Tell one place now.  Nothing is locked while its answer is awaited, which may take a minute."""
    w = load(home)['waiting'].get(context)
    if not w:
        return
    place = _way(home, w['url'])
    for step in list(w['steps']):
        name, body = step[0], _proved(home, store, context, *step)
        try:
            reply = place.post(name, body)
        except (OSError, ValueError):
            raise SetupError(f'{context} could not be reached. The old key works there until it is, and it is tried again '
                             'while this app is open.') from None
        took = body
        if not (isinstance(reply, dict) and reply.get('ok') is True):
            took = replace.there(place, _record(home, context), name, body)
        if not took:
            why = replace.plain(reply.get('error', 'no reason given')) if isinstance(reply, dict) else 'no reason given'
            _refused(home, context, why)
            raise SetupError(f'{context} did not take the new key: {why}.')
        _taken(home, store, context, step, took)


def _refused(home: str, context: str, why: str):
    """It is not sent again by itself, and the page offers to have it signed anew."""
    with _held(home):
        d = load(home)
        if context in d['waiting']:
            d['waiting'][context]['refused'] = why
            _save(home, d)


def _proved(home: str, store, context: str, name: str, body: dict) -> dict:
    """The body as places want it.  An earlier version of this app kept it without the signature by the new everyday key
    (docs/PROTOCOL.md section 5).  That key is here, so nobody has to approve anything again."""
    if name == 'swap' or 'everyday_sig' in body:
        return body
    record = _record(home, context)
    for branches in replace.keys(store, body['generation']):
        with contextlib.suppress(HolderError, ValueError, KeyError):
            return Holder.prove(context, branches[:len((body if name == 'move' else record)['keys'])], body,
                                K.key_set_of(record) if name == 'move' else None)
    _refused(home, context, UNPROVED)
    raise SetupError(f'What waits for {context} was {UNPROVED}. The device has to sign it again.')


def send_all(home: str, store):
    """Everything that waits, now.  One that fails does not hold up the others."""
    names, wrong = _ready(load(home)), []
    _random.shuffle(names)
    for context in names:
        try:
            send(home, store, context)
        except NoTor:
            raise
        except SetupError as e:
            wrong.append(str(e))
    if wrong:
        raise SetupError(wrong[0] if len(wrong) == 1 else f'{len(wrong)} places could not be told. The old key works there '
                         'until they are. They are marked below.' + (' Onion addresses need Tor.' if any(
                             only_tor(w['url']) for w in load(home)['waiting'].values()) and not load(home)['tor'] else ''))


def _record(home: str, context: str) -> dict:
    return cli.Home(home).load_optional(f'protocol-{replace.IDENTITY}.json').get('recognizers', {}).get(context) or {}


def _taken(home: str, store, context: str, step: list, body: dict):
    """The place has accepted a step: it is written down with the account, `body` as the place has it, then the step is
    forgotten."""
    with replace.STATE, S.locked(home):
        holder, save = replace._holder(None, home, store, held=True)
        replace.applied(holder, context, step[0], body)
        save()
        with _held(home):
            d = load(home)
            w = d['waiting'].get(context)
            if w and step in w['steps']:
                w['steps'].remove(step)
                if not w['steps']:
                    del d['waiting'][context]
                _save(home, d)


def waiting(home: str) -> dict:
    """{context: '' or why the place refused}"""
    return {c: w['refused'] for c, w in load(home)['waiting'].items()}
