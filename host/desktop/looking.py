"""A site that is not in the list, though it may still have an earlier everyday key (docs/PROTOCOL.md section 5, "Find the
account").  The person asks for it: the app never goes to a site by itself to find out."""

from authority import app as A
from authority import transport
from authority.holder import HolderError, NotSure
from authority.protocol import ProtocolError

from . import hot, replace, signing, telling, words
from .computers import Book
from .setup import SetupError

WAIT = 5            # seconds for each answer
OLD, LISTED, UNSURE, NONE, HIGHER = 'old', 'listed', 'unsure', 'none', 'higher'


def may_have_old(home: str, request: dict) -> bool:
    """Whether to offer it with this question: the key was replaced before, and nothing is known here of an account there."""
    return request['action'] == 'signin' and Book(home).generation > 0 and not telling.known(home, request['context'])


def look(dev, home: str, store, request: dict) -> str:
    """Ask the site, and put an account that is certainly this person's into the list.  One with an earlier key is then a place
    that still has to be told, like any other."""
    context, url = request['context'], A.origin_of(request['return'])
    place = telling.way(home, url, WAIT)
    with replace.STATE:
        holder, _ = replace._holder(dev, home, store)       # not saved: only what is certain is written down
    asked = []
    try:
        for old in (False, True):
            for key in holder.find_keys(context, old):
                reply = place.post('find', {'curve': key.hex()})
                if not (isinstance(reply, dict) and reply.get('ok') is True and isinstance(reply.get('accounts'), list)):
                    raise ValueError('no such answer')
                asked += [a for a in reply['accounts'] if a not in asked]
    except transport.NeedsTor:
        raise SetupError(telling.ONLY_TOR.format(context)) from None
    except (OSError, ValueError):
        raise SetupError(words.LOOK_NO_ANSWER.format(context)) from None
    if not asked:
        return NONE
    try:
        found = holder.adopt({'context': context}, context, asked)
    except NotSure:
        return UNSURE
    except (HolderError, ProtocolError):
        return NONE
    if found['generation'] > holder.generation:
        return HIGHER
    signing._keep(home, context, dict(found, url=url))
    return LISTED if found['generation'] == holder.generation else OLD


def tell(dev, home: str, store, request: dict):
    """Give it the newest key.  The number is the app's own, whatever the site said."""
    seed = dev if isinstance(dev, hot.Seed) else None
    telling.sign(dev, home, store, request['context'], seed)
    telling.send(home, store, request['context'])
