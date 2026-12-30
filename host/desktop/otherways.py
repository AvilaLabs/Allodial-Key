"""Allowing no other way into an account than the person's own keys (docs/PROTOCOL.md section 5, "Allow no other way in").

Whoever turns it on and then loses the words has lost the account, and the site can't give it back.  So the words are asked for
first: typed on the device under "Check paper", or typed in here for a seed on this computer."""

import datetime
import hmac

from authority import keys as K
from authority import protocol as P
from authority import transport
from authority.holder import HolderError

from . import hot, replace, telling, words
from .setup import SetupError


class Papers:
    """The seeds whose words were shown to be there today.  Only in memory, so it's gone when the app is closed."""

    def __init__(self, today=datetime.date.today):
        self._today, self._seen = today, {}

    def note(self, marks: list):
        self._seen[tuple(marks)] = self._today()

    def seen(self, marks: list) -> bool:
        return bool(marks) and self._seen.get(tuple(marks)) == self._today()

    def ask_device(self, dev) -> bool:
        """Whether they were typed on this device, now or earlier today."""
        marks = dev.seed_marks()[0]
        if not self.seen(marks) and dev.words_checked():
            self.note(marks)
        return self.seen(marks)

    def typed(self, text: str, mark: str):
        """The words of the seed on this computer, which `mark` knows again."""
        if not hmac.compare_digest(hot.mark_of(K.bip39_seed(' '.join(hot.typed_words(text)))), mark):
            raise SetupError(words.WAYS_OTHER_WORDS)
        self.note([mark])


def ask(home: str, context: str) -> dict:
    """How it stands at the site now: {ways, sequence, days, since: when it can be turned on, or 0}.  The person asked for this,
    as the site sees who comes."""
    known = telling.known(home, context)
    if not known.get('url'):
        raise SetupError(f'The address of {context} is not known here.')
    place = telling.way(home, known['url'])
    try:
        days = P.ways_offered(place.info())
        reply = place.post('find', {'curve': known['keys'][0]['curve']}) if days else None
    except transport.NeedsTor:
        raise SetupError(telling.ONLY_TOR.format(context)) from None
    except (OSError, ValueError):
        raise SetupError(words.WAYS_NO_ANSWER.format(context)) from None
    if not days:
        raise SetupError(words.WAYS_NOT_THERE.format(context))
    try:
        a, = (a for a in reply['accounts'] if a['account'] == known['account'])
        ways, sequence, since = a['ways'], P.int_field(a['ways_sequence'], 0, P.DEVICE_SEQUENCE_MAX, 'sequence'), a.get('ways_from', 0)
        if ways not in P.WAYS or type(since) is not int or not 0 <= since < 2**33:
            raise ValueError('ways')
    except (TypeError, KeyError, ValueError):
        raise SetupError(words.WAYS_NO_ANSWER.format(context)) from None
    return {'ways': ways, 'sequence': sequence, 'days': days, 'since': since}


def change(dev, home: str, store, context: str, none: bool, papers: Papers) -> dict:
    """Have it signed, send it at once, and say how it stands then.  Nothing is kept to be sent later: whoever turned this on
    wants to know that it is."""
    marks = dev.seed_marks()[0]
    if none and not papers.seen(marks):
        raise SetupError(words.WAYS_WORDS_FIRST)
    now = ask(home, context)
    with replace.STATE:
        holder, _ = replace._holder(dev, home, store)       # not saved: nothing of it is written down here
    place = telling.way(home, telling.known(home, context)['url'])
    try:
        info = place.info()
        body = holder.set_ways(info, context, none, now['sequence'] + 1)
    except HolderError as e:
        raise SetupError(f'{context}: {e}.') from None
    except (OSError, ValueError):
        raise SetupError(words.WAYS_NO_ANSWER.format(context)) from None
    try:
        reply = place.post('ways', body)
    except (OSError, ValueError):
        reply = None
    # the site is asked once more, also when no answer came: it may have taken it all the same
    then = ask(home, context)
    if then['ways'] != P.WAYS[0 if none else 1]:
        why = replace.plain(reply.get('error', 'no reason given')) if isinstance(reply, dict) else 'no answer came'
        raise SetupError(words.WAYS_REFUSED.format(context, why))
    return then
