"""The device's screens for a message, computed exactly as
main/authority_pages.c does, so the host knows in advance what the device
will show, and whether it will refuse.

The device chooses every line break itself and never puts one next to a
space, so each space sits inside a line where it is visible and the lines
read back as exactly the message.  Text with no such break point within a
line's width (for example "a b a b a b ...") cannot be shown that way, and
the device refuses it.
"""

from typing import List, Optional, Tuple

from .font import ADVANCE, XDELTA

TEXT_WIDTH = 228
TEXT_LINES = 5
BODY_MAX = 100  # a page body is shorter than this
PAGES_MAX = 30
INF = float('inf')


def text_lines(s: str):
    x, lines = 0, 1
    for ch in s:
        if ch == '\n':
            lines, x = lines + 1, 0
            continue
        c = ord(ch)
        if not 0x20 <= c <= 0x7E:
            return INF
        if x + XDELTA[c - 0x20] > TEXT_WIDTH - 1:
            lines, x = lines + 1, 0
        x += ADVANCE[c - 0x20]
    return lines


def fits(body: str) -> bool:
    return len(body) < BODY_MAX and text_lines(body) <= TEXT_LINES


class _Overflow(Exception):
    pass


def _value_pages(title: str, head: str, value: str) -> List[Tuple[str, str]]:
    pages, pos, first = [], 0, True
    while True:
        body = f'{head}:' if first else f'{head} (cont.):'
        lines, start = text_lines(body), pos
        while pos < len(value) and lines < TEXT_LINES:
            n = 0
            while pos + n < len(value) and len(body) + 1 + (n + 1) < BODY_MAX and \
                    text_lines(value[pos:pos + n + 1]) == 1:
                n += 1
            if n == 0:
                break
            if pos + n < len(value):
                while n > 1 and (value[pos + n - 1] == ' ' or value[pos + n] == ' '):
                    n -= 1
                if value[pos + n - 1] == ' ' or value[pos + n] == ' ':
                    break
            body += '\n' + value[pos:pos + n]
            pos += n
            lines += 1
        if pos == start and pos < len(value):
            raise _Overflow
        if not fits(body):
            raise _Overflow
        pages.append((title, body))
        first = False
        if pos >= len(value):
            return pages


SHARE_KEY, SIGN, REPLACE, WATCHONLY, EVERYDAY, SIGNUP, CONTACT, SWAP, PASSWORD, MOVE, PASSKEY_NEW, PASSKEY_USE = range(12)
# 12 and 13 are the ones for a public account, in plc.py
LOCK, WAYS, MANY = 14, 15, 16
_APPS = {67726584: ("Messages", "messages"), 806589: ("Payments", "payments"), 70737669: ("Files", "files")}


def _wallet(wallet: int, title: str):
    return [(title, f'In identity:\n#{wallet}')] if wallet else []


def _origin(title: str, slots: int, seeds: int, old) -> List[Tuple[str, str]]:
    """Which seeds a password or the key of a file is made of, if not all there are now (emit_origin)"""
    return ([(title, f'The one made with\nthe first {"seed" if seeds == 1 else f"{seeds} seeds"}\nonly')] if seeds != slots else []) \
        + ([(title, 'The one from before\na seed was\nreplaced')] if old else [])


def _slot_lines(head: str, slots) -> str:
    return head + ''.join(('\n' if i % 5 == 0 else ' ') + str(x) for i, x in enumerate(slots))


def _signers(slots: int, threshold: int, signers, old=()) -> List[Tuple[str, str]]:
    """With more than one seed: "2 of 3 seeds sign:" and the slots, five to a line (emit_signers in
    main/authority_pages.c).  Then, if some sign with their old seed (also with one seed), a page that
    names those slots."""
    out = []
    if slots >= 2:
        out.append(('Signing', _slot_lines(f'{threshold} of {slots} seeds sign:', list(signers))))
    if old:
        old = sorted(old)
        s = 's' if len(old) > 1 else ''
        out.append(('Old Seed', _slot_lines(f'Signed with the\nold seed{s} of slot{s}:', old)))
    if not all(fits(b) for _, b in out):
        raise _Overflow
    return out


def _old_keys(slots: int, old) -> List[Tuple[str, str]]:
    """The seeds that sign for the keys a moved account has now (emit_old_keys in main/authority_pages.c)"""
    if not old:
        return []
    return [('Signing', _slot_lines('Seeds signing for\nthe old keys:', sorted(old)) if slots > 1
             else 'This seed signs for\nthe old keys too')]


def _signers_ok(slots: int, threshold: int, signers, old=()) -> bool:
    signers, old = list(signers), set(old)
    if slots < 2:
        return old <= {1}
    return (slots <= 15 and 1 <= threshold <= slots and len(signers) == threshold
            and all(1 <= x <= slots for x in signers) and len(set(signers)) == len(signers)
            and old <= set(signers))


def origin_text(value: int) -> str:
    """Where a seed comes from, in the words of the device (main/origins.h)"""
    return {2: 'Typed in as words.', 3: 'Made on this device.'}.get(value & ~16, 'Origin not known.') \
        + ('\nWords typed back.' if value & 16 else '')


def _seeds(slots: int, marks, origins: bytes) -> list:
    return [('Everyday Key', (f'Seed #{i} of {slots}:' if slots > 1 else 'Your seed:') + '\n'
             + ' '.join(m[j:j + 2].hex() for j in range(0, 8, 2)) + '\n' + origin_text(o))
            for i, (m, o) in enumerate(zip(marks or [], origins), 1)]


def pages(kind: int, wallet: int = 0, generation: int = 0, context: str = None, message: str = None,
          hash32: bytes = None, challenge: bytes = None, sequence: int = 0,
          address: str = None, slots: int = 1, threshold: int = 1, slot: int = 1,
          signers=(), old=(), seeds: int = None, marks=None, origins=b'', none: bool = False, many=(), names: int = 0, move: bool = False) -> Optional[List[Tuple[str, str]]]:
    """The pages the device shows for a request, or None if it would refuse
    to show them (main/authority_pages.c, walk()).  `address` None removes the contact address.  `slots` (n),
    `threshold` (m), `slot` and `signers` are the key set: with one seed they are left out and nothing changes.
    `old` are the signers (or, for SHARE_KEY, the slot) whose old seed is used.  For PASSWORD, `context` is the
    site, `sequence` the number and `seeds` how many of them it is made of, from the first (all).  For PASSKEY_*, `context` is the site.
    For LOCK, `context` is the program, `message` the label of the file, and `seeds` is as for a password.  For MOVE, `old` are the slots that sign for the keys the account has now.
    For EVERYDAY, `marks` (8 bytes each) and `origins` are the seeds, as the device knows them.  For WAYS, `none` is whether
    other ways in end.  For MANY, `many` has (wallet, generation, last, sequence, unseen) for each app and `names` is how many people."""
    ident = hash32[:4].hex() if hash32 else '00000000'
    old = tuple(old)
    if kind == MANY and (not 1 <= len(many) <= 3 or names < 1 or move and not set(old) <= set(range(1, slots + 1))):
        return None
    if (kind in (SIGN, REPLACE, CONTACT, WAYS, SWAP) or kind == MANY and not move) and not _signers_ok(slots, threshold, signers, old):
        return None
    if kind == SIGNUP and (old or not _signers_ok(slots, threshold, signers)):
        return None
    if kind == MOVE and not (slots >= 1 and set(old) <= set(range(1, slots + 1)) and _signers_ok(slots, threshold, signers)):
        return None
    if kind in (SHARE_KEY, WATCHONLY) and slots > 1 and not 1 <= slot <= slots:
        return None
    if kind == SHARE_KEY and old and old != (slot,):
        return None
    if kind not in (SIGN, REPLACE, SIGNUP, CONTACT, WAYS, SWAP, SHARE_KEY, PASSWORD, MOVE, PASSKEY_USE, LOCK, MANY) and old:
        return None
    seeds = slots if seeds is None else seeds
    if kind in (PASSWORD, LOCK) and not (1 <= seeds <= slots and set(old) <= set(range(1, seeds + 1))):
        return None
    if kind == SWAP and not (slots >= 1 and 1 <= slot <= slots):
        return None
    try:
        sg = _signers(1 if move else slots, threshold, signers, old if kind != MOVE else ()) if kind not in (SHARE_KEY, PASSWORD, PASSKEY_USE, LOCK) else []
        if kind == SHARE_KEY:
            if old:
                key_page = [('Share Key', f'Key of the old\nseed #{slot} of {slots}' if slots > 1
                             else 'Key of the old\nseed')]
            else:
                key_page = [('Share Key', f'Key of seed #{slot}\nof {slots}')] if slots > 1 else []
            out = _value_pages('Share Key', 'Share key for', context) + _wallet(wallet, 'Share Key') \
                + key_page + [('Confirm', 'Share this key?')]
        elif kind == SIGN:
            out = _value_pages('Sign', 'Sign for', context) + _wallet(wallet, 'Sign') \
                + _value_pages('Message', 'Message', message) + sg + [('Confirm', f'Sign this message?\nID {ident}')]
        elif kind == REPLACE:
            out = _value_pages('Replace Key', 'Replace for', context) + _wallet(wallet, 'Replace Key') \
                + [('Replace Key', f'New everyday key,\ngeneration:\n#{generation}'),
                   *sg, ('Confirm', f'Replace the key?\nID {ident}')]
        elif kind == SIGNUP:
            out = _value_pages('Sign Up', 'Create an account at', context) + _wallet(wallet, 'Sign Up') \
                + [('Sign Up', f'Everyday key\ngeneration #{generation}')] \
                + ([('Sign Up', f'Account keys:\n{slots} seeds,\n{threshold} needed')] if slots > 1 else []) \
                + _value_pages('Challenge', 'Challenge', challenge.hex() if challenge else '') \
                + sg + [('Confirm', f'Create the account?\nID {ident}')]
        elif kind == CONTACT:
            out = _value_pages('Contact', 'Set contact address at' if address is not None
                               else 'Remove contact address at', context) + _wallet(wallet, 'Contact') \
                + (_value_pages('Contact', 'Address', address) if address is not None else []) \
                + [('Contact', f'Sequence #{sequence}'), *sg,
                   ('Confirm', f'{"Set the address" if address is not None else "Remove the address"}?\nID {ident}')]
        elif kind == WAYS:
            out = _value_pages('Other Ways In', 'Allow no other way in at' if none else 'Allow other ways in again at', context) \
                + _wallet(wallet, 'Other Ways In') \
                + ([('Other Ways In', "If you lose your\nseed words, this\naccount is gone.\nThe site can't give\nit back.")] if none else []) \
                + [('Other Ways In', f'Sequence #{sequence}'), *sg,
                   ('Confirm', f'{"Allow no other way" if none else "Allow other ways"}?\nID {ident}')]
        elif kind == MANY:
            out = [('Check First', f"{_APPS[w][0]}: key #{g}?\nThis device can't see\nthat #{last + 1} to #{g - 1}\nwere in use. Skipped\n"
                                   'ones are gone.') for w, g, last, _, unseen in many if unseen]
            for w, g, _, seq, _ in many:
                out.append(('Move', f'Everyday key #{g}\nfor {_APPS[w][1]},\nmove #{seq}') if move
                           else ('New Keys', f'Everyday key #{g}\nfor {_APPS[w][1]}'))
            if move:
                out.append(('Move', "The old keys can't\nbe checked here."))
                if slots > 1:
                    out.append(('Move', f'New keys:\n{slots} seeds,\n{threshold} needed.\nAll of them sign.'))
            people = 'person' if names == 1 else 'people'
            out += sg + [('Confirm', f'Move {names} {people} from\nother keys to this\ndevice?' if move
                          else f'Tell {names} {people} to\ntrust the new keys?')]
        elif kind == SWAP:
            out = _value_pages('Replace Seed', f'Replace seed #{slot} at', context) + _wallet(wallet, 'Replace Seed') \
                + [('Replace Seed', f'Sequence #{sequence}'), *sg, ('Confirm', f'Replace the seed?\nID {ident}')]
        elif kind == MOVE:
            out = _value_pages('Move Account', 'Move to this device the account at', context) \
                + _wallet(wallet, 'Move Account') \
                + ([('Move Account', f'New account keys:\n{slots} seeds,\n{threshold} needed')] if slots > 1 else []) \
                + [('Move Account', f'Everyday key\ngeneration #{generation},\nsequence #{sequence}'),
                   *sg, *_old_keys(slots, old), ('Confirm', f'Move the account?\nID {ident}')]
        elif kind == WATCHONLY:
            out = [('Watch-only', f'Share the watch-only\nkey of seed #{slot}\nof {slots}, identity\n#{wallet}?'
                    if slots > 1 else f'Share the watch-only\nkey of identity\n#{wallet}?'),
                   ('Confirm', 'It can make your\naddresses but\ncannot sign.\nShare it?')]
        elif kind == EVERYDAY:
            out = [('Everyday Key', f'Give this computer\nthe everyday key of\nidentity #{wallet},\n'
                                    f'generation:\n#{generation}?'),
                   *([('Everyday Key', f'{slots} keys, one for\neach seed: all\nare needed to\nsign as you')]
                     if slots > 1 else []),
                   *_seeds(slots, marks, origins),
                   ('Confirm', 'It can sign as you\nuntil the key is\nreplaced.\nGive it?')]
        elif kind == PASSWORD:
            out = _value_pages('Site Password', 'Password for', context) + _wallet(wallet, 'Site Password') \
                + ([('Site Password', f'Password number:\n#{sequence}')] if sequence else []) \
                + _origin('Site Password', slots, seeds, old) \
                + [('Confirm', 'This computer will\nsee the password.\nGive it?')]
        elif kind == LOCK:
            out = _value_pages('Locked File', 'Key of a file for', context) + _wallet(wallet, 'Locked File') \
                + _value_pages('Locked File', 'File', message) + _origin('Locked File', slots, seeds, old) \
                + [('Confirm', 'This computer can\nthen open the file.\nGive the key?')]
        elif kind == PASSKEY_NEW:
            out = _value_pages('New Passkey', 'Make a passkey for', context) + _wallet(wallet, 'New Passkey') \
                + [('Confirm', 'It signs in there\nwith no password.\nMake it?')]
        elif kind == PASSKEY_USE:
            out = _value_pages('Passkey', 'Sign in at', context) + _wallet(wallet, 'Passkey') \
                + ([('Passkey', 'The one from before\na seed was\nreplaced')] if old else []) \
                + [('Confirm', 'Are you signing in\nthere now?')]
        else:
            return None
    except _Overflow:
        return None
    return out if len(out) <= PAGES_MAX and all(fits(b) and len(t) <= 20 for t, b in out) else None


def message_pages(context: str, wallet: int, message: str, hash32: bytes):
    return pages(SIGN, wallet=wallet, context=context, message=message, hash32=hash32)
