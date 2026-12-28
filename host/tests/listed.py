"""What a password in the list is made with, for the tests that keep one."""

import functools

from authority import keys as K
from authority import sites as S
from desktop import computers, hot
from tests.test_examples import ABANDON

SEED = K.bip39_seed(ABANDON)


@functools.lru_cache(None)
def now(generation: int = 0, *seeds) -> S.Now:
    """With the everyday key of this number, and a device that has these seeds"""
    seeds = seeds or (SEED,)
    return S.Now(generation, [K.everyday_branch(s, 0, generation) for s in seeds], [hot.mark_of(s) for s in seeds])


def seen(home: str, *seeds):
    """This computer has seen a device that has these."""
    book = computers.Book(home)
    book.seeds = now(0, *seeds).marks
    book.save()
