"""Which sites of the list an address belongs to.  It is the browser's own address, never what a page says."""

import functools
import os
import re

ADDRESS = re.compile(r'(https?)://([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)\.?(?::[0-9]{1,5})?')     # as a browser writes it
HERE = ('localhost', '127.0.0.1')       # the only ones that need no https
# Names that anybody can have a page below.  There the site is the name itself, and what is below it is someone else's.
# The first few have accounts of their own, which is where it matters.  The long list is the one browsers use too
# (https://publicsuffix.org/list/), which comes with the phone's app.
SHARED = frozenset(
    'neocities.org tumblr.com wordpress.com blogspot.com substack.com itch.io livejournal.com weebly.com wixsite.com '
    'webflow.io carrd.co altervista.org fandom.com myshopify.com github.io gitlab.io pages.dev workers.dev '
    'netlify.app vercel.app web.app firebaseapp.com herokuapp.com onrender.com glitch.me replit.app fly.dev '
    'azurewebsites.net cloudapp.azure.com cloudfront.net amazonaws.com appspot.com co.uk org.uk com.au co.jp co.nz '
    'com.br co.za co.in'.split())
SHARED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'phone', 'assets',
                           'public_suffix_list.dat')


class NoAddress(ValueError):
    pass


def host(address: str) -> str:
    """'https://www.shop.example:8443' is 'www.shop.example'.  NoAddress unless it is https, or this computer."""
    m = ADDRESS.fullmatch(address) if isinstance(address, str) and len(address) <= 300 else None
    if not m or (m[1] == 'http' and m[2] not in HERE):
        raise NoAddress('not a secure address')
    return m[2]


@functools.cache
def _rules() -> frozenset:
    out = set()
    with open(SHARED_FILE, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('//'):
                try:
                    out.add(line if line.isascii() else line.encode('idna').decode())
                except UnicodeError:            # a name no address can have
                    pass
    return frozenset(out)


def shared(name: str) -> bool:
    rules = _rules()
    return name in SHARED or bool({name, '*.' + name.partition('.')[2]} & rules) and '!' + name not in rules


def covers(site: str, name: str) -> bool:
    """Whether a site in the list is the one at this host: the same name, or one above it."""
    if name in (site, 'www.' + site):
        return True
    if not name.endswith('.' + site) or '.' not in site or name.rpartition('.')[2].isdigit():
        return False
    # nor may anything between the two be a name that strangers have pages below
    while name != site:
        if shared(name):
            return False
        name = name.partition('.')[2]
    return not shared(site)


def closest(entries: list, name: str) -> list:
    """The entries for this host.  If sites above one another are in the list, the nearest."""
    found = [e for e in entries if covers(e['site'], name)]
    most = max((len(e['site']) for e in found), default=0)
    return [e for e in found if len(e['site']) == most]
