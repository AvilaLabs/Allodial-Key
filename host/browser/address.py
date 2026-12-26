"""Which sites of the list an address belongs to.  It is the browser's own address, never what a page says."""

import re

ADDRESS = re.compile(r'(https?)://([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)\.?(?::[0-9]{1,5})?')     # as a browser writes it
HERE = ('localhost', '127.0.0.1')       # the only ones that need no https
# Names that anybody can have a page below.  There the site is the name itself, and what is below it is someone else's.
# The first few have accounts of their own, which is where it matters.  The long list is the one browsers use too.
SHARED = frozenset(
    'neocities.org tumblr.com wordpress.com blogspot.com substack.com itch.io livejournal.com weebly.com wixsite.com '
    'webflow.io carrd.co altervista.org fandom.com myshopify.com github.io gitlab.io pages.dev workers.dev '
    'netlify.app vercel.app web.app firebaseapp.com herokuapp.com onrender.com glitch.me replit.app fly.dev '
    'azurewebsites.net cloudfront.net amazonaws.com appspot.com co.uk org.uk com.au co.jp co.nz com.br co.za co.in'
    .split())
SHARED_FILE = '/usr/share/publicsuffix/public_suffix_list.dat'


class NoAddress(ValueError):
    pass


def host(address: str) -> str:
    """'https://www.shop.example:8443' is 'www.shop.example'.  NoAddress unless it is https, or this computer."""
    m = ADDRESS.fullmatch(address) if isinstance(address, str) and len(address) <= 300 else None
    if not m or (m[1] == 'http' and m[2] not in HERE):
        raise NoAddress('not a secure address')
    return m[2]


def shared(site: str) -> bool:
    if site in SHARED:
        return True
    rules = {site, '*.' + site.partition('.')[2]}
    try:
        with open(SHARED_FILE, encoding='utf-8') as f:
            lines = {line.strip() for line in f}
    except (OSError, UnicodeDecodeError):       # not on every computer
        return False
    return bool(rules & lines) and '!' + site not in lines


def covers(site: str, name: str) -> bool:
    """Whether a site in the list is the one at this host: the same name, or one above it."""
    if name in (site, 'www.' + site):
        return True
    return name.endswith('.' + site) and '.' in site and not name.rpartition('.')[2].isdigit() and not shared(site)


def closest(entries: list, name: str) -> list:
    """The entries for this host.  If sites above one another are in the list, the nearest."""
    found = [e for e in entries if covers(e['site'], name)]
    most = max((len(e['site']) for e in found), default=0)
    return [e for e in found if len(e['site']) == most]
