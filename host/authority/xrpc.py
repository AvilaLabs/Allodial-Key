"""What the servers of the AT Protocol are asked over HTTP: JSON both ways (docs/PUBLIC.md).

Nothing they say is believed here.  plc.History checks the record of an account, and atproto.Account what the server
signed."""

import json
import re
import urllib.error
import urllib.parse
import urllib.request

from .transport import body as read_body
from .transport import check_url, whole

TIMEOUT = 60                # Tor may take a while
LIMIT = 1 << 18
_NAME = re.compile(r'[A-Za-z]{1,40}')


class XrpcError(Exception):
    """A server said no.  `name` is its own short word for why, `status` the HTTP number.  What else it writes is not passed
    on: in the app it would look like the app's own words."""

    def __init__(self, status: int, name=None):
        name = name if isinstance(name, str) and _NAME.fullmatch(name) else ''
        super().__init__(name or f'error {status}')
        self.status, self.name = status, name


class TooMuch(Exception):
    """An answer longer than this takes."""


def request(opener, url: str, body=None, token: str = None, limit: int = LIMIT, post: bool = False):
    """What it answers, or None if that is nothing.  A `body` is sent, with `post` an empty one."""
    check_url(url, None)
    headers = {'Accept': 'application/json'}
    data = None
    if body is not None:
        data, headers['Content-Type'] = json.dumps(body).encode(), 'application/json'
    elif post:
        data, headers['Content-Type'] = b'', ''
    if token:
        headers['Authorization'] = f'Bearer {token}'
    host = urllib.parse.urlsplit(url).hostname
    try:
        with whole(), opener.open(urllib.request.Request(url, data, headers), timeout=TIMEOUT) as r:
            raw = read_body(r, limit, 90 + limit / 50_000)
    except urllib.error.HTTPError as e:
        with whole(), e:
            raw = read_body(e, LIMIT)
        try:
            said = json.loads(raw)
        except ValueError:
            said = None
        raise XrpcError(e.code, said.get('error') if isinstance(said, dict) else None) from None
    if len(raw) > limit:
        raise TooMuch(host)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise OSError(f'{host} sent something that is not an answer') from None
