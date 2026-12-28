"""What the servers of the AT Protocol are asked over HTTP: JSON both ways (docs/PUBLIC.md).

Nothing they say is believed here.  plc.History checks the record of an account, and atproto.Account what the server
signed."""

import json
import urllib.error
import urllib.parse
import urllib.request

from .transport import check_url, whole

TIMEOUT = 60                # Tor may take a while
LIMIT = 1 << 18


class XrpcError(Exception):
    """A server said no.  `name` is its own short word for why, `status` the HTTP number."""

    def __init__(self, status: int, name: str, message: str):
        super().__init__(message or name or f'error {status}')
        self.status, self.name = status, name


def _plain(text) -> str:
    """A text of theirs, fit to be shown."""
    return ''.join(c for c in text if c.isprintable())[:200] if isinstance(text, str) else ''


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
            raw = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        with whole(), e:
            raw = e.read(limit)
        try:
            said = json.loads(raw)
        except ValueError:
            said = None
        said = said if isinstance(said, dict) else {}
        raise XrpcError(e.code, _plain(said.get('error')), _plain(said.get('message'))) from None
    if len(raw) > limit:
        raise OSError(f'{host} sent too much')
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise OSError(f'{host} sent something that is not an answer') from None
