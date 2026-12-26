"""What runs out if nobody looks: the domain's registration and the server's certificate.

Whoever registers a domain after it lapsed gets its mail from then on, whatever the keys say.  The server asks
the domain's registry about once a day (RDAP, RFC 9083; which registry is in IANA's list, RFC 9224), only ever
about its own domain, and reads the end of its certificate from the file it uses.  The holder's side turns both
into warnings (`warnings`, `notes`).  Not knowing is no alarm: many registries answer nobody.
"""

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .dkim import der

BOOTSTRAP = 'https://data.iana.org/rdap/dns.json'
DAY = 86400
AGAIN = DAY // 4                # after a failure
WARN = {'domain': 45 * DAY, 'certificate': 10 * DAY}
ANSWER_MAX = 4 << 20
# the registry's own words for a domain that is on its way out, or taken out of the DNS
LOSING = {'redemption period', 'pending delete', 'client hold', 'server hold'}


# -- on the server ----------------------------------------------------------------------

def _get(opener, url: str):
    """The JSON at an https address, or None if it says there is no such thing."""
    if not url.startswith('https://'):
        raise ValueError('the registry offers no https')
    try:
        with opener.open(urllib.request.Request(url, headers={
                'Accept': 'application/rdap+json, application/json', 'User-Agent': 'inbox'}), timeout=20) as r:
            raw = r.read(ANSWER_MAX + 1)
    except urllib.error.HTTPError as e:
        e.close()
        if e.code in (400, 404, 422):       # some refuse a name below a registered one as malformed
            return None
        raise ValueError(f'the registry answered http {e.code}')
    if len(raw) > ANSWER_MAX:
        raise ValueError('the registry said too much')
    d = json.loads(raw)
    if not isinstance(d, dict):
        raise ValueError('the registry gave no answer')
    return d


def _time(text: str) -> int:
    t = datetime.fromisoformat(text)
    return int((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp())


def registration(opener, domain: str) -> dict:
    """{'name', 'ends', 'losing'} of the registered domain that `domain` is or is below, or None if the registry
    knows none.  ValueError or OSError if it could not be asked."""
    listed, zone = _get(opener, BOOTSTRAP) or {}, domain.partition('.')[2]
    servers = {tld.lower(): urls for tlds, urls in listed.get('services', []) for tld in tlds}
    while zone and zone not in servers:
        zone = zone.partition('.')[2]
    if not zone:
        raise ValueError(f'the registry of .{domain.rpartition(".")[2]} has no public answers')
    base = next((u for u in servers[zone] if u.startswith('https://')), '').rstrip('/')
    name = domain
    while name != zone:                     # mail.shop.example is registered as shop.example
        d = _get(opener, f'{base}/domain/{name}')
        if d is not None:
            if str(d.get('ldhName', '')).lower().rstrip('.') != name:
                raise ValueError('the registry answered about another name')
            ends = [_time(e['eventDate']) for e in d.get('events', []) if e.get('eventAction') == 'expiration']
            if not ends:
                raise ValueError('the registry does not say when it ends')
            status = {re.sub('(?<=[a-z])(?=[A-Z])', ' ', str(s)).lower() for s in d.get('status', [])}
            return {'name': name, 'ends': min(ends), 'losing': sorted(status & LOSING)}
        name = name.partition('.')[2]
    return None


def certificate_end(path: str) -> int:
    """When the first certificate in a PEM file ends (RFC 5280 section 4.1)."""
    with open(path) as f:
        m = re.search('-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', f.read(), re.DOTALL)
    if not m:
        raise ValueError('no certificate in the file')
    inside, at, seen = der(der(ssl.PEM_cert_to_DER_cert(m[0]))[1])[1], 0, []
    while len(seen) < 4:                    # version (tag a0, may be missing), serial, algorithm, issuer, validity
        tag, value, at = der(inside, at)
        if tag != 0xa0:
            seen.append(value)
    tag, value, _ = der(seen[3], der(seen[3])[2])       # not before, not after
    text = value.decode('ascii')
    if tag == 0x17:                         # two digits for the year: 1950 to 2049
        text = ('20' if int(text[:2]) < 50 else '19') + text
    return int(datetime.strptime(text, '%Y%m%d%H%M%SZ').replace(tzinfo=timezone.utc).timestamp())


class Upkeep:
    """What the server knows about both, for the holder.  The registry's last answer is kept in a file, so that a
    restart does not ask again and a registry that has gone quiet does not silence a warning."""

    def __init__(self, domain: str, path: str, opener, certificate: str = None, now=time.time):
        self.domain, self.path, self.opener, self.certificate, self.now = domain, path, opener, certificate, now
        try:
            with open(path) as f:
                self.kept = json.load(f)
            self.kept['tried'] + 0
        except (OSError, ValueError, KeyError, TypeError):
            self.kept = {'tried': 0}

    def due(self) -> bool:
        gone = self.now() - self.kept['tried']
        return gone < 0 or gone > (AGAIN if self.kept.get('error') else DAY)

    def ask(self):
        """Ask the registry, and keep what it said."""
        kept, now = dict(self.kept, tried=int(self.now()), error=None), int(self.now())
        try:
            r = registration(self.opener, self.domain)
            if kept.get('name') and (r is None or r['name'] != kept['name']):
                kept.update(gone=True, checked=now)     # it was there, and now it is not
            elif r is None:
                kept['error'] = 'the registry does not know the domain'
            else:
                kept.update(r, gone=False, checked=now)
        except Exception as e:      # whatever a registry answers, the server goes on
            kept['error'] = str(e)[:200] or type(e).__name__
        self.kept = kept
        tmp = self.path + '.tmp'
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
            json.dump(kept, f, indent=1)
        os.replace(tmp, self.path)

    def seen(self) -> dict:
        """For the holder: {'domain': {...}, 'certificate': {...} or None if the server has none}"""
        out = {'domain': {k: self.kept.get(k) for k in ('name', 'ends', 'losing', 'gone', 'checked', 'error')},
               'certificate': None}
        if self.certificate:
            try:
                out['certificate'] = {'ends': certificate_end(self.certificate), 'error': None}
            except (OSError, ValueError, IndexError) as e:
                out['certificate'] = {'ends': None, 'error': str(e)[:200]}
        return out

    def run(self):
        while True:
            if self.due():
                try:
                    self.ask()
                except OSError:             # the disk; the answer is in memory
                    pass
            time.sleep(600)


# -- on the holder's computer ------------------------------------------------------------

def _day(t) -> str:
    t = time.localtime(t)
    return time.strftime(f'{t.tm_mday} %B %Y', t)


def _left(t, now) -> str:
    days = int((t - now) // DAY)
    return 'today' if days == 0 else 'in 1 day' if days == 1 else f'in {days} days'


def _fact(seen, what: str) -> dict:
    """One part of what a server said, or {} if it said nothing usable (an older server does not)."""
    d = seen.get(what) if isinstance(seen, dict) else None
    return {k: v for k, v in d.items() if v is not None} if isinstance(d, dict) else {}


def _ends(d: dict):
    t = d.get('ends')
    return t if type(t) is int and 0 <= t < 1 << 35 else None


def warnings(seen, now: float) -> list:
    """[(what, text)] for what ends soon or has ended"""
    out = []
    d = _fact(seen, 'domain')
    ends, name = _ends(d), d.get('name')
    after = 'Whoever registers it next gets your mail.'
    if d.get('gone') is True:
        out.append(('domain', f'{name} is no longer registered. {after}'))
    elif isinstance(d.get('losing'), list) and d['losing']:
        out.append(('domain', f'{name} is being lost: the registry says {", ".join(map(str, d["losing"]))}. {after}'))
    elif ends is not None and ends <= now:
        out.append(('domain', f'The registration of {name} ended on {_day(ends)}. Renew it now. {after}'))
    elif ends is not None and ends - now < WARN['domain']:
        out.append(('domain', f'The registration of {name} ends on {_day(ends)}, {_left(ends, now)}. '
                              f'If it lapses, whoever registers it next gets your mail.'))
    c = _fact(seen, 'certificate')
    ends = _ends(c)
    if ends is not None and ends <= now:
        out.append(('certificate', f'The server’s certificate ended on {_day(ends)}. Renew it.'))
    elif ends is not None and ends - now < WARN['certificate']:
        out.append(('certificate', f'The server’s certificate ends on {_day(ends)}, {_left(ends, now)}. '
                                   'It should have been renewed by now.'))
    return out


def notes(seen) -> list:
    """What is known, in quiet lines"""
    out = []
    d, c = _fact(seen, 'domain'), _fact(seen, 'certificate')
    if _ends(d) is not None:
        out.append(f'{d.get("name")} is registered until {_day(_ends(d))}.')
    if d.get('error') or not d:
        out.append('Could not check when the domain’s registration ends' + (f': {d["error"]}.' if d else '.'))
    if _ends(c) is not None:
        out.append(f'The server’s certificate is good until {_day(_ends(c))}.')
    elif c.get('error'):
        out.append(f'Could not check when the server’s certificate ends: {c["error"]}.')
    return out
