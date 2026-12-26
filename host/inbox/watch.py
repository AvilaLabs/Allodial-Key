"""Watching where the domain points.

Whoever controls the domain's records gets its next message, whatever the keys say, so the laptop keeps the
records it saw when the inbox was set up and says when they differ.  They are read from public resolvers over
HTTPS (RFC 8484), more than one, so that no single answer is believed: each must match what was kept.
"""

import struct
import urllib.request

from .transport import whole

RESOLVERS = ('https://cloudflare-dns.com/dns-query', 'https://dns.google/dns-query')
A, NS, MX, AAAA = 1, 2, 15, 28


class DnsError(ValueError):
    pass


def query(name: str, rtype: int) -> bytes:
    labels = name.rstrip('.').encode('ascii').split(b'.')
    if not all(1 <= len(x) <= 63 for x in labels):
        raise DnsError(f'bad name {name!r}')
    # id 0, as RFC 8484 asks; recursion desired
    return struct.pack('>6H', 0, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x for x in labels) + b'\0' + \
        struct.pack('>2H', rtype, 1)


def _name(msg: bytes, i: int):
    """(name, index after it), following compression pointers, each of which must point further back."""
    labels, after, limit = [], None, i
    while True:
        n = msg[i]
        if n >= 0xc0:
            target = (n & 0x3f) << 8 | msg[i + 1]
            after = i + 2 if after is None else after
            if target >= limit:
                raise DnsError('bad name in the answer')
            i = limit = target
        elif n > 63:
            raise DnsError('bad name in the answer')
        elif n == 0:
            return '.'.join(labels).lower(), i + 1 if after is None else after
        else:
            if i + 1 + n > len(msg):
                raise DnsError('answer cut short')
            labels.append(msg[i + 1:i + 1 + n].decode('ascii', 'backslashreplace'))
            i += n + 1


def answers(msg: bytes, rtype: int) -> list:
    """The records of this type, as text, sorted; empty if there are none or no such name."""
    try:
        _, flags, questions, count = struct.unpack('>4H', msg[:8])
        if not flags & 0x8000 or flags & 0x0200:
            raise DnsError('not a whole answer')
        if flags & 15 not in (0, 3):
            raise DnsError(f'the resolver failed (code {flags & 15})')
        i = 12
        for _ in range(questions):
            i = _name(msg, i)[1] + 4
        out = []
        for _ in range(count):
            i = _name(msg, i)[1]
            kind, klass, _, size = struct.unpack('>2HIH', msg[i:i + 10])
            i += 10
            data = msg[i:i + size]
            if len(data) != size:
                raise DnsError('answer cut short')
            if (kind, klass) == (rtype, 1):
                if rtype == MX:
                    out.append(f'{struct.unpack(">H", data[:2])[0]} {_name(msg, i + 2)[0]}')
                elif rtype == NS:
                    out.append(_name(msg, i)[0])
                else:
                    out.append('.'.join(map(str, data)) if rtype == A else data.hex(':', 2))
            i += size
        return sorted(out)
    except (IndexError, struct.error):
        raise DnsError('answer cut short')


def ask(opener, resolver: str, name: str, rtype: int) -> list:
    q = query(name, rtype)
    req = urllib.request.Request(resolver, q, {'Content-Type': 'application/dns-message',
                                               'Accept': 'application/dns-message', 'User-Agent': 'inbox'})
    with whole(), opener.open(req, timeout=30) as r:
        return answers(r.read(65536), rtype)


def look(opener, resolver: str, domain: str) -> dict:
    """Everything a message to the domain depends on: who answers for it, where its mail goes, and which
    machines those are."""
    seen, zone = {}, domain
    while '.' in zone:              # a subdomain's name servers are often its parent's
        servers = ask(opener, resolver, zone, NS)
        if servers:
            seen[f'{zone} NS'] = servers
            break
        zone = zone.partition('.')[2]
    mx = ask(opener, resolver, domain, MX)
    seen[f'{domain} MX'] = mx
    for host in sorted({m.partition(' ')[2] for m in mx} or {domain}):      # no MX: mail goes to the name itself
        if host:
            seen[f'{host} A'] = ask(opener, resolver, host, A)
            seen[f'{host} AAAA'] = ask(opener, resolver, host, AAAA)
    return seen


def differences(kept: dict, seen: dict) -> list:
    return [f'{k}: was {", ".join(kept.get(k, [])) or "nothing"}, now {", ".join(seen.get(k, [])) or "nothing"}'
            for k in sorted({*kept, *seen}) if kept.get(k, []) != seen.get(k, [])]


def check(opener, domain: str, kept: dict, resolvers=RESOLVERS):
    """(changes, failures): what differs from `kept` by any resolver's word, and which could not be asked."""
    changes, failures = [], []
    for r in resolvers:
        try:
            changes += [f'{c}  (says {r})' for c in differences(kept, look(opener, r, domain))]
        except (OSError, ValueError) as e:
            failures.append(f'{r}: {e}')
    return changes, failures


def first_look(opener, domain: str, resolvers=RESOLVERS) -> dict:
    """The records to keep, which every resolver must agree on."""
    views = [look(opener, r, domain) for r in resolvers]
    for v in views[1:]:
        d = differences(views[0], v)
        if d:
            raise DnsError('the resolvers disagree: ' + '; '.join(d))
    return views[0]
