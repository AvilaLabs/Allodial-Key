"""Is a message really from the domain it says?  DKIM signatures (RFC 6376), checked and never made.

A sender's server signs its messages, and the public key is in the DNS of the domain that signs.  Keys are
replaced often, so the inbox's server looks the key up as the message arrives and writes what it found above
the message, where no sender can write, and seals that with it.  The holder's computer checks the signature
when it opens the message.  So the server is believed about the DNS answer, and not about the signature.

A message is proven when all of this holds:

  - its one From address is at the signing domain or below it, and the signing domain has a dot in it
  - the signature covers From and Subject, and the whole body: one with l= leaves room for more text
  - none of the headers that are shown, or that say how to read the body, is there twice
  - the signature covers how the body is laid out, or the body itself leaves no doubt about it
  - it is rsa-sha256, with a key of 1024 to 4096 bits, and had not run out when the message came

What is shown is the signing domain, never a name the sender chose.  RSA is here for other people's signatures
only, in Python's integers.  Ed25519 signatures count as not proven: this project uses no curve but its own.
"""

import base64
import hashlib
import json
import re
from email import message_from_bytes, policy

HEAD_MAX = 256 << 10
HEADER_MAX = 2000               # characters
FIELDS_MAX = 1000
FROM_MAX = 2000
TRIED_MAX = 4                   # signatures that are checked, and keys that are looked up, for one message
RECORD_MAX = 4096
ONCE = ('from', 'sender', 'reply-to', 'to', 'cc', 'subject', 'date', 'message-id', 'mime-version', 'content-type',
        'content-transfer-encoding', 'content-disposition')

_FIELD = re.compile(rb'([\x21-\x39\x3b-\x7e]+):([^\r\n]*(?:\r\n[ \t][^\r\n]*)*)\r\n')
_CONTROL = re.compile(rb'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
_STAMP = re.compile(rb'X-Inbox-Keys: ([^\r\n]*(?:\r\n [^\r\n]*)*)\r\n')
_TRACE = re.compile(rb'Return-Path: [^\r\n]*\r\nDelivered-To: [^\r\n]*\r\nReceived: [^\r\n]*\r\n\t[^\r\n]*\r\n')
_DOMAIN = re.compile(r'(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
_SELECTOR = re.compile(r'(?=.{1,200}$)[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_][a-z0-9_-]{0,62})*')
_TAG = re.compile(r'[A-Za-z][A-Za-z0-9_]*')
_WS = ' \t\r\n'
_SHA256_INFO = bytes.fromhex('3031300d060960864801650304020105000420')
_RSA_ALGORITHM = bytes.fromhex('300d06092a864886f70d0101010500')


class Policy(policy.EmailPolicy):
    """How headers are taken apart, here and when a message is shown.  Only so much of one is looked at: the library
    takes the square of its length in time and memory.  White space counts once, as in a signature: whoever passes the
    message on can add more, and would push out what comes after it."""
    def header_fetch_parse(self, name, value):
        return super().header_fetch_parse(name, re.sub(r'\s+', ' ', value)[:HEADER_MAX])


class NotProven(ValueError):
    """Why, as words that follow 'not proven: '."""


# -- what the server writes above a message --------------------------------------------

def stamp(at: float, keys: dict) -> bytes:
    """The header that goes above everything else: when the message came, and for each name that was looked up
    the key record, '' if there is none, or None if nobody answered.  It is JSON, so nothing in a record can end
    the line and pass for a header."""
    return b'X-Inbox-Keys: ' + json.dumps({'at': int(at), 'keys': keys}, separators=(',\r\n ', ': ')).encode() + b'\r\n'


def _split_stamp(raw: bytes):
    """(the stamp or None, the message as its sender gave it, without what this server wrote above it)"""
    m, noted = _STAMP.match(raw), None
    if m:
        try:
            noted = json.loads(m[1])
            if not isinstance(noted['at'], int) or not isinstance(noted['keys'], dict):
                noted = None
        except (ValueError, KeyError, TypeError, RecursionError):
            noted = None
        raw = raw[m.end():]
    trace = _TRACE.match(raw)
    return noted, raw[trace.end():] if trace else raw


def pick(records) -> str:
    """The key record among a name's TXT records, or '' if there is none or no telling which."""
    found = [r for r in records if re.search(r'(^|;)\s*p\s*=', r)]
    return found[0] if len(found) == 1 and len(found[0]) <= RECORD_MAX else ''


# -- reading -----------------------------------------------------------------------------

def _split(message: bytes):
    """([(lower-case name, the field as it came)], body).  Strict, because the message is shown by another parser:
    where the two could disagree about what is a header, nothing is proven."""
    end = message.find(b'\r\n\r\n', 0, HEAD_MAX)
    if end < 0:
        raise NotProven('its header is too long or does not end')
    head, fields, at = message[:end + 2], [], 0
    if _CONTROL.search(head):
        raise NotProven('its header is malformed')
    while at < len(head):
        m = _FIELD.match(head, at)
        if m is None or len(fields) >= FIELDS_MAX:
            raise NotProven('its header is malformed')
        fields.append((m[1].decode().lower(), m[0][:-2]))
        at = m.end()
    return fields, message[end + 4:]


def _value(field: bytes) -> str:
    return field.partition(b':')[2].decode('utf-8', 'replace')


def _tags(text: str) -> dict:
    """RFC 6376 section 3.2: a=b; c=d"""
    out, parts = {}, text.split(';')
    if not parts[-1].strip(_WS):
        parts.pop()
    for part in parts:
        name, eq, value = part.partition('=')
        name = name.strip(_WS)
        if not eq or not _TAG.fullmatch(name) or name in out or not re.fullmatch(r'[\x20-\x7e\t\r\n]*', value):
            raise NotProven('its signature or key is malformed')
        out[name] = value.strip(_WS)
    return out


def _base64(text: str) -> bytes:
    try:
        return base64.b64decode(re.sub(r'[ \t\r\n]', '', text), validate=True)
    except ValueError:
        raise NotProven('its signature or key is malformed')


def _list(text: str) -> list:
    return [x.strip(_WS).lower() for x in text.split(':')]


def _from_domain(fields) -> str:
    """The domain of the one address in the one From field."""
    found = [f for n, f in fields if n == 'from']
    if len(found) != 1:
        raise NotProven('it has no From line' if not found else 'it has more than one From line')
    if len(found[0]) > FROM_MAX:
        raise NotProven('its From line is too long')
    text = re.sub(r'"(?:[^"\\]|\\.)*"', '', _value(found[0]).replace('\r\n', ''))
    text = re.sub(r'\([^()]*\)', '', text)
    m = re.fullmatch(r'[^<>,;"()]*<([^<>,;"()]*)>\s*|([^<>,;"()]*)', text)
    address = (m[1] if m[1] is not None else m[2]).strip(_WS) if m else ''
    domain = address.rpartition('@')[2].lower()
    if address.count('@') != 1 or re.search(r'\s', address) or not _DOMAIN.fullmatch(domain):
        raise NotProven('its From line does not hold one plain address')
    return domain


def _under(name: str, parent: str) -> bool:
    return name == parent or name.endswith('.' + parent)


class _Signature:
    """One DKIM-Signature field, read and found fit to be checked, or NotProven.  `domain` is set first, so that it
    is known whose signature was not fit."""

    def __init__(self, field: bytes):
        self.field, self.domain = field, None
        self.unfit = None
        try:
            self._read(_tags(_value(field)))
        except NotProven as e:
            self.unfit = e

    def _read(self, t: dict):
        d = t.get('d', '').lower()
        if not _DOMAIN.fullmatch(d):
            raise NotProven('its signature names no domain')
        self.domain = d
        if t.get('v') != '1' or not {'a', 'b', 'bh', 'h', 's'} <= set(t):
            raise NotProven('its signature is malformed')
        if t['a'].lower() != 'rsa-sha256':
            raise NotProven(f'it is signed in a way that is not checked here ({t["a"][:30]})')
        if 'l' in t:
            raise NotProven('its signature covers only part of the text')
        if 'dns/txt' not in _list(t.get('q', 'dns/txt')):
            raise NotProven('its signature is malformed')
        how = t.get('c', 'simple/simple').lower().split('/') + ['simple']
        if len(how) > 3 or not set(how[:2]) <= {'simple', 'relaxed'}:
            raise NotProven('its signature is malformed')
        self.head_relaxed, self.body_relaxed = how[0] == 'relaxed', how[1] == 'relaxed'
        selector = t['s'].lower()
        if not _SELECTOR.fullmatch(selector):
            raise NotProven('its signature is malformed')
        self.key_name = f'{selector}._domainkey.{d}'
        if len(self.key_name) > 253:
            raise NotProven('its signature is malformed')
        self.identity = t.get('i', '@' + d).rpartition('@')[2].lower()
        if not _under(self.identity, d):
            raise NotProven('its signature is malformed')
        self.signed = _list(t['h'])
        if 'from' not in self.signed:
            raise NotProven('its signature does not cover the From line')
        times = {}
        for n in ('t', 'x'):
            if n in t:
                if not re.fullmatch(r'[0-9]{1,12}', t[n]):
                    raise NotProven('its signature is malformed')
                times[n] = int(t[n])
        self.expires = times.get('x')
        if len(times) == 2 and times['x'] <= times['t']:
            raise NotProven('its signature is malformed')
        self.body_hash, self.signature = _base64(t['bh']), _base64(t['b'])


def _signatures(message: bytes):
    """(the header fields, the body, From's domain, the signatures that could prove it).  NotProven if none could."""
    fields, body = _split(message)
    domain = _from_domain(fields)
    names = [n for n, _ in fields]
    for n in ONCE:
        if names.count(n) > 1:
            raise NotProven(f'it has more than one {n.title()} line')
    # the first ones are the last added, by the servers nearest to here
    found = [_Signature(f) for n, f in fields if n == 'dkim-signature']
    ours = [s for s in found if s.domain and _under(domain, s.domain)]
    fit = [s for s in ours if not s.unfit]
    if not fit:
        if ours:
            raise ours[0].unfit
        others = [s.domain for s in found if s.domain]
        raise NotProven(f'it is signed by {others[0]}, not by {domain}' if others else
                        'its signature is malformed' if found else 'it is not signed')
    return fields, body, domain, fit[:TRIED_MAX]


def lookups(message: bytes) -> list:
    """The DNS names of the keys that could prove who sent it."""
    try:
        return list(dict.fromkeys(s.key_name for s in _signatures(_split_stamp(message)[1])[3]))
    except NotProven:
        return []


# -- checking ----------------------------------------------------------------------------

def _head_line(field: bytes, relaxed: bool) -> bytes:
    """A header field as it is signed (section 3.4.1 and 3.4.2), without its line end."""
    if not relaxed:
        return field
    name, _, value = field.partition(b':')
    return name.lower() + b':' + re.sub(rb'[ \t]+', b' ', value.replace(b'\r\n', b'')).strip(b' ')


def _body(body: bytes, relaxed: bool) -> bytes:
    """The body as it is signed (sections 3.4.3 and 3.4.4)."""
    if relaxed:
        body = body.replace(b'\t', b' ')
        while b'  ' in body:            # not a regular expression, whose pieces take a hundred times the body's memory
            body = body.replace(b'  ', b' ')
        body = body.replace(b' \r\n', b'\r\n')
        body = body[:-1] if body.endswith(b' ') else body
    end, step = len(body), 1 << 20
    while step:         # whole empty lines at the end only, many at a time first
        while body.endswith(b'\r\n' * step, 0, end):
            end -= 2 * step
        step >>= 1
    return body[:end] + b'\r\n' if end or not relaxed else b''


def _signed_head(fields, s: _Signature) -> bytes:
    """What the signature is made over (section 3.7): the named fields, each name taking the lowest one left, a name
    with none left taking nothing; then the signature's own field with b= emptied."""
    left = {}
    for n, f in fields:
        if f is not s.field:
            left.setdefault(n, []).append(f)
    out = [_head_line(left[n].pop(), s.head_relaxed) + b'\r\n' for n in s.signed if left.get(n)]
    name, _, value = s.field.partition(b':')
    own = name + b':' + re.sub(rb'(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*', rb'\1\2', value)
    return b''.join(out) + _head_line(own, s.head_relaxed)


def der(data: bytes, at: int = 0):
    """One DER item: (tag, its contents, the index after it)"""
    if len(data) < at + 2:
        raise ValueError('cut short')
    tag, n = data[at], data[at + 1]
    at += 2
    if n > 0x80:
        size, at = n & 0x7f, at + (n & 0x7f)
        n = int.from_bytes(data[at - size:at], 'big')
        if size > 3 or len(data) < at or n < 0x80 or n >> (8 * size - 8) == 0:
            raise ValueError('bad length')
    elif n == 0x80:
        raise ValueError('bad length')
    if len(data) < at + n:
        raise ValueError('cut short')
    return tag, data[at:at + n], at + n


def _rsa_key(data: bytes):
    """(modulus, exponent) from a SubjectPublicKeyInfo, or from the bare RSAPublicKey that RFC 6376 also allows"""
    def only(tag, d):
        t, inside, end = der(d)
        if t != tag or end != len(d):
            raise ValueError
        return inside
    try:
        inside = only(0x30, data)
        if inside.startswith(_RSA_ALGORITHM):
            bits = only(0x03, inside[len(_RSA_ALGORITHM):])
            if bits[:1] != b'\0':
                raise ValueError
            inside = only(0x30, bits[1:])
        tag, n, end = der(inside)
        if tag != 0x02:
            raise ValueError
        e = only(0x02, inside[end:])
        # neither negative nor with zeros before it
        if any(not x or x[0] & 0x80 or (x[0] == 0 and not x[1:2] > b'\x7f') for x in (n, e)):
            raise ValueError
    except ValueError:
        raise NotProven('its key is malformed')
    n, e = int.from_bytes(n, 'big'), int.from_bytes(e, 'big')
    if not 1024 <= n.bit_length() <= 4096:
        raise NotProven(f'its key has {n.bit_length()} bits, not 1024 to 4096')
    if n % 2 == 0 or e % 2 == 0 or not 3 <= e < 1 << 32:
        raise NotProven('its key is malformed')
    return n, e


def rsa_verify(n: int, e: int, digest: bytes, signature: bytes) -> bool:
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 section 8.2.2): the whole padded block is made here and compared, so
    nothing in it is read from the signature."""
    size = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, 'big')
    if len(signature) != size or s >= n:
        return False
    info = _SHA256_INFO + digest
    return pow(s, e, n).to_bytes(size, 'big') == b'\x00\x01' + b'\xff' * (size - 3 - len(info)) + b'\x00' + info


def _public_key(record: str, s: _Signature):
    t = _tags(record)
    if 'v' in t and (t['v'] != 'DKIM1' or next(iter(t)) != 'v'):
        raise NotProven('its key is malformed')
    flags = _list(t.get('t', ''))
    if t.get('k', 'rsa').lower() != 'rsa' or 'sha256' not in _list(t.get('h', 'sha256')) \
            or not {'*', 'email'} & set(_list(t.get('s', '*'))) or ('s' in flags and s.identity != s.domain):
        raise NotProven('its key is not for this')
    if 'y' in flags:
        raise NotProven(f'{s.domain} says it is only testing its signatures')
    if not t.get('p'):
        raise NotProven(f'{s.domain} has withdrawn the key')
    return _rsa_key(_base64(t['p']))


_PART_TYPE = re.compile(rb'(?i)(?:\A|(?<=[\r\n]))content-type[ \t]*:[^\r\n]*(?:(?:\r\n|\r|\n)[ \t][^\r\n]*)*')
_LOOSE_BOUNDARY = re.compile(rb'(?i)boundary[^=\r\n]{0,20}=\s*(?:"(?:[^"]{0,70}[ \t]|[^"]{71})|[^";\s]{1,70}[ \t]+[^;\s]|[^";\s]{71})')


def _laid_out(fields, body: bytes, signed: list) -> bool:
    """Whether the message can be read in one way only.  Its layout is told by two fields that many senders leave
    unsigned.  Changed on the way, they could make a stranger's words, quoted somewhere in the text, all that is
    shown.  So unsigned they are believed if the text bears them out."""
    names = [n for n, _ in fields]
    # taken apart as it will be when it is shown (mail.py)
    head = message_from_bytes(b''.join(f + b'\r\n' for n, f in fields if n.startswith('content-')) + b'\r\n', policy=Policy())
    if head.get_content_maintype() in ('multipart', 'message'):
        # white space may be added inside a boundary on the way, and then it is not the line between the parts any more.  Nor may
        # one be longer than 70 letters
        for field in [f for n, f in fields if n == 'content-type'] + _PART_TYPE.findall(body):
            if _LOOSE_BOUNDARY.search(field):
                return False
    if 'content-type' in names and 'content-type' not in signed:
        if head.get_content_maintype() == 'multipart':
            if head.get_content_subtype() not in ('mixed', 'alternative', 'related', 'signed', 'report'):
                return False        # in a digest, say, the first lines of a part are headers of something else
            # the first line and the last are its boundary's: there is nothing before the parts, nor after
            line, text = b'--' + (head.get_boundary() or '').encode(), body.strip(b'\r\n')
            text = re.sub(rb'\AThis is a multi-?part message in MIME format\.\r\n', b'', text).lstrip(b'\r\n')
            return text.partition(b'\r\n')[0].rstrip(b' \t') == line and text.rpartition(b'\r\n')[2].rstrip(b' \t') == line + b'--'
        if head.get_content_type() != 'text/plain' or not re.fullmatch(
                r'us-ascii|utf-8|iso-8859-[0-9]{1,2}|windows-125[0-9]', head.get_content_charset('utf-8')):
            return False
    if 'content-disposition' in names and 'content-disposition' not in signed and head.get_content_disposition() != 'inline':
        return False            # an attachment's words are not shown
    if 'content-transfer-encoding' in names and 'content-transfer-encoding' not in signed:
        how = _value(next(f for n, f in fields if n == 'content-transfer-encoding')).strip(_WS).lower()
        if how == 'base64':
            return re.search(rb'[^A-Za-z0-9+/=\r\n]', body) is None
        if how == 'quoted-printable':
            # nor is anything encoded that needs it not: in plain text, the =31 of "to=31415926" would become a 1.  Many
            # programs do it to a line that begins with From or a dot, which servers used to change
            body = re.sub(rb'(?:\A|(?<=\r\n))=(?:46rom |2E)', b'', body)
            return re.search(rb'[^\x00-\x7f]|=(?![0-9A-Fa-f]{2}|[ \t]*\r\n|[ \t]*\Z)|'
                             rb'=(?!3[Dd]|(?:20|09)[ \t]*(?:=?\r\n|\Z))(?:[2-6][0-9A-Fa-f]|7[0-9A-Ea-e])', body) is None
        return how in ('7bit', '8bit', 'binary')        # the standard library knows others, and decodes them
    return True


def _verify(fields, body_hash, body, s: _Signature, noted: dict):
    if 'subject' in (n for n, _ in fields) and 'subject' not in s.signed:
        raise NotProven('its signature does not cover the subject')
    if s.expires is not None and s.expires < noted['at']:
        raise NotProven('its signature had run out')
    record = noted['keys'].get(s.key_name)
    if not isinstance(record, str):
        raise NotProven(f'the key of {s.domain} could not be looked up')
    if not record:
        raise NotProven(f'{s.domain} has no such key')
    n, e = _public_key(record, s)
    digest = hashlib.sha256(_signed_head(fields, s)).digest()
    if not rsa_verify(n, e, digest, s.signature) or body_hash(s.body_relaxed) != s.body_hash:
        raise NotProven(f'it was changed on the way, or {s.domain} did not sign it')
    if not _laid_out(fields, body, s.signed):
        raise NotProven(f'{s.domain} did not sign how it is laid out')


def prove(raw: bytes) -> str:
    """The domain that signed a stored message, or NotProven."""
    noted, message = _split_stamp(raw)
    fields, body, _, signatures = _signatures(message)
    if noted is None:
        raise NotProven('it came before senders were checked')
    why, hashes = None, {}

    def body_hash(relaxed: bool) -> bytes:
        if relaxed not in hashes:
            hashes[relaxed] = hashlib.sha256(_body(body, relaxed)).digest()
        return hashes[relaxed]
    for s in signatures:
        try:
            _verify(fields, body_hash, body, s, noted)
            return s.domain
        except NotProven as e:
            why = why or e
    raise why


def check(raw: bytes) -> tuple:
    """(domain, '') when it is proven to come from there, or ('', why not).  Never raises: a message has to be shown
    whatever is wrong with it."""
    try:
        return prove(raw), ''
    except NotProven as e:
        return '', str(e)
    except Exception:
        return '', 'it could not be checked'
