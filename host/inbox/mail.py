"""Showing a message as plain text in a terminal.  Nothing in it is run, fetched or trusted."""

import html
import html.parser
import re
import unicodedata
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import parsedate_to_datetime

from . import dkim

HTML_MAX = 2 << 20              # of a page that is turned into words
PARTS_MAX = 1000
LINES_MAX = 20000               # that could each be a header or a part's edge, which take much more memory than they are long

_AS_IT_CAME = policy.compat32.clone(linesep='\r\n', max_line_length=None, mangle_from_=False)
_SKIP = {'script', 'style', 'title', 'template'}     # not the head, whose end may be left out
_BREAK = {'p', 'div', 'br', 'tr', 'li', 'h1', 'h2', 'h3', 'h4', 'table', 'blockquote'}


def safe(text: str) -> str:
    """Text that cannot steer the terminal: no control characters but line ends and tabs, and none of the
    invisible ones that reorder or hide what is read."""
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    return ''.join(c if c in '\n\t' or unicodedata.category(c) not in ('Cc', 'Cf', 'Cs', 'Co') else
                   ('' if unicodedata.category(c) == 'Cf' else '?') for c in text)


def line(text) -> str:
    return re.sub(r'\s+', ' ', safe(str(text or ''))).strip()


class _Text(html.parser.HTMLParser):
    """The words of a page, with each link's real address after its text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip, self.links = [], 0, []

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self.skip += 1
        elif tag in _BREAK:
            self.out.append('\n')
        elif tag == 'a':
            self.links.append(re.sub(r'\s+', ' ', dict(attrs).get('href') or ''))
        elif tag == 'img' and dict(attrs).get('alt'):
            self.out.append(re.sub(r'\s+', ' ', f'[picture: {dict(attrs)["alt"]}]'))

    def handle_endtag(self, tag):
        if tag in _SKIP:
            self.skip = max(0, self.skip - 1)
        elif tag in _BREAK:
            self.out.append('\n')
        elif tag == 'a' and self.links:
            href = self.links.pop()
            if href:
                self.out.append(f' <{href}>')

    def handle_data(self, data):
        if not self.skip:
            self.out.append(re.sub(r'\s+', ' ', data))


def html_text(source: str) -> str:
    p = _Text()
    p.feed(source[:HTML_MAX])
    p.close()
    lines = '\n'.join(x.strip(' ') for x in ''.join(p.out).split('\n'))
    return re.sub(r'\n{2,}', '\n\n', lines).strip() + ('\n\n[the rest is not shown]' if len(source) > HTML_MAX else '')


def parse(raw: bytes):
    """The message, its headers cut to a length that can be handled.  One that the standard library cannot take apart is
    a message with no headers, whose text is all that came: whatever a stranger sends, it can be shown."""
    try:
        for edge in (rb'--', rb'[!-9;-~]+:'):       # after either end of a line, as the library has it
            if sum(1 for _ in re.finditer(rb'(?:\A|(?<=[\r\n]))' + edge, raw)) > LINES_MAX:
                raise ValueError('too many parts')
        # a space on an empty line changes no signature, and the library would take what comes after for a header
        head, end, text = raw.partition(b'\r\n\r\n')
        raw = head + end + re.sub(rb'(?:\A|(?<=[\r\n]))[ \t]+(?=\r\n)', b'', text)
        msg = message_from_bytes(raw, policy=dkim.Policy())
        for i, part in enumerate(msg.walk()):
            if i > PARTS_MAX:
                raise ValueError('too many parts')
            part.get_content_type(), part.get_content_disposition()
            if not part.is_multipart() and str(part['content-transfer-encoding']).strip().lower() == 'quoted-printable':
                # white space at the end of a line was added on the way (RFC 2045 section 6.7), and hides a line that goes on
                part._payload = re.sub(r'(?<![ \t])[ \t]+(?=\r?\n|\Z)', '', part._payload)
        return msg
    except Exception:
        whole = EmailMessage(policy=dkim.Policy())
        whole.set_content(safe(raw[:HTML_MAX].decode('utf-8', 'replace')))
        return whole


def _header(msg, name: str) -> str:
    try:
        return line(msg[name])
    except Exception:           # the standard library raises many things on malformed headers
        return '(unreadable)'


def summary(raw: bytes) -> dict:
    msg = parse(raw)
    try:
        date = parsedate_to_datetime(str(msg['Date'])).strftime('%Y-%m-%d %H:%M')
    except Exception:
        date = ''
    proven, why = dkim.check(raw)
    return {'from': _header(msg, 'From'), 'to': _header(msg, 'Delivered-To'), 'subject': _header(msg, 'Subject'),
            'date': date, 'proven': proven, 'why': line(why)}


def origin(s: dict) -> str:
    """What is known about who sent a message, from its summary: the one thing in it the sender did not write"""
    return f'really from {s["proven"]}' if s['proven'] else f'not proven: {s["why"]}'


def _parts(raw: bytes):
    """Each part that holds no others.  A message within the message is one: its words are somebody else's."""
    left = [parse(raw)]
    while left:
        part = left.pop()
        if part.is_multipart() and part.get_content_maintype() != 'message':
            left += reversed(part.get_payload())
        else:
            yield part


def _bytes(part) -> bytes:
    if part.is_multipart():
        try:
            return b'\r\n'.join(p.as_bytes(policy=_AS_IT_CAME) for p in part.get_payload())
        except Exception:       # as with a header
            return b'This one could not be taken out. It is in the message as it came.\r\n'
    return part.get_payload(decode=True) or b''


def _content(part) -> str:
    try:
        text = part.get_content()
        return text if isinstance(text, str) else ''
    except Exception:
        return (part.get_payload(decode=True) or b'').decode('utf-8', 'replace')


def attachments(raw: bytes) -> list:
    """[(name, type, bytes)]"""
    out = []
    for part in _parts(raw):
        try:
            name = part.get_filename()
        except Exception:
            name = None
        message = part.get_content_maintype() == 'message'
        if name or not _is_words(part):
            out.append((line(name) or f'attachment-{len(out) + 1}' + '.eml' * message, part.get_content_type(), _bytes(part)))
    return out


def headers(raw: bytes) -> list:
    """[(name, value)] of the ones worth showing"""
    msg = parse(raw)
    return [(n, _header(msg, n)) for n in ('From', 'To', 'Delivered-To', 'Date', 'Subject')]


def _is_words(part) -> bool:
    return part.get_content_type() in ('text/plain', 'text/html') and part.get_content_disposition() != 'attachment'


def _bodies(part, as_page: bool) -> list:
    """[(whether it is a page, its text)] of what the message says, in its order.  Only what the sender calls the same thing
    twice is shown once: as a page, or in plain text if that has any words.  Unless it is that, first plain and then as a page, all of
    it is shown: what a message is called may have been changed on the way (dkim.py)."""
    if not part.is_multipart() or part.get_content_maintype() == 'message':
        return [(part.get_content_type() == 'text/html', _content(part))] if _is_words(part) else []
    ways = [_bodies(p, as_page) for p in part.get_payload()]
    if part.get_content_subtype() == 'alternative':
        told = [w for w in ways if any(text.strip() for _, text in w)]
        if [any(page for page, _ in w) for w in told] == [False, True]:
            ways = [told[as_page]]
    return sum(ways, [])


def body(raw: bytes) -> str:
    """The words of the message."""
    return safe('\n\n'.join(html_text(text) if page else text for page, text in _bodies(parse(raw), False))).strip()


def page(raw: bytes) -> str:
    """The message's own HTML, or '' if it has none.  Unsafe: show it only where nothing runs and nothing is
    fetched.  What a browser may look up or connect to whatever the page's policy says is renamed, and so is what
    holds another page."""
    parts = _bodies(parse(raw), True)
    if not any(page for page, _ in parts):
        return ''
    whole = '\n<hr>\n'.join(text if page else f'<pre>{html.escape(text)}</pre>' for page, text in parts if page or text.strip())
    return re.sub('<(?=link|meta|i?frame|object|embed|portal|fencedframe)', '<x-', whole, flags=re.IGNORECASE)


def text(raw: bytes) -> str:
    """The message as the terminal should show it."""
    head = [f'{n}: {v}' for n, v in headers(raw)]
    files = [f'[attachment: {n}, {t}, {len(d)} bytes]' for n, t, d in attachments(raw)]
    return safe('\n'.join(head) + f'\n({origin(summary(raw))})\n\n'
                + (body(raw) or '(no text)') + ('\n\n' + '\n'.join(files) if files else '')) + '\n'
