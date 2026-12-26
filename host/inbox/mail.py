"""Showing a message as plain text in a terminal.  Nothing in it is run, fetched or trusted."""

import html.parser
import re
import unicodedata
from email import message_from_bytes, policy
from email.utils import parsedate_to_datetime

from . import dkim

_SKIP = {'script', 'style', 'head', 'title', 'template'}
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
            self.links.append(dict(attrs).get('href') or '')
        elif tag == 'img' and dict(attrs).get('alt'):
            self.out.append(f'[picture: {dict(attrs)["alt"]}]')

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
    p.feed(source)
    p.close()
    return re.sub(r'\n\s*\n\s*', '\n\n', re.sub(r' *\n *', '\n', ''.join(p.out))).strip()


def parse(raw: bytes):
    return message_from_bytes(raw, policy=policy.default)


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


def _content(part) -> str:
    try:
        text = part.get_content()
        return text if isinstance(text, str) else ''
    except Exception:
        return (part.get_payload(decode=True) or b'').decode('utf-8', 'replace')


def attachments(raw: bytes) -> list:
    """[(name, type, bytes)]"""
    out = []
    for part in parse(raw).walk():
        try:
            name = part.get_filename()
        except Exception:
            name = None
        if part.is_multipart() or not (name or part.get_content_disposition() == 'attachment'):
            continue
        out.append((line(name) or f'attachment-{len(out) + 1}', part.get_content_type(),
                    part.get_payload(decode=True) or b''))
    return out


def headers(raw: bytes) -> list:
    """[(name, value)] of the ones worth showing"""
    msg = parse(raw)
    return [(n, _header(msg, n)) for n in ('From', 'To', 'Delivered-To', 'Date', 'Subject')]


def _bodies(raw: bytes) -> tuple:
    """([plain texts], [pages as they came])"""
    plain, pages = [], []
    for part in parse(raw).walk():
        if part.is_multipart() or part.get_content_disposition() == 'attachment':
            continue
        if part.get_content_type() == 'text/plain':
            plain.append(_content(part))
        elif part.get_content_type() == 'text/html':
            pages.append(_content(part))
    return plain, pages


def body(raw: bytes) -> str:
    """The words of the message: its plain text, or its page as text if it has none."""
    plain, pages = _bodies(raw)
    return safe('\n\n'.join(plain if any(p.strip() for p in plain) else map(html_text, pages))).strip()


def page(raw: bytes) -> str:
    """The message's own HTML, or '' if it has none.  Unsafe: show it only where nothing runs and nothing is
    fetched.  <link> and <meta> are renamed, because a browser may look up or connect to what they name
    whatever the page's policy says."""
    return re.sub('<(?=link|meta)', '<x-', '\n<hr>\n'.join(_bodies(raw)[1]), flags=re.IGNORECASE)


def text(raw: bytes) -> str:
    """The message as the terminal should show it."""
    head = [f'{n}: {v}' for n, v in headers(raw)]
    files = [f'[attachment: {n}, {t}, {len(d)} bytes]' for n, t, d in attachments(raw)]
    return safe('\n'.join(head) + f'\n({origin(summary(raw))})\n\n'
                + (body(raw) or '(no text)') + ('\n\n' + '\n'.join(files) if files else '')) + '\n'
