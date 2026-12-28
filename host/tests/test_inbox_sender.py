"""The inbox's sender check (inbox/dkim.py, inbox/lookup.py): signatures made here with a made-up key, the examples of
RFC 6376 and RFC 8463, a name server of our own, and the way from the door to the screen.

  python3 -m unittest tests.test_inbox_sender
"""

import base64
import hashlib
import json
import os
import random
import re
import smtplib
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

from inbox import client, dkim, lookup, mail, seal, server
from inbox.store import MailStore, origin
from inbox.watch import DnsError
from tests.test_inbox import DOMAIN, Running

# a made-up RSA key of 1024 bits, for these tests only
N = int('bb5b3bf12c13143ad3633fc749fe2d4e42911d1fddf6380aa8d76a4efd17980e60863291ae096fe07292b6561ddf61c6b3f3d20aa9ed076e'
        '02035289107b31d1a46abb225818e6166a8de088ccda4138bf89c337776d31dbfc2e93855bb11f377acbf58c9012ad13acfedc0738b7af'
        '6892f26b3f6c50ff8428858cf8141fa95d', 16)
D = int('1d49ccdc0dbcc9cbcc61d6858bee9d1c7fd1799112bcbbd406c2ee0e7d082430132cc758f8b0e6f95a4fcf0b354e4755ada9eeead5d784f2'
        'd083be7248ce49622cbb5bb206a9c07e49358ec5b22b29880b63541b6fecba96ced04d17a624d35b63da43c217611a0e745c49f1f47b60'
        '9d1fcc5ee0cad74bed026b605117c695e1', 16)
E = 65537
AT = 1_800_000_000
SHA256 = bytes.fromhex('3031300d060960864801650304020105000420')


def tlv(tag: int, data: bytes) -> bytes:
    n = len(data)
    size = bytes([n]) if n < 128 else bytes([0x80 + (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8,
                                                                                             'big')
    return bytes([tag]) + size + data


def number(n: int) -> bytes:
    return tlv(2, n.to_bytes(n.bit_length() // 8 + 1, 'big'))


def public(n=N, e=E) -> bytes:
    """A SubjectPublicKeyInfo"""
    return tlv(0x30, bytes.fromhex('300d06092a864886f70d0101010500') + tlv(3, b'\0' + tlv(0x30, number(n) + number(e))))


def record(n=N, e=E, tags='v=DKIM1; k=rsa; ', der=None) -> str:
    return tags + 'p=' + base64.b64encode(der or public(n, e)).decode()


KEY = record()


def rsa_sign(data: bytes, pad: bytes = None) -> bytes:
    tail = b'\0' + SHA256 + hashlib.sha256(data).digest()
    block = pad if pad is not None else b'\0\1' + b'\xff' * (128 - 2 - len(tail)) + tail
    return pow(int.from_bytes(block, 'big'), D, N).to_bytes(128, 'big')


def canon(field: bytes, how: str) -> bytes:
    if how == 'simple':
        return field
    name, value = field.split(b':', 1)
    return name.lower() + b':' + b' '.join(value.split())


def canon_body(body: bytes, how: str) -> bytes:
    lines = body.split(b'\r\n')
    if how == 'relaxed':
        lines = [re.sub(rb'[ \t]+', b' ', x).rstrip(b' ') for x in lines]
    while lines and not lines[-1]:
        lines.pop()
    return b''.join(x + b'\r\n' for x in lines) or (b'\r\n' if how == 'simple' else b'')


def signed(head: bytes, body: bytes, c='relaxed/relaxed', d='github.com', s='sel', h='From:To:Subject:Date', extra='',
           a='rsa-sha256', v='1', field=None, sign=rsa_sign) -> bytes:
    """The message with a signature on top.  Headers are one field each, lines ended by CR LF."""
    how = (c + '/simple').split('/')
    bh = base64.b64encode(hashlib.sha256(canon_body(body, how[1])).digest()).decode()
    own = (field or f'DKIM-Signature: v={v}; a={a}; c={c}; d={d}; s={s};\r\n\th={h}; {extra}\r\n bh={bh};\r\n b=').encode()
    fields, out = re.findall(rb'[^\r\n]+(?:\r\n[ \t][^\r\n]*)*(?=\r\n)', head), b''
    for name in h.lower().split(':'):
        for f in reversed(fields):
            if f.split(b':')[0].strip().lower() == name.strip().encode():
                out += canon(f, how[0]) + b'\r\n'
                fields.remove(f)
                break
    sig = base64.b64encode(sign(out + canon(own, how[0]))).decode()
    return own + '\r\n\t'.join(re.findall('.{1,60}', sig)).encode() + b'\r\n' + head + b'\r\n' + body


HEAD = (b'From: "GitHub" <noreply@github.com>\r\nTo: me@mail.example\r\nSubject: [GitHub]  Reset\r\n your password\r\n'
        b'Date: Fri, 25 Dec 2026 10:00:00 +0000\r\nX-Other: 1\r\n')
BODY = b'Hello,\r\n\r\nthe  link \t\r\nis here.\r\n'
NAME = 'sel._domainkey.github.com'
TRACE = f'Return-Path: <a@b>\r\nDelivered-To: <me@{DOMAIN}>\r\nReceived: from x ([::1])\r\n\tby y; z\r\n'.encode()


def kept(message: bytes, keys=None, at=AT) -> bytes:
    """As the server keeps it"""
    return dkim.stamp(at, {NAME: KEY} if keys is None else keys) + TRACE + message


class Checking(unittest.TestCase):
    def proven(self, message, domain='github.com', keys=None, at=AT):
        self.assertEqual(dkim.check(kept(message, keys, at)), (domain, ''))

    def refused(self, message, why, keys=None, at=AT):
        self.assertRegex(dkim.check(kept(message, keys, at))[1], why)
        self.assertEqual(dkim.check(kept(message, keys, at))[0], '')

    def test_every_canonicalisation(self):
        for c in ('simple/simple', 'simple/relaxed', 'relaxed/simple', 'relaxed/relaxed', 'simple', 'relaxed'):
            for body in (BODY, b'', b'\r\n', b'\r\n\r\n\r\n', b'x', b'x\r\n\r\n\r\n', b' \t\r\n', b' ',
                         b'x \r\n \r\n\t\r\n', b'\r\n\r\nx\r\n', b'a\nb\rc\r\n', b'x\n\r\n\r\n', b'x\r\r\n',
                         bytes(range(256)) + b'\r\n'):
                with self.subTest(c=c, body=body):
                    self.proven(signed(HEAD, body, c))

    def test_what_may_change_on_the_way(self):
        relaxed = signed(HEAD, BODY)
        for a, b in ((b'the  link \t', b'the link'), (b'is here.\r\n', b'is here.\r\n\r\n\r\n'),
                     (b'From: "', b'FROM:   "'), (b'Reset\r\n your', b'Reset your'), (b'X-Other: 1', b'X-Other: 2')):
            with self.subTest(a=a):
                self.assertIn(a, relaxed)
                self.proven(relaxed.replace(a, b, 1))
        simple = signed(HEAD, BODY, 'simple/simple')
        self.proven(simple + b'\r\n\r\n')
        for a, b in ((b'the  link \t', b'the link'), (b'From: "', b'From:  "'), (b'Reset\r\n your', b'Reset your')):
            self.refused(simple.replace(a, b, 1), 'changed on the way')
        self.refused(relaxed.replace(b'the  link', b'thelink'), 'changed on the way')
        self.refused(relaxed.replace(b'Hello,\r\n\r\n', b'Hello,\r\n'), 'changed on the way')

    def test_layout_headers_added_or_changed_unsigned(self):
        head = HEAD + b'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n'
        m = signed(head, BODY)
        self.proven(m)
        for how in (b'8bit', b'BINARY'):
            self.proven(m.replace(b'7bit', how))
        for how in (b'x-uuencode', b'uue', b'base64', b'base64 (x)', b'"base64"', b'(x) base64', b'7bit; base64', b''):
            self.refused(m.replace(b'7bit', how), 'laid out')
        self.proven(m.replace(b'7bit', b'quoted-printable'))        # nothing in it that would be read otherwise
        for body in (b'a = b\r\n', b'caf\xc3\xa9\r\n', b'=C3=A9 =x\r\n'):
            self.refused(signed(head.replace(b'7bit', b'quoted-printable'), body), 'laid out')
        self.proven(signed(head.replace(b'7bit', b'quoted-printable'), b'caf=C3=A9 =3D =\r\nx =  \r\ny=20\r\nz=20=\r\n'))
        for body in (b'to=31415926\r\n', b'a=20b\r\n', b'x=4\r\n', b'=7e\r\n'):       # it would be read as something else
            self.refused(signed(head.replace(b'7bit', b'quoted-printable'), body), 'laid out')
        self.refused(m.replace(b'Content-Type', b'Content-Disposition: attachment\r\nContent-Type'), 'laid out')
        self.proven(m.replace(b'Content-Type', b'Content-Disposition: inline\r\nContent-Type'))
        self.proven(signed(head.replace(b'7bit', b'base64'), b'aGVsbG8=\r\n'))
        # a second one on top, where the first is signed
        own = b'Content-Disposition: inline\r\n'
        self.refused(b'Content-Disposition: attachment\r\n' + signed(HEAD + own, BODY, h='From:To:Subject:Date:Content-Disposition'),
                     'more than one Content-Disposition')
        parts = b'--b\r\n\r\nWarning: x.\r\n\r\nBye\r\n--b--\r\n'
        m = signed(HEAD + b'Content-Type: multipart/mixed; boundary=b\r\n', parts)
        self.proven(m)
        self.refused(m.replace(b'/mixed', b'/digest'), 'laid out')

    def test_words_about_a_boundary(self):
        words = b'boundary=foo and not boundary="foo bar"\r\n'
        self.proven(signed(HEAD + b'Content-Type: text/plain\r\n', words, h='From:To:Subject:Date:Content-Type'))
        self.proven(signed(HEAD, words))
        for n, inner in enumerate((b'boundary=c', b'boundary="c d"', b'boundary=c d', b'\r\n\tboundary="c d"', b'boundary=' + b'c' * 71)):
            m = signed(HEAD + b'Content-Type: multipart/mixed; boundary=b\r\n', b'--b\r\n\r\n' + words + b'--b\r\nContent-Type: multipart/mixed; '
                       + inner + b'\r\n\r\n--c\r\n\r\nx\r\n--c--\r\n--b--\r\n', h='From:To:Subject:Date:Content-Type')
            (self.refused(m, 'laid out') if n else self.proven(m))

    def test_white_space_added_on_the_way(self):
        """It changes no signature, so it must change nothing that is shown."""
        def shown(m):
            self.proven(m)
            s = mail.summary(kept(m))
            return s['subject'], s['date'], mail.body(kept(m)), mail.attachments(kept(m))
        many, how = b' ' * 3000, 'From:To:Subject:Date:Content-Type'
        m = signed(HEAD.replace(b'[GitHub]', b'Not paid: $900'), BODY)
        for a, b in ((b'$900', b'$900' + many), (b'$900', b'$900\r\n ' + many), (b'Date:', b'Date:' + many)):
            self.assertEqual(shown(m.replace(a, b, 1)), shown(m))
        parts = (b'--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nWarning: not from us.\r\n\r\nPay here.\r\n--b\r\n'
                 b'Content-Type: text/plain\r\nContent-Disposition: attachment; filename=x.txt\r\n\r\nNot ours.\r\n--b--\r\n')
        m = signed(HEAD + b'Content-Type: multipart/mixed; boundary=b\r\n', parts, h=how)
        self.assertEqual((shown(m)[2], len(shown(m)[3])), ('Warning: not from us.\n\nPay here.', 1))
        for a, b in ((b'utf-8\r\n\r\n', b'utf-8\r\n \t\r\n'), (b'Disposition: att', b'Disposition: ' + many + b'att'),
                     (b'x.txt\r\n\r\n', b'x.txt\r\n \r\n'), (b'us.\r\n\r\n', b'us.\r\n  \r\n'), (b'--b\r\n', b'--b  \r\n')):
            self.assertIn(a, m)
            self.assertEqual(shown(m.replace(a, b)), shown(m), a)
        qp = signed(HEAD + b'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n',
                    b'Transfer 1=\r\n00 dollars =3D=\r\n b\r\n', h=how + ':Content-Transfer-Encoding')
        self.assertEqual(shown(qp)[2], 'Transfer 100 dollars = b')
        self.assertEqual(shown(qp.replace(b'=\r\n', b'= \t\r\n')), shown(qp))
        for line in (b'"a b"', b'a b', b'\r\n "a b"'):
            two = parts.replace(b'--b', b'--a b')
            self.refused(signed(HEAD + b'Content-Type: multipart/mixed; boundary=' + line + b'\r\n', two, h=how), 'laid out')
            inside = b'--q\r\nContent-Type: multipart/mixed; boundary=' + line + b'\r\n\r\n' + two + b'--q--\r\n'
            self.refused(signed(HEAD + b'Content-Type: multipart/mixed; boundary=q\r\n', inside, h=how), 'laid out')
        odd = signed(HEAD + b'Content-Type: multipart/mixed; boundary=b\r\n', parts.replace(b'utf-8\r\n', b'utf-8\n'), h=how)
        self.assertEqual(shown(odd.replace(b'utf-8\n\r\n', b'utf-8\n \r\n')), shown(odd))

    def test_what_ordinary_programs_write(self):
        qp = HEAD + b'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n'
        self.proven(signed(qp, b'=46rom now on\r\n=2E\r\n=2Eprofile caf=C3=A9\r\n=46rom us\r\n'))
        for body in (b'=46or\r\n', b'x =46rom us\r\n', b'a=2Eb\r\n', b'=2F\r\n'):
            self.refused(signed(qp, body), 'laid out')
        for first in (b'This is a multi-part message in MIME format.', b'This is a multipart message in MIME format.'):
            for kind in (b'mixed', b'alternative', b'related', b'signed', b'report'):
                head = HEAD + b'Content-Type: multipart/' + kind + b'; boundary=b\r\n'
                self.proven(signed(head, first + b'\r\n\r\n--b\r\n\r\nx\r\n--b--\r\n'))
            self.refused(signed(head, first + b' Pay me.\r\n\r\n--b\r\n\r\nx\r\n--b--\r\n'), 'laid out')

    def test_changing_any_signed_part(self):
        for c in ('relaxed/relaxed', 'simple/simple'):
            m = signed(HEAD, BODY, c, extra='t=1799999000; x=1800001000; i=@github.com;')
            for a, b in ((b'noreply@', b'noreply2@'), (b'"GitHub"', b'"Github"'), (b'To: me', b'To: you'),
                         (b'Reset', b'Rest'), (b'10:00:00', b'11:00:00'), (b'is here', b'was here'),
                         (b'x=1800001000', b'x=1900001000'), (b'h=From:To:Subject:Date', b'h=From:Subject:Date'),
                         (b't=1799999000', b't=1799999001')):
                with self.subTest(c=c, a=a):
                    self.assertIn(a, m)
                    self.refused(m.replace(a, b, 1), 'changed on the way')
            at = m.index(b'\r\n b=') + 5
            for i in range(at, at + 60, 7):
                bad = m[:i] + (b'A' if m[i:i + 1] != b'A' else b'B') + m[i + 1:]
                self.refused(bad, 'changed on the way')
            self.refused(m, 'changed on the way', {NAME: record(N + 2)})

    def test_headers_added_above_the_signed_ones(self):
        """The signature stays good, since names are taken from the bottom; what is shown is the top one."""
        m = signed(HEAD, BODY)
        for name in ('From', 'Subject', 'To', 'Date', 'Content-Type', 'MIME-Version', 'Reply-To', 'subject', 'FROM'):
            with self.subTest(name=name):
                line = f'{name}: evil@evil.example\r\n'.encode()
                if name in ('Content-Type', 'MIME-Version', 'Reply-To'):
                    line *= 2
                self.refused(line + m, 'more than one')
                self.refused(m.replace(b'\r\n\r\n', b'\r\n' + line + b'\r\n', 1), 'more than one')

    def test_from_and_subject_must_be_covered(self):
        self.refused(signed(HEAD, BODY, h='To:Subject:Date'), 'cover the From')
        self.refused(signed(HEAD, BODY, h='From:To:Date'), 'cover the subject')
        self.proven(signed(HEAD.replace(b'Subject', b'X-Subject'), BODY))
        self.refused(b'Subject: added\r\n' + signed(HEAD.replace(b'Subject', b'X-Subject'), BODY, h='From:To:Date'),
                     'cover the subject')
        self.proven(signed(HEAD, BODY, h='From:From:Subject:Subject:To:Nothing:Date'))
        self.proven(signed(HEAD, BODY, h='from : to : SUBJECT'))
        self.refused(signed(HEAD.replace(b'From:', b'X-From:'), BODY), 'no From line')

    def test_line_ends_that_other_programs_read_as_new_headers(self):
        m = signed(HEAD, BODY)
        for odd in (b'\n', b'\r', b'\n\n', b'\x0b', b'\x0c', b'\x00', b'\x1c', b'\r\n\x00'):
            with self.subTest(odd=odd):
                bad = m.replace(b'X-Other: 1', b'X-Other: 1' + odd + b'Subject: evil' + odd + b'evil words')
                self.refused(bad, 'malformed')
        for line in (b'no colon here', b'Sub ject: x', b': x', b'Subject : x', b'S\xc3\xa9: x', b'From me'):
            with self.subTest(line=line):
                self.refused(m.replace(b'X-Other: 1', line), 'malformed')
                self.refused(line + b'\r\n' + m, 'malformed')
        self.refused(b' x\r\n' + m, 'malformed')

    def test_the_address(self):
        def head(f):
            return HEAD.replace(b'"GitHub" <noreply@github.com>', f)
        for f in (b'noreply@github.com', b'<noreply@github.com>', b'GitHub <x@mail.github.com>',
                  b'x@GitHub.COM (Git, Hub)', b'"a@evil.example, \\"b\\" <c@d>" <x@github.com>',
                  b'=?utf-8?q?Hub?= <x@github.com>', b'G\xc3\xb6 <x@github.com>',
                  b'noreply@github.com <noreply@github.com>', b'"odd one"@github.com', b'x\r\n <x@github.com>'):
            with self.subTest(f=f):
                self.proven(signed(head(f), BODY))
        for f in (b'', b'GitHub', b'a@github.com, b@evil.example', b'a@github.com <b@github.com', b'G: a@github.com;',
                  b'@github.com x', b'<a@github.com> <b@evil.example>', b'<a@github.com> b@evil.example',
                  b'<@evil.example:a@github.com>', b'a@[1.2.3.4]', b'a b@github.com', b'a@github.com.', b'a@github',
                  b'a@github..com', b'"a@github.com', b'a@g\xc3\xaethub.com', b'a@\tgithub.com', b'"' + b'\\"' * 2000):
            with self.subTest(f=f):
                self.refused(signed(head(f), BODY), 'From line')

    def test_whose_signature_counts(self):
        def m(d, sender):
            return signed(HEAD.replace(b'noreply@github.com', sender), BODY, d=d)
        def key(d):
            return {f'sel._domainkey.{d}': KEY}
        self.proven(m('github.com', b'a@mail.github.com'))
        self.proven(m('mail.github.com', b'a@mail.github.com'), 'mail.github.com', key('mail.github.com'))
        for d, sender in (('evil.example', b'a@github.com'), ('mail.github.com', b'a@github.com'),
                          ('hub.com', b'a@github.com'), ('github.com', b'a@github.com.evil.example'),
                          ('github.com', b'a@evilgithub.com')):
            with self.subTest(d=d, sender=sender):
                self.refused(m(d, sender), f'signed by {d}, not by', key(d))
        self.refused(m('com', b'a@github.com'), 'malformed', key('com'))        # one label
        self.assertEqual(dkim.lookups(m('evil.example', b'a@github.com')), [])  # and is not asked about
        # the name shown is the signer's, whatever the sender calls itself
        head = HEAD.replace(b'"GitHub" <noreply@github.com>', b'"noreply@github.com" <x@evil.example>')
        self.proven(signed(head, BODY, d='evil.example'), 'evil.example', key('evil.example'))

    def test_several_signatures(self):
        inner = signed(HEAD, BODY)
        both = signed(HEAD, BODY, d='mailer.example', s='m').split(b'\r\nFrom:')[0] + b'\r\n' + inner
        self.proven(both)
        self.assertEqual(dkim.lookups(both), [NAME])
        bad = inner.replace(b's=sel;', b's=old;', 1).split(b'\r\nFrom:')[0] + b'\r\n'
        self.proven(bad + inner, keys={NAME: KEY, 'old._domainkey.github.com': KEY})
        self.proven(bad + inner, keys={NAME: KEY, 'old._domainkey.github.com': None})
        self.assertEqual(len(dkim.lookups(b''.join(bad.replace(b's=old', b's=o%d' % i) for i in range(50)) + inner)),
                         dkim.TRIED_MAX)

    def test_signatures_that_are_refused(self):
        def tag(**kw):
            return signed(HEAD, BODY, **kw)
        for m, why in ((tag(a='rsa-sha1'), r'not checked here \(rsa-sha1\)'),
                       (tag(a='ed25519-sha256'), r'\(ed25519-sha256\)'), (tag(a='none'), 'not checked here'),
                       (tag(extra='l=5;'), 'only part of the text'),
                       (tag(extra=f'l={len(BODY)};'), 'only part of the text'),
                       (tag(extra='x=1799999999;'), 'run out'), (tag(extra='t=1800000500; x=1800000400;'), 'malformed'),
                       (tag(extra='x=soon;'), 'malformed'), (tag(extra='x=-1;'), 'malformed'),
                       (tag(extra='x=' + '9' * 5000 + ';'), 'malformed'), (tag(v='2'), 'malformed'),
                       (tag(extra='v=1;'), 'malformed'), (tag(extra='d=evil.example;'), 'malformed'),
                       (tag(extra='q=http;'), 'malformed'), (tag(extra='i=@evil.example;'), 'malformed'),
                       (tag(extra='i=@xgithub.com;'), 'malformed'), (tag(s='a/../b'), 'malformed'),
                       (tag(s='a..b'), 'malformed'), (tag(s=''), 'malformed'), (tag(s='x' * 300), 'malformed'),
                       (tag().replace(b'c=relaxed/relaxed', b'c=relaxed/none'), 'malformed'),
                       (tag().replace(b'c=relaxed/relaxed', b'c=simple/simple/simple'), 'malformed'),
                       (tag().replace(b'bh=', b'bh=!'), 'malformed'), (tag().replace(b' bh=', b' xx='), 'malformed'),
                       (tag().replace(b'v=1; ', b'; '), 'malformed'), (tag().replace(b'v=1; ', b''), 'malformed'),
                       (tag().replace(b'\r\n b=', b'\r\n b=\xc3\xa9'), 'malformed'),
                       (HEAD + b'\r\n' + BODY, 'not signed'),
                       (b'DKIM-Signature: \r\n' + HEAD + b'\r\n' + BODY, 'malformed')):
            with self.subTest(m=m[:200]):
                self.refused(m, why)
        self.proven(tag(extra='x=1800000000;'))             # at the last second
        self.proven(tag(extra='x=1700000000;'), at=1_600_000_000)      # read later than it ran out, but it came in time
        self.proven(tag(extra='i=someone=40x@mail.github.com; q=dns/txt; z=From:x|To:y; unknown=1;'))

    def test_keys(self):
        m = signed(HEAD, BODY)
        for good in (record(tags=''), record(tags='k=rsa; n=a note; '),
                     record(tags='v=DKIM1; h=sha1:sha256; s=email; t=s; '), KEY + ';',
                     KEY.replace('p=', 'p= ').replace('MIG', 'M I\tG'), record(der=tlv(0x30, number(N) + number(E)))):
            with self.subTest(good=good[:60]):
                self.proven(m, keys={NAME: good})
        for bad, why in ((None, 'could not be looked up'), (5, 'could not be looked up'), ('', 'no such key'),
                         ('v=DKIM1; p=', 'withdrawn'), ('v=DKIM1; p= ; ', 'withdrawn'), ('v=DKIM1', 'withdrawn'),
                         (record(tags='v=DKIM2; '), 'malformed'), (record(tags='k=rsa; v=DKIM1; '), 'malformed'),
                         (record(tags='k=ed25519; '), 'not for this'), (record(tags='h=sha1; '), 'not for this'),
                         (record(tags='s=other; '), 'not for this'), (record(tags='t=y; '), 'testing'),
                         (KEY + '; p=x', 'malformed'), (KEY[:-9], 'malformed'), ('p=AAAA', 'malformed'),
                         (record(der=public() + b'\0'), 'malformed'), (record(der=public()[:-1]), 'malformed'),
                         (record(n=N - 1), 'malformed'), (record(e=1), 'malformed'), (record(e=2), 'malformed'),
                         (record(e=2**32 + 1), 'malformed'), (record(n=2**1023 - 1), '1023 bits'),
                         (record(n=2**511 + 1), '512 bits'), (record(n=2**4096 + 1), '4097 bits'),
                         (record(n=2**4095 + 1), 'changed'), (record(n=2**1023 + 1), 'changed'),
                         (record(e=3), 'changed'),
                         (record(der=tlv(0x30, tlv(2, N.to_bytes(128, 'big')) + number(E))), 'malformed'),  # negative
                         (record(der=tlv(0x30, tlv(2, b'\0' + number(N)[3:]) + number(E))), 'malformed')):
            with self.subTest(bad=str(bad)[:60]):
                self.refused(m, why, {NAME: bad})
        self.refused(m, 'could not be looked up', {})
        below = signed(HEAD, BODY, extra='i=x@mail.github.com;')
        self.proven(below)
        self.refused(below, 'not for this', {NAME: record(tags='t=s; ')})

    def test_only_the_whole_padded_block_passes(self):
        """Forgeries that read the hash out of a block they did not check whole (Bleichenbacher 2006)."""
        def with_pad(make):
            def sign(data):
                block = make(SHA256 + hashlib.sha256(data).digest())
                self.assertEqual(len(block), 128)
                return rsa_sign(data, block)
            return signed(HEAD, BODY, sign=sign)
        self.proven(with_pad(lambda t: b'\0\1' + b'\xff' * 74 + b'\0' + t))
        for make in (lambda t: b'\0\1' + b'\xff' * 8 + b'\0' + t + bytes(66),
                     lambda t: b'\0\2' + b'\xff' * 74 + b'\0' + t, lambda t: b'\0\1' + b'\xff' * 73 + b'\xfe\0' + t,
                     lambda t: b'\0\0' + bytes(74) + b'\0' + t,
                     lambda t: b'\0\1' + b'\xff' * 76 + b'\0' + t.replace(b'\5\0', b'', 1).replace(
                         b'\x30\x31\x30\x0d', b'\x30\x2f\x30\x0b')):
            self.refused(with_pad(make), 'changed on the way')
        d = hashlib.sha256(b'x').digest()
        s = rsa_sign(b'x')
        self.assertTrue(dkim.rsa_verify(N, E, d, s))
        self.assertFalse(dkim.rsa_verify(N, E, d, (int.from_bytes(s, 'big') + N).to_bytes(129, 'big')))
        self.assertFalse(dkim.rsa_verify(N, E, d, b'\0' + s))
        for bad in (b'', bytes(128), b'\0' * 127 + b'\1', N.to_bytes(128, 'big'), (N - 1).to_bytes(128, 'big'),
                    b'\xff' * 128):
            self.assertFalse(dkim.rsa_verify(N, E, d, bad))

    def test_openssl_agrees(self):
        for bits in (1024, 2048, 4096):
            with tempfile.TemporaryDirectory() as d:
                key = os.path.join(d, 'k')
                try:
                    subprocess.run(['openssl', 'genrsa', '-out', key, str(bits)], check=True, capture_output=True)
                    pub = subprocess.run(['openssl', 'rsa', '-in', key, '-pubout', '-outform', 'DER'], check=True,
                                         capture_output=True).stdout
                except (OSError, subprocess.CalledProcessError) as e:
                    self.skipTest(f'no openssl: {e}')

                def sign(data):
                    return subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key], input=data, check=True,
                                          capture_output=True).stdout
                self.proven(signed(HEAD, BODY, sign=sign), keys={NAME: record(der=pub)})

    def test_too_big_or_cut_short(self):
        m = signed(HEAD, BODY)
        self.refused(b'X: ' + b'x' * dkim.HEAD_MAX + b'\r\n' + m, 'too long')
        self.refused(b'X: x\r\n' * (dkim.FIELDS_MAX + 1) + m, 'malformed')
        self.refused(m.partition(b'\r\n\r\n')[0], 'does not end')
        for raw in (b'', b'\r\n', b'\r\n\r\n', b'x', b'\r\n' + m):
            self.assertEqual(dkim.check(kept(raw))[0], '')
            self.assertEqual(dkim.check(raw)[0], '')

    def test_time_stays_in_hand(self):
        """Input made to be slow is not slow: nothing here takes more than time in proportion to its size."""
        bad = [HEAD.replace(b'"GitHub" <', x * 100000 + b' <') + b'\r\nx' for x in (b'"', b'(', b'\\"', b'<', b' ',
                                                                                    b'"\\')]
        bad += [b'From: a@b.example\r\nDKIM-Signature: ' + x * 60000 + b'\r\n\r\nx' for x in (b' ', b';', b'b=',
                                                                                              b'a=b;', b'\r\n ', b'b ')]
        bad += [signed(HEAD, x * (4 << 20)) for x in (b'\r\n', b' ', b' \r\n', b'\t x', b'\n\r')]
        for m in bad:
            t = time.process_time()
            dkim.lookups(m)
            dkim.check(kept(m))
            self.assertLess(time.process_time() - t, 3, m[:80])


class Examples(unittest.TestCase):
    def test_rfc_6376(self):
        """Appendix A.2, with the key in appendix C.  The RFC's own layout lost two things that a simple signature
        covers: lines go on after six spaces, and there is one space after 'game.'."""
        m = '\r\n      '.join(['DKIM-Signature: v=1; a=rsa-sha256; s=brisbane; d=example.com;',
                               'c=simple/simple; q=dns/txt; i=joe@football.example.com;',
                               'h=Received : From : To : Subject : Date : Message-ID;',
                               'bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;',
                               'b=AuUoFEfDxTDkHlLXSZEpZj79LICEps6eda7W3deTVFOk4yAUoqOB',
                               '4nujc7YopdG5dWLSdNg6xNAZpOPr+kHxt1IrE+NahM6L/LbvaHut',
                               'KVdkLLkpVaVVQPzeRDI009SO2Il5Lu7rDNH6mZckBdrIx0orEtZV', '4bmp/YzhwvcubU4=;']) + '\r\n'
        m += ('Received: from client1.football.example.com  [192.0.2.1]\r\n      by submitserver.example.com with SUBMISSION;\r\n'
              '      Fri, 11 Jul 2003 21:01:54 -0700 (PDT)\r\n') + LETTER
        key = ('v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYtIxN2SnFCjxOCKG9v3b4jYfcT'
               'Nh5ijSsq631uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB')
        name = 'brisbane._domainkey.example.com'
        self.assertEqual(dkim.lookups(m.encode()), [name])
        self.assertEqual(dkim.check(kept(m.encode(), {name: key})), ('example.com', ''))
        self.assertEqual(dkim.check(kept(m.replace('dinner', 'supper').encode(), {name: key}))[0], '')

    def test_rfc_8463(self):
        """Appendix A: an Ed25519 signature, which is passed over, and an RSA one."""
        ed = '\r\n '.join(['DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;',
                           'd=football.example.com; i=@football.example.com;',
                           'q=dns/txt; s=brisbane; t=1528637909; h=from : to :',
                           'subject : date : message-id : from : subject : date;',
                           'bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;',
                           'b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus',
                           'Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==']) + '\r\n'
        rsa = '\r\n '.join(['DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;',
                            'd=football.example.com; i=@football.example.com;',
                            'q=dns/txt; s=test; t=1528637909; h=from : to : subject :',
                            'date : message-id : from : subject : date;',
                            'bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;',
                            'b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3',
                            'DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz',
                            'dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8='])
        key = ('v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/b'
               'yYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB')
        name = 'test._domainkey.football.example.com'
        m = (ed + rsa + '\r\n' + LETTER).encode()
        self.assertEqual(dkim.lookups(m), [name])
        self.assertEqual(dkim.check(kept(m, {name: key})), ('football.example.com', ''))
        self.assertIn('ed25519-sha256', dkim.check(kept((ed + LETTER).encode(), {name: key}))[1])


LETTER = ('From: Joe SixPack <joe@football.example.com>\r\nTo: Suzie Q <suzie@shopping.example.net>\r\nSubject: Is dinner ready?\r\n'
          'Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\nMessage-ID: <20030712040037.46341.5F8J@football.example.com>\r\n\r\n'
          'Hi.\r\n\r\nWe lost the game. Are you hungry yet?\r\n\r\nJoe.\r\n')


class Stamp(unittest.TestCase):
    def test_no_sender_can_write_one(self):
        """The record comes from a stranger's DNS, and the message from a stranger: neither gets a key in."""
        evil = {NAME: KEY}
        m = signed(HEAD, BODY)
        for raw in (dkim.stamp(AT, evil) + m, b'X-Inbox-Keys: {}\r\n' + dkim.stamp(AT, evil) + m,
                    m.replace(b'X-Other: 1\r\n', dkim.stamp(AT, evil))):
            self.assertEqual(dkim.check(kept(raw, {}))[0], '')
        self.assertEqual(dkim.check(TRACE + dkim.stamp(AT, evil) + m), ('', 'it came before senders were checked'))
        self.assertEqual(dkim.check(dkim.stamp(AT, evil) + TRACE + m)[0], 'github.com')
        record = 'v=DKIM1; p=\r\n\r\nX-Inbox-Keys: {"at": 1, "keys": {}}\r\n\u2028"\\' + chr(255)
        s = dkim.stamp(AT, {'a.example': record, NAME: None})
        self.assertRegex(s, rb'\A[^\r\n]*(\r\n [^\r\n]*)*\r\n\Z')
        self.assertEqual(dkim._split_stamp(s + m), ({'at': AT, 'keys': {'a.example': record, NAME: None}}, m))

    def test_our_own_lines_are_not_the_senders(self):
        """A signature that says there was no other Received line is not broken by ours."""
        m = signed(HEAD, BODY, h='From:To:Subject:Date:Received:Return-Path')
        self.assertEqual(dkim.check(dkim.stamp(AT, {NAME: KEY}) + TRACE + m)[0], 'github.com')

    def test_which_record(self):
        self.assertEqual(dkim.pick(['v=spf1 -all', KEY]), KEY)
        self.assertEqual([dkim.pick(r) for r in ([], ['v=spf1 -all'], [KEY, KEY + ' '], [KEY + 'A' * 5000])], [''] * 4)


class Fuzz(unittest.TestCase):
    def test_nothing_but_a_refusal(self):
        """prove() on broken input either proves or says NotProven, and what it still proves
        shows as the original does."""
        rnd = random.Random(6376)
        bits = [b'\r\n', b'\n', b'\r', b' ', b'\t', b';', b':', b'=', b'"', b'<', b'>', b'\0', b'\xff',
                b'From: x@evil.example\r\n', b'Subject: evil\r\n', b'DKIM-Signature:', b'b=', b'l=1;', b'@',
                b'\r\n\r\n', b',', b'(', b'Content-Type: text/html\r\n']
        base = {c: signed(HEAD, BODY, c) for c in ('relaxed/relaxed', 'simple/simple')}

        def words(raw):
            s = mail.summary(raw)
            return [s['from'].split(), s['subject'].split(), s['proven'], mail.body(raw).split()]
        want, passed = words(kept(base['simple/simple'])), 0
        for i in range(6000):
            c = rnd.choice(list(base))
            m = bytearray(base[c])
            for _ in range(rnd.choice((1, 1, 1, 2, 5))):
                at = rnd.randrange(len(m) + 1)
                what = rnd.randrange(4)
                if what == 0:
                    m[at:at] = rnd.choice(bits)
                elif what == 1:
                    del m[at:at + rnd.randrange(1, 30)]
                elif what == 2 and at < len(m):
                    m[at] = rnd.randrange(256)
                else:
                    j = rnd.randrange(len(m))
                    m[at:at] = m[j:j + rnd.randrange(1, 80)]
            key = KEY if rnd.random() < .9 else KEY[:rnd.randrange(len(KEY))] + rnd.choice(('', ';', '=')) + 'x'
            raw = kept(bytes(m), {NAME: key})
            dkim.lookups(bytes(m))
            try:
                domain = dkim.prove(raw)
            except dkim.NotProven:
                continue
            passed += 1
            self.assertEqual(domain, 'github.com')
            self.assertEqual(words(raw), want, bytes(m))
        self.assertGreater(passed, 50)

    def test_bytes_that_mean_nothing(self):
        rnd = random.Random(1)
        for _ in range(3000):
            data = rnd.randbytes(rnd.randrange(80))
            for f in (dkim._rsa_key, lambda d: dkim._tags(d.decode('latin-1')),
                      lambda d: dkim._split_stamp(b'X-Inbox-Keys: ' + d + b'\r\n')):
                try:
                    f(data)
                except dkim.NotProven:
                    pass
            for msg in (data, struct.pack('>6H', 1, 0x8180, 1, 2, 0, 0) + b'\1a\0\0\x10\0\1' + data):
                try:
                    lookup._follow(msg, struct.pack('>6H', 1, 0x0100, 1, 0, 0, 0) + b'\1a\0\0\x10\0\1', 'a')
                except DnsError:
                    pass


# -- the DNS ---------------------------------------------------------------------------------

def wire(name: str) -> bytes:
    return b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0'


def rr(owner: str, kind: int, data: bytes, klass: int = 1) -> bytes:
    return wire(owner) + struct.pack('>2HIH', kind, klass, 60, len(data)) + data


def txt(*strings) -> bytes:
    return b''.join(bytes([len(s)]) + s.encode() for s in strings)


class NameServer:
    """answer(query, over tcp) -> [messages to send], over UDP and TCP on one port"""

    def __init__(self, test, answer):
        self.answer, self.asked = answer, []
        for _ in range(20):
            self.tcp = socket.create_server(('127.0.0.1', 0))
            self.address = self.tcp.getsockname()
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self.udp.bind(self.address)
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
        for run in (self.over_udp, self.over_tcp):
            threading.Thread(target=run, daemon=True).start()
        test.addCleanup(self.close)

    def close(self):
        for s in (self.udp, self.tcp):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()

    def over_udp(self):
        while True:
            try:
                q, peer = self.udp.recvfrom(1000)
                if peer is None:        # closed
                    return
                self.asked.append('udp')
                for m in self.answer(q, False):
                    self.udp.sendto(m, peer)
            except OSError:
                return

    def over_tcp(self):
        while True:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            with c:
                n = int.from_bytes(c.recv(2), 'big')
                self.asked.append('tcp')
                try:
                    for m in self.answer(c.recv(n), True):
                        c.sendall(struct.pack('>H', len(m)) + m)
                except OSError:
                    pass


def reply(q: bytes, *records, flags=0x8180) -> bytes:
    return q[:2] + struct.pack('>5H', flags, 1, len(records), 0, 0) + q[12:] + b''.join(records)


class Dns(unittest.TestCase):
    def ask(self, answer, name='a.example', seconds=2.0, others=()):
        self.server = NameServer(self, answer)
        return lookup.Resolver([*others, self.server.address]).txt(name, time.monotonic() + seconds)

    def test_a_long_key_in_pieces(self):
        long = 'v=DKIM1; p=' + 'A' * 480
        self.assertEqual(self.ask(lambda q, tcp: [reply(q, rr('a.example', 16, txt(long[:250], long[250:])))]), [long])
        self.assertEqual(self.ask(lambda q, tcp: [reply(q)]), [])
        self.assertEqual(self.ask(lambda q, tcp: [reply(q, flags=0x8183)]), [])         # no such name

    def test_cut_short_means_tcp(self):
        got = self.ask(lambda q, tcp: [reply(q, rr('a.example', 16, txt('x' * 200)) if tcp else b'',
                                             flags=0x8180 if tcp else 0x8380)])
        self.assertEqual((got, self.server.asked), (['x' * 200], ['udp', 'tcp']))

    def test_other_names_for_it(self):
        self.assertEqual(self.ask(lambda q, tcp: [reply(q, rr('a.example', 5, wire('B.example')),
                                                        rr('b.example', 5, wire('c.example')),
                                                        rr('c.example', 16, txt('yes')),
                                                        rr('d.example', 16, txt('no')))]), ['yes'])

        def one_at_a_time(q, tcp):
            if q[12:].startswith(b'\1b'):
                return [reply(q, rr('b.example', 16, txt('yes')))]
            return [reply(q, rr('a.example', 5, wire('b.example')))]
        self.assertEqual(self.ask(one_at_a_time), ['yes'])
        for loop in ([('a.example', 'a.example')], [('a.example', 'b.example'), ('b.example', 'a.example')]):
            with self.assertRaises(DnsError):
                self.ask(lambda q, tcp: [reply(q, *(rr(a, 5, wire(b)) for a, b in loop))])

        def endless(q, tcp):
            name = 'x' + q[13:13 + q[12]].decode() + '.example'
            return [reply(q, rr(q[13:13 + q[12]].decode() + '.example', 5, wire(name)))]
        with self.assertRaisesRegex(DnsError, 'too many'):
            self.ask(endless)

    def test_a_forgers_guesses_are_passed_over(self):
        def answer(q, tcp):
            evil = rr('a.example', 16, txt('evil'))
            wrong_id = reply(q, evil)
            return [b'', b'x', bytes([wrong_id[0] ^ 1]) + wrong_id[1:],
                    reply(q[:12] + wire('b.example') + q[-4:], evil), reply(q[:-4] + b'\0\1\0\1', evil), q,
                    reply(q, rr('a.example', 16, txt('good')))]
        self.assertEqual(self.ask(answer), ['good'])
        self.assertEqual(self.ask(lambda q, tcp: [reply(q, rr('b.example', 16, txt('other')),
                                                        rr('a.example', 16, txt('chaos'), 3))]), [])

    def test_failures_end_in_time(self):
        def failing(q, tcp):
            return [reply(q, flags=0x8182)]
        for answer in (failing, lambda q, tcp: [], lambda q, tcp: [reply(q, rr('a.example', 16, b'\xffx'))], lambda q,
                       tcp: [reply(q, rr('a.example', 16, txt('x')))[:-1]], lambda q,
                       tcp: [] if tcp else [reply(q, flags=0x8380)]):
            t = time.monotonic()
            with self.assertRaises((OSError, DnsError)):
                self.ask(answer, seconds=0.6)
            self.assertLess(time.monotonic() - t, 1.5)
        with self.assertRaises(OSError):                                    # nobody there at all
            lookup.Resolver([('127.0.0.1', 1)]).txt('a.example', time.monotonic() + 0.5)
        for name in ('', '.', 'a..b', 'x' * 64 + '.example', '\u00e9.example'):
            with self.assertRaises(ValueError):
                lookup.Resolver([('127.0.0.1', 1)]).txt(name, time.monotonic() + 0.5)

    def test_the_next_resolver_is_asked(self):
        broken = NameServer(self, lambda q, tcp: [reply(q, flags=0x8182)])
        self.assertEqual(self.ask(lambda q, tcp: [reply(q, rr('a.example', 16, txt('x')))],
                                  others=[broken.address, ('127.0.0.1', 1)]), ['x'])

    def test_this_machines_resolvers(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'resolv.conf')
            with open(path, 'w') as f:
                f.write('# x\nnameserver 192.0.2.1\noptions a\nnameserver\nnameserver 2001:db8::1 # y\n'
                        'nameserver 1.1.1.1\nnameserver 2.2.2.2\n')
            self.assertEqual(lookup.resolvers(path), [('192.0.2.1', 53), ('2001:db8::1', 53), ('1.1.1.1', 53)])
        self.assertEqual(lookup.resolvers('/nowhere'), [('127.0.0.1', 53)])


# -- from the door to the screen -------------------------------------------------------------

class Names:
    """Stands in for the resolver"""

    def __init__(self, names=(), wait=0):
        self.names, self.wait, self.asked = dict(names), wait, []

    def txt(self, name, until):
        self.asked.append(name)
        if self.wait:
            time.sleep(max(0, min(self.wait, until - time.monotonic())))
            raise TimeoutError('no answer in time')
        if isinstance(self.names.get(name), Exception):
            raise self.names[name]
        return self.names.get(name, [])


class Arriving(Running):
    def setUp(self):
        super().setUp()
        self.claimed(me='open')
        self.inbox.resolver = Names({NAME: ['v=spf1', KEY]})

    def arrive(self, message: bytes) -> str:
        with smtplib.SMTP('127.0.0.1', self.smtp.address[1], 'friend.example', timeout=20) as s:
            s.sendmail('bounce@mailer.example', [f'me@{DOMAIN}'], message)
        return client.fetch(self.conn, self.local)[0][0]

    def test_a_line_on_each_message(self):
        good, bad = self.arrive(signed(HEAD, BODY)), self.arrive(signed(HEAD, BODY).replace(b'Reset', b'Urgent'))
        plain = self.arrive(HEAD.replace(b'"GitHub"', b'"really from github.com"') + b'\r\n' + BODY)
        index = self.local.index()
        self.assertEqual([index[m]['proven'] for m in (good, bad, plain)], ['github.com', '', ''])
        self.assertIn('\n(really from github.com)\n', mail.text(self.local.read(good)))
        self.assertIn('\n(not proven: it was changed on the way, or github.com did not sign it)\n',
                      mail.text(self.local.read(bad)))
        self.assertIn('\n(not proven: it is not signed)\n', mail.text(self.local.read(plain)))
        self.assertEqual([client.origin(index[m]) for m in (good, plain)], ['really from github.com', 'not proven'])
        self.assertEqual(client.origin({'proven': 'github.com.' + 'x' * 30 + '.evil.example'}),
                         'really from …' + 'x' * 10 + '.evil.example')
        self.assertEqual(self.inbox.resolver.asked, [NAME, NAME])

    def test_the_device_says_whether_a_held_one_is_proven(self):
        self.conn.set_address('keys', 'held')
        with smtplib.SMTP('127.0.0.1', self.smtp.address[1], 'friend.example', timeout=20) as s:
            for m in (signed(HEAD, BODY), signed(HEAD, BODY).replace(b'Reset', b'Urgent')):
                s.sendmail('bounce@mailer.example', [f'keys@{DOMAIN}'], m)
        held = [m for m in self.conn.look()['messages'] if m['state'] == 'held']
        self.assertEqual([m['from'] for m in held], ['github.com', 'mailer.example (not proven)'])
        self.assertEqual(MailStore(self.inbox.store.path, 1000).list(), self.inbox.store.list())    # after a restart
        self.conn.release([m['id'] for m in held])
        self.assertEqual({m['state'] for m in self.conn.look()['messages']}, {'open'})
        self.assertEqual(origin('x' * 80, True), 'unknown (not proven)')

    def test_the_key_is_kept_as_it_was(self):
        """The sender replaces its key the next day: a message that came before still proves itself, on any computer."""
        mid = self.arrive(signed(HEAD, BODY, extra=f'x={int(time.time()) + 100};'))
        self.inbox.resolver = Names()
        self.t = 90000
        raw = self.local.read(mid)
        self.assertEqual(dkim.check(raw), ('github.com', ''))
        self.assertNotIn(b'github', self.on_disk())         # the record says who wrote: it is sealed too

    def test_mail_is_kept_whatever_the_dns_does(self):
        for names in (Names({NAME: OSError('down')}), Names({NAME: DnsError('bad')}),
                      Names({NAME: RuntimeError('a bug')}), Names({NAME: 7})):
            self.inbox.resolver = names
            mid = self.arrive(signed(HEAD, BODY))
            self.assertEqual(self.local.index()[mid]['proven'], '')
        real, server.KEYS_WAIT = server.KEYS_WAIT, 0.5
        try:
            self.inbox.resolver, t = Names(wait=60), time.monotonic()
            many = b''.join(signed(HEAD, BODY, s=f's{i}').split(b'\r\nFrom:')[0] + b'\r\n'
                            for i in range(3)) + signed(HEAD, BODY)
            mid = self.arrive(many)
            self.assertLess(time.monotonic() - t, 3)
        finally:
            server.KEYS_WAIT = real
        self.assertEqual(self.local.index()[mid]['why'], 'the key of github.com could not be looked up')

    def test_a_key_replaced_while_the_dns_is_asked_gets_nothing(self):

        class Meanwhile(Names):
            def txt(names, name, until):
                self.conn.replace(1)
                self.conn.set_address('me', 'off')
                return []
        self.inbox.resolver = Meanwhile()
        with smtplib.SMTP('127.0.0.1', self.smtp.address[1], 'friend.example', timeout=20) as s:
            s.sendmail('a@github.com', [f'me@{DOMAIN}'], signed(HEAD, BODY))
        m = self.inbox.store.list()[0]
        self.assertEqual((seal.generation_of(self.inbox.store.read(m['id'])), m['state']), (1, 'held'))

    def test_mail_from_before(self):
        """Messages and an index that an older server and client made."""
        with self.inbox.lock:
            holder = self.inbox.holder
        old = TRACE + signed(HEAD, BODY)
        self.inbox.store.add(seal.seal(seal.mail_pubkey(bytes.fromhex(holder['everyday'])), holder['generation'], old))
        mid = client.fetch(self.conn, self.local)[0][0]
        s = self.local.index()[mid]
        old = {mid: {k: s[k] for k in ('from', 'to', 'subject', 'date')}}
        self.local._write(os.path.join(self.local.path, 'index'), self.local._seal(json.dumps(old).encode()))
        self.assertEqual(self.local.index()[mid]['why'], 'it came before senders were checked')
        self.assertIn('is here.', mail.text(self.local.read(mid)))


if __name__ == '__main__':
    unittest.main()
