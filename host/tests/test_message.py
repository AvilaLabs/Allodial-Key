"""The device's message rules and screens, checked against the Python side.

  * the C validators (main/authority_message.c, built with ASan/UBSan by
    tests/c/build.sh) and the Python ones accept exactly the same inputs
  * every page of every valid input fits the screen, by a layout computed
    here from the font file itself
  * no displayed line starts or ends with a space, and the lines read back as
    exactly the context and the message
"""

import json
import os
import random
import re
import subprocess
import sys
import unittest

from authority.message import MESSAGE_MAX, context_valid, message_hash, message_valid
from authority import protocol as P
from authority import screen
from authority.screen import message_pages

HERE = os.path.dirname(__file__)
CLI = os.path.join(HERE, '..', 'build', 'message_cli')
STATEMENT_CLI = os.path.join(HERE, '..', 'build', 'statement_cli')
if sys.platform != 'linux' and not os.path.exists(CLI):
    raise unittest.SkipTest('the C drivers (tests/c/build.sh) are built on Linux')


def _font_metrics():
    src = open(os.path.join(HERE, '..', '..', 'main', 'fonts', 'DejaVuSans18.c'), encoding='utf-8').read()
    body = src[src.index('tft_Dejavu18[] = {') + 18:]
    body = re.sub(r'//[^\n]*', '', body[:body.index('};')])
    d = [int(x, 16) for x in re.findall(r'0x[0-9A-Fa-f]+', body)]
    i, m = 4, {}
    while d[i] != 0xFF:
        code, _, w, h, _, xd = d[i:i + 6]
        m[chr(code)] = (xd, max(w, xd) + 1)
        i += 6 + ((w * h - 1) // 8 + 1 if w else 0)
    return m


FONT = _font_metrics()
TEXT_WIDTH, TEXT_LINES = 228, 5


def screen_lines(text):
    """Lines the device's display code uses to draw text (it wraps by character)."""
    x, lines = 0, 1
    for ch in text:
        if ch == '\n':
            lines, x = lines + 1, 0
            continue
        xd, adv = FONT[ch]
        if x + xd > TEXT_WIDTH - 1:
            lines, x = lines + 1, 0
        x += adv
    return lines


def _hex(v):
    if v is None:
        return '-'
    v = v if isinstance(v, bytes) else v.encode('latin-1')
    return (v or b'\0').hex()  # empty goes over as a single NUL byte (invalid either way)


def run_req(reqs):
    """reqs: [(kind, wallet, generation, context or None, message or None)]"""
    lines = [f'{k} {w} {g} {_hex(c)} {_hex(m)}\n' for k, w, g, c, m in reqs]
    r = subprocess.run([CLI], input=''.join(lines), capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(f'C driver failed: {r.stderr[:500]}')
    return [json.loads(line) for line in r.stdout.splitlines()]


def run_req_ext(reqs):
    """reqs: [(kind, wallet, generation, context, message or None, n1)]: sign-up (message is the challenge) and
    contact (message is the address, None removes it, n1 sequence)."""
    lines = [f'{k} {w} {g} {_hex(c)} {_hex(m)} {n1}\n' for k, w, g, c, m, n1 in reqs]
    r = subprocess.run([CLI], input=''.join(lines), capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(f'C driver failed: {r.stderr[:500]}')
    return [json.loads(line) for line in r.stdout.splitlines()]


def run_req_set(reqs):
    """reqs: [(kind, wallet, generation, context, message or None, n1, slots, threshold, slot, signers[, old])]"""
    lines = [f'{k} {w} {g} {_hex(c)} {_hex(m)} {n1} {n} {t} {sl} {",".join(map(str, sg)) or "-"}'
             f'{" " + (",".join(map(str, o[0])) or "-") if o else ""}{" " + (o[1].hex() or "-") if len(o) > 1 else ""}\n'
             for k, w, g, c, m, n1, n, t, sl, sg, *o in reqs]
    r = subprocess.run([CLI], input=''.join(lines), capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(f'C driver failed: {r.stderr[:500]}')
    return [json.loads(line) for line in r.stdout.splitlines()]


def run_statements(lines):
    r = subprocess.run([STATEMENT_CLI], input=''.join(line + '\n' for line in lines), capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(f'C driver failed: {r.stderr[:500]}')
    return [json.loads(line) for line in r.stdout.splitlines()]


def run_c(cases):
    """Sign requests: [(context, wallet, message)], each text as str or bytes."""
    return run_req([(screen.SIGN, w, 0, c, m) for c, w, m in cases])


GOOD_CONTEXTS = ['a', 'bank.example', 'ssh://me@host', 'x' * 64, 'm' * 64, 'agent:homelab/1', '0-9._:/@-']
BAD_CONTEXTS = [b'', 'Bank.example', 'a b', 'x' * 65, 'caf\xe9', 'a\n', 'a+b', 'é'.encode(), 'bаnk'.encode()]
GOOD_MESSAGES = ['a', 'Pay 400 USD to Acme Travel', 'W' * 512, 'i' * 512, ('ab cd ' * 85).strip(), 'x y',
                 '!"#$%&\'()*+,-./0123456789:;<=>?@[\\]^_`{|}~', 'Log in to bank.example at 2026-12-15 09:00 UTC']
BAD_MESSAGES = [b'', ' lead', 'trail ', 'two  spaces', 'line\nbreak', 'tab\there', 'x' * 513, 'caf\xe9',
                'nul\x00', 'del\x7f', ' ', '  ']


class Rules(unittest.TestCase):
    def test_hand_cases(self):
        cases = [(c, 0, 'm') for c in GOOD_CONTEXTS + BAD_CONTEXTS] + \
                [('ctx', 0, m) for m in GOOD_MESSAGES + BAD_MESSAGES]
        for (c, _, m), cv in zip(cases, run_c(cases)):
            with self.subTest(context=c, message=m):
                pc = context_valid(c) if isinstance(c, str) else False
                pm = message_valid(m) if isinstance(m, str) else False
                self.assertEqual(cv['ctx_ok'], pc)
                self.assertEqual(cv['msg_ok'], pm)
        for c in GOOD_CONTEXTS:
            self.assertTrue(context_valid(c), c)
        for m in GOOD_MESSAGES:
            self.assertTrue(message_valid(m), m)
        for c in BAD_CONTEXTS:
            self.assertFalse(context_valid(c) if isinstance(c, str) else False, c)
        for m in BAD_MESSAGES:
            self.assertFalse(message_valid(m) if isinstance(m, str) else False, m)

    def test_random_agree(self):
        r = random.Random(5)
        alph = 'abcxyz09._:/@-A +\t\n\x00\xe9'
        cases = []
        for _ in range(int(os.environ.get('DIFF_N', '6000'))):
            c = ''.join(r.choice(alph) for _ in range(r.randint(0, 66)))
            m = ''.join(r.choice(alph + 'WMil' * 3) for _ in range(r.choice([r.randint(0, 12), r.randint(500, 515)])))
            cases.append((c, r.choice([0, 1, 2**31 - 1]), m))
        for (c, _, m), cv in zip(cases, run_c(cases)):
            self.assertEqual(cv['ctx_ok'], context_valid(c), repr(c))
            self.assertEqual(cv['msg_ok'], message_valid(m), repr(m))

    def test_hash_inputs_are_unambiguous(self):
        # Context length is in the hash, so moving characters between context
        # and message changes it
        self.assertNotEqual(message_hash('ab', 'c'), message_hash('a', 'bc'))


class Pages(unittest.TestCase):
    def check(self, context, wallet, message, pages):
        # The host's copy of the layout predicts the device's pages exactly
        py = message_pages(context, wallet, message, bytes.fromhex('deadbeef') + bytes(28))
        self.assertEqual(pages, None if py is None else [list(p) for p in py])
        if pages is None:
            return
        self.assertEqual(pages[-1][0], 'Confirm')
        got_ctx = got_msg = ''
        for title, body in pages:
            self.assertLess(len(body), 100)
            self.assertLessEqual(screen_lines(body), TEXT_LINES, body)
            lines = body.split('\n')
            for ln in lines:
                # the device draws each line exactly as given: never wrapped again
                self.assertEqual(screen_lines(ln), 1, body)
            if title == 'Sign' and lines[0].startswith('Sign for'):
                got_ctx += ''.join(lines[1:])
            if title == 'Message':
                self.assertIn(lines[0], ('Message:', 'Message (cont.):'))
                for ln in lines[1:]:
                    self.assertTrue(ln and ln[0] != ' ' and ln[-1] != ' ', body)
                got_msg += ''.join(lines[1:])
        self.assertEqual(got_ctx, context)
        self.assertEqual(got_msg, message)
        if wallet:
            self.assertIn(f'In identity:\n#{wallet}', [b for _, b in pages])

    def test_hand_cases(self):
        cases = [(c, i, m) for c in GOOD_CONTEXTS for m in GOOD_MESSAGES for i in (0, 7)]
        for (c, i, m), cv in zip(cases, run_c(cases)):
            self.check(c, i, m, cv['pages'])
            self.assertIsNotNone(cv['pages'], m)

    def test_random(self):
        r = random.Random(9)
        printable = ''.join(chr(x) for x in range(0x20, 0x7F))
        cases = []
        while len(cases) < int(os.environ.get('PAGES_N', '3000')):
            n = r.choice([r.randint(1, 40), r.randint(1, MESSAGE_MAX), MESSAGE_MAX])
            m = ''.join(r.choice(r.choice([printable, 'WM@ ', 'il.,; ', 'a ', 'ab  '])) for _ in range(n))
            m = ' '.join(m.split())
            if message_valid(m):
                cases.append(('ctx' + str(len(cases)), r.choice([0, 3]), m))
        for (c, i, m), cv in zip(cases, run_c(cases)):
            self.assertTrue(cv['msg_ok'])
            self.check(c, i, m, cv['pages'])

    def test_spaces_never_hidden(self):
        # "foo bar" and "foobar" must look different: with the space inside a
        # line it is a visible gap; a line never starts or ends with it
        for m in ['ab ' * 169 + 'end', 'WW ' * 170, 'iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii i' * 13]:
            m = m.strip()
            pages = run_c([('ctx', 0, m)])[0]['pages']
            self.assertIsNotNone(pages, m)
            self.check('ctx', 0, m, pages)

    def test_refuses_text_without_safe_breaks(self):
        # Single characters between spaces leave no break point that does not
        # touch a space: shown, "a b" wrapped at the space would look like "ab"
        for m in ['a b ' * 40 + 'a', 'W ' * 30 + 'W']:
            cv = run_c([('ctx', 0, m)])[0]
            self.assertTrue(cv['msg_ok'])
            self.assertIsNone(cv['pages'], m)
            self.check('ctx', 0, m, None)
        # Short enough for one line: fine
        cv = run_c([('ctx', 0, 'a b c d')])[0]
        self.check('ctx', 0, 'a b c d', cv['pages'])
        self.assertIsNotNone(cv['pages'])


class OtherScreens(unittest.TestCase):
    """Share key, replace, watch-only and everyday screens: C and Python agree
    page for page, every page fits, and the context reads back exactly."""

    HEADS = {screen.SHARE_KEY: 'Share key for', screen.REPLACE: 'Replace for'}

    def check(self, req, pages):
        k, w, g, c, _ = req
        py = screen.pages(k, wallet=w, generation=g, context=c, hash32=bytes.fromhex('deadbeef'))
        self.assertEqual(pages, None if py is None else [list(p) for p in py])
        self.assertIsNotNone(pages, req)
        self.assertEqual(pages[-1][0], 'Confirm')
        got = ''
        for _, body in pages:
            self.assertLess(len(body), 100)
            self.assertLessEqual(screen_lines(body), TEXT_LINES, body)
            lines = body.split('\n')
            for ln in lines:
                self.assertEqual(screen_lines(ln), 1, body)
            if k in self.HEADS and lines[0] in (self.HEADS[k] + ':', self.HEADS[k] + ' (cont.):'):
                got += ''.join(lines[1:])
        if k in self.HEADS:
            self.assertEqual(got, c)
        if w and k in self.HEADS:
            self.assertIn(f'In identity:\n#{w}', [b for _, b in pages])
        if k in (screen.REPLACE, screen.EVERYDAY):
            self.assertTrue(any(f'generation:\n#{g}' in b for _, b in pages))

    def test_all_kinds(self):
        r = random.Random(4)
        reqs = []
        for k in (screen.SHARE_KEY, screen.REPLACE, screen.WATCHONLY, screen.EVERYDAY):
            for c in GOOD_CONTEXTS:
                for w, g in [(0, 0), (1, 1), (2**31 - 1, 2**31 - 1), (r.randrange(2**31), r.randrange(2**31))]:
                    reqs.append((k, w, g, c if k in self.HEADS else None, None))
        for req, cv in zip(reqs, run_req(reqs)):
            with self.subTest(req=req):
                self.check(req, cv['pages'])


class Statements(unittest.TestCase):
    """The statements the device composes from its own keys are the ones the recognizer rebuilds, and
    authority_sign refuses free text that begins like any of them."""

    def test_composed_statements_match_the_protocol(self):
        r = random.Random(11)
        reqs, want = [], []
        for _ in range(300):
            kind = r.choice(['signup', 'contact', 'swap', 'move', 'ways'])
            b32 = lambda: r.choice([bytes(32), b'\xff' * 32, r.randbytes(32)])      # noqa: E731
            if kind == 'signup':
                k, e, g, c = b32(), b32() + b32(), r.choice([0, 1, 1023, r.randrange(1024)]), r.randbytes(16)
                reqs.append(f'signup {k.hex()} {e.hex()} {g} {c.hex()}')
                want.append(P.signup_statement(k, e, g, c))
            elif kind == 'swap':
                slot, cu, h, seq = r.randrange(1, 16), b32(), b32(), r.choice([0, 1, 2**20, r.randrange(2**20)])
                reqs.append(f'swap {slot} {cu.hex()} {h.hex()} {seq}')
                want.append(P.swap_statement(slot, cu, h, seq))
            elif kind == 'move':
                o, k, e = b32(), b32(), b32() + b32()
                g, seq = r.choice([0, 1, 1023, r.randrange(1024)]), r.choice([0, 1, 2**20, r.randrange(2**20)])
                reqs.append(f'move {o.hex()} {k.hex()} {e.hex()} {g} {seq}')
                want.append(P.move_statement(o, k, e, g, seq))
            elif kind == 'ways':
                ways, seq = r.choice(P.WAYS), r.choice([0, 1, 2**20, r.randrange(2**20)])
                reqs.append(f'ways {ways} {seq}')
                want.append(P.ways_statement(ways, seq))
            else:
                addr = r.choice(['none', 'me@example.org', 'x', 'q' * 256, '~!#$%^&*()'])
                seq = r.choice([0, 1, 2**20, r.randrange(2**20)])
                reqs.append(f'contact {"-" if addr == P.NO_CONTACT else addr.encode().hex()} {seq}')
                want.append(P.contact_statement(addr, seq))
        for req, w, got in zip(reqs, want, run_statements(reqs)):
            self.assertEqual(got['text'], w, req)

    def test_out_of_range_refused(self):
        a, e, c = '02' * 32, '02' * 64, '07' * 16
        reqs = [f'signup {a} {e} 1024 {c}', f'signup {a} {e} 2147483647 {c}', f'signup {a} {e} 0 {"07" * 15}',
                f'swap 0 {a} {a} 1', f'swap 16 {a} {a} 1', f'swap 1 {a} {a} 1048577',
                f'move {a} {a} {e} 1024 1', f'move {a} {a} {e} 2147483647 1', f'move {a} {a} {e} 0 1048577',
                'ways none 1048577', 'contact 6d 1048577', 'contact - 1048577', 'contact 20 1',
                f'contact {("61" * 257)} 1']
        for req, got in zip(reqs, run_statements(reqs)):
            self.assertIsNone(got['text'], req)

    def test_statement_starts_refused_in_free_text(self):
        msgs = ['sign up everyday', 'sign up', 'sign in challenge x', 'sign in', 'contact none sequence 1',
                'contact', 'chain generation 0', 'chain', 'swap slot 2', 'swap', 'move keys 00', 'move', 'other ways in none', 'other ways in', 'other ways', 'other ways into', 'moved', 'swaps', 'signup', 'contacts', 'chains of thought',
                'Sign up', ' sign up', 'x sign up', 'sign upon', 'sign inside', 'hello', 'a']
        got = run_statements([f'start {m.encode().hex() if m.strip() == m else "20" + m.strip().encode().hex()}'
                              for m in msgs])
        for m, g in zip(msgs, got):
            self.assertEqual(g['start'], P.statement_start(m), m)
        self.assertTrue(all(g['start'] for g in got[:14]))
        self.assertFalse(any(g['start'] for g in got[14:]))


class StatementScreens(unittest.TestCase):
    """Sign-up and contact screens: C and Python agree page for page, every page fits, the
    context (and address) read back exactly, and the numbers are shown in words."""

    def check(self, req, pages, head_of):
        kind, w, g, c, m, n1 = req
        py = screen.pages(kind, wallet=w, generation=g, context=c, hash32=bytes.fromhex('deadbeef'),
                          challenge=m if kind == screen.SIGNUP else None, sequence=n1)
        self.assertEqual(pages, None if py is None else [list(p) for p in py])
        self.assertIsNotNone(pages, req)
        self.assertEqual(pages[-1][0], 'Confirm')
        got = ''
        for _, body in pages:
            self.assertLess(len(body), 100)
            self.assertLessEqual(screen_lines(body), TEXT_LINES, body)
            lines = body.split('\n')
            if lines[0] in (head_of + ':', head_of + ' (cont.):'):
                got += ''.join(lines[1:])
        self.assertEqual(got, c)
        if w:
            self.assertIn(f'In identity:\n#{w}', [b for _, b in pages])
        return [b for _, b in pages]

    def test_signup(self):
        reqs = [(screen.SIGNUP, w, g, c, bytes(range(16)), 0)
                for c in GOOD_CONTEXTS for w in (0, 5) for g in (0, 7, 1023)]
        for req, cv in zip(reqs, run_req_ext(reqs)):
            bodies = self.check(req, cv['pages'], 'Create an account at')
            self.assertIn(f'Everyday key\ngeneration #{req[2]}', bodies)
            self.assertTrue(any(b.startswith('Challenge:') for b in bodies))
            self.assertEqual(''.join(b.split('\n', 1)[1].replace('\n', '') for b in bodies
                                     if b.startswith('Challenge')), req[4].hex())

    def test_other_ways(self):
        reqs = [(screen.WAYS, w, 0, c, 'none' if none else None, n)
                for c in GOOD_CONTEXTS for w in (0, 9) for none in (True, False) for n in (0, 1, 1048576)]
        for req, cv in zip(reqs, run_req_ext(reqs)):
            kind, w, g, c, none, n = req
            py = screen.pages(kind, wallet=w, context=c, hash32=bytes.fromhex('deadbeef'), sequence=n, none=bool(none))
            self.assertIsNotNone(py, req)
            self.assertEqual(cv['pages'], [list(p) for p in py])
            bodies = [b for _, b in py]
            self.assertTrue(all(screen_lines(b) <= TEXT_LINES for b in bodies))
            self.assertIn(f'Sequence #{n}', bodies)
            self.assertEqual(any(b.startswith('If you lose your\nseed words') for b in bodies), bool(none))
            self.assertEqual(py[-1], ('Confirm', ('Allow no other way?' if none else 'Allow other ways?') + '\nID deadbeef'))

    def test_many_contacts(self):
        apps = [(67726584, 1, 0, 0, 0), (806589, 1023, 923, 0, 1), (70737669, 40, 31, 0, 1)]
        kinds = [(1, 1, 1, (1,), ()), (1, 1, 1, (1,), (1,)), (3, 2, 1, (3, 1), ()), (3, 2, 1, (1, 3), (3,)),
                 (15, 15, 1, tuple(range(1, 16)), tuple(range(1, 16)))]
        reqs, want = [], []
        for move in False, True:
            for some in apps[:1], apps[1:2], apps:
                for names in 1, 2, 128:
                    for n, m, slot, signers, old in kinds:
                        some = [(w, g, last, 1048576 if move else 0, u) for w, g, last, _, u in some]
                        text = ' '.join(str(x) for x in (names, int(move), *sum(some, ())))
                        signers = tuple(range(1, n + 1)) if move else signers
                        reqs.append((screen.MANY, 0, 0, None, text, 0, n, m, slot, signers, old))
                        want.append(screen.pages(screen.MANY, slots=n, threshold=m, signers=signers, old=old, many=some,
                                                 names=names, move=move))
        for req, py, cv in zip(reqs, want, run_req_set(reqs)):
            self.assertIsNotNone(py, req)
            self.assertEqual(cv['pages'], [list(p) for p in py], req)
            self.assertTrue(all(screen_lines(b) <= TEXT_LINES for _, b in py))
        self.assertEqual(want[0], [('New Keys', 'Everyday key #1\nfor messages'),
                                   ('Confirm', 'Tell 1 person to\ntrust the new keys?')])
        self.assertEqual(len(want[-1]), 9)

    def test_contact(self):
        addrs = [None, 'a@b', 'me@example.org', 'x' * 256, 'W' * 256, '~!#$%^&*()' * 25, 'none-of-your-business']
        reqs = [(screen.CONTACT, w, 0, c, a, n)
                for c in GOOD_CONTEXTS for w in (0, 9) for a in addrs for n in (0, 1, 1048576)]
        for req, cv in zip(reqs, run_req_ext(reqs)):
            kind, w, g, c, a, n = req
            head = 'Remove contact address at' if a is None else 'Set contact address at'
            py = screen.pages(kind, wallet=w, context=c, hash32=bytes.fromhex('deadbeef'), sequence=n, address=a)
            self.assertEqual(cv['pages'], None if py is None else [list(p) for p in py])
            self.assertIsNotNone(cv['pages'], req)
            bodies = [b for _, b in cv['pages']]
            got, addr = '', ''
            for b in bodies:
                self.assertLessEqual(screen_lines(b), TEXT_LINES, b)
                first, _, rest = b.partition('\n')
                if first in (head + ':', head + ' (cont.):'):
                    got += rest.replace('\n', '')
                if first in ('Address:', 'Address (cont.):'):
                    addr += rest.replace('\n', '')
            self.assertEqual(got, c)
            self.assertEqual(addr, a or '')
            self.assertIn(f'Sequence #{n}', bodies)
            self.assertEqual(bodies[-1], ('Remove the address' if a is None else 'Set the address') + '?\nID deadbeef')
            self.assertEqual('Address:' in ' '.join(x.split('\n')[0] for x in bodies), a is not None)

    def test_out_of_range_has_no_pages(self):
        reqs = [(screen.SIGNUP, 0, 1024, 'a', b'\x07' * 16, 0),
                (screen.CONTACT, 0, 0, 'a', '-', 1048577)]
        for req, cv in zip(reqs, run_req_ext(reqs)):
            self.assertIsNone(cv['pages'], req)


class KeySetScreens(unittest.TestCase):
    """With more than one seed every request that signs says "m of n" and which seeds sign; C and Python agree
    page for page, every page fits, and a request naming signers that are not m distinct slots is refused."""

    SETS = [(2, 2, (1, 2)), (3, 2, (1, 3)), (3, 2, (3, 1)), (5, 3, (1, 3, 5)), (15, 8, (1, 2, 3, 4, 5, 6, 7, 8)),
            (15, 15, tuple(range(1, 16))), (15, 1, (15,)), (15, 8, (15, 14, 13, 12, 11, 10, 9, 8)), (2, 1, (2,))]

    def reqs(self):
        out = []
        for n, m, sg in self.SETS:
            for c in ('a', 'x' * 64):
                for w in (0, 3):
                    out += [(screen.SIGN, w, 0, c, 'Pay 4 USD', 0, n, m, 1, sg),
                            (screen.REPLACE, w, 9, c, None, 0, n, m, 1, sg),
                            (screen.SIGNUP, w, 1023, c, bytes(range(16)), 0, n, m, 1, sg),
                            (screen.CONTACT, w, 0, c, 'me@example.org', 7, n, m, 1, sg),
                            (screen.CONTACT, w, 0, c, None, 7, n, m, 1, sg),
                            (screen.SWAP, w, 0, c, None, 1048576, n, m, n, sg),
                            (screen.SWAP, w, 0, c, None, 0, n, m, 1, sg),
                            (screen.MOVE, w, 1023, c, None, 1048576, n, m, 1, sg),
                            (screen.MOVE, w, 0, c, None, 1, n, m, 1, sg, tuple(range(1, n + 1))),
                            (screen.MOVE, w, 3, c, None, 1, n, m, 1, sg, (n,)),
                            (screen.SHARE_KEY, w, 0, c, None, 0, n, m, n, ()),
                            (screen.WATCHONLY, w, 0, None, None, 0, n, m, 2, ()),
                            (screen.EVERYDAY, w, 5, None, None, 0, n, m, 1, ()),
                            (screen.PASSWORD, w, 0, c, None, 0, n, m, n, ()),
                            (screen.PASSWORD, w, 0, c, None, 1023, n, m, 1, (), (1,)),
                            (screen.PASSWORD, w, 0, c, None, 3, n, m, (n + 1) // 2, ()),
                            (screen.LOCK, w, 0, c, 'Taxes 2026.pdf', 0, n, m, n, ()),
                            (screen.LOCK, w, 0, c, 'W' * 60, 0, n, m, 1, (), (1,)),
                            (screen.PASSKEY_NEW, w, 0, c, None, 0, n, m, 1, ()),
                            (screen.PASSKEY_USE, w, 0, c, None, 0, n, m, 1, ()),
                            (screen.PASSKEY_USE, w, 0, c, None, 0, n, m, 1, (), (1, n))]
        return out

    @staticmethod
    def py(req):
        k, w, g, c, m, n1, n, t, sl, sg, *o = req
        return screen.pages(k, wallet=w, generation=g, context=c, message=m if k in (screen.SIGN, screen.LOCK) else None,
                            hash32=bytes.fromhex('deadbeef'), challenge=m if k == screen.SIGNUP else None,
                            sequence=n1, address=m if k == screen.CONTACT else None,
                            slots=n, threshold=t, slot=sl, signers=sg, old=o[0] if o else (),
                            seeds=sl if k in (screen.PASSWORD, screen.LOCK) else None)

    def test_pages_agree_and_fit(self):
        reqs = self.reqs()
        for req, cv in zip(reqs, run_req_set(reqs)):
            with self.subTest(req=req):
                py = self.py(req)
                self.assertEqual(cv['pages'], None if py is None else [list(p) for p in py])
                self.assertIsNotNone(cv['pages'])
                for _, body in cv['pages']:
                    self.assertLessEqual(screen_lines(body), TEXT_LINES, body)
                    self.assertLess(len(body), 100)

    def test_threshold_and_signers_shown(self):
        k, n, m, sg = screen.SIGN, 3, 2, (1, 3)
        req = (k, 0, 0, 'a', 'hello', 0, n, m, 1, sg)
        pages = run_req_set([req])[0]['pages']
        bodies = [b for _, b in pages]
        self.assertIn('2 of 3 seeds sign:\n1 3', bodies)
        self.assertLess(bodies.index('2 of 3 seeds sign:\n1 3'), len(bodies) - 1)
        req = (screen.SWAP, 2, 0, 'bank.example', None, 9, 3, 2, 2, (1, 3))
        bodies = [b for _, b in run_req_set([req])[0]['pages']]
        self.assertIn('Replace seed #2 at:\nbank.example', bodies)
        self.assertIn('Sequence #9', bodies)
        self.assertIn('2 of 3 seeds sign:\n1 3', bodies)
        # the longest list: 15 of 15
        req = (screen.SIGN, 0, 0, 'a', 'hello', 0, 15, 15, 1, tuple(range(1, 16)))
        bodies = [b for _, b in run_req_set([req])[0]['pages']]
        self.assertIn('15 of 15 seeds sign:\n1 2 3 4 5\n6 7 8 9 10\n11 12 13 14 15', bodies)

    def test_a_password_names_its_site_and_number(self):
        def bodies(w, number, old):
            return [b for _, b in run_req_set([(screen.PASSWORD, w, 0, 'bank.example', None, number, 1, 1, 1, (), old)])[0]['pages']]
        end = 'This computer will\nsee the password.\nGive it?'
        self.assertEqual(bodies(0, 0, ()), ['Password for:\nbank.example', end])
        self.assertEqual(bodies(2, 7, (1,)), ['Password for:\nbank.example', 'In identity:\n#2', 'Password number:\n#7',
                                             'The one from before\na seed was\nreplaced', end])

    def test_a_locked_file_shows_its_label(self):
        def req(label, w=0, n=1, seeds=1, old=()):
            return screen.LOCK, w, 0, 'program:allodial-suite', label, 0, n, 1, seeds, (), old
        for args, more in ((('Taxes 2026.pdf',), []), (('Taxes 2026.pdf', 2, 3, 1, (1,)), None)):
            r = req(*args)
            got = run_req_set([r])[0]['pages']
            self.assertEqual(got, [list(p) for p in self.py(r)])
            self.assertEqual({t for t, _ in got[:-1]}, {'Locked File'})
            bodies = [b for _, b in got]
            self.assertIn('File:\nTaxes 2026.pdf', bodies)
            self.assertEqual(bodies[-1], 'This computer can\nthen open the file.\nGive the key?')
            self.assertEqual(''.join(bodies[0].split('\n')[1:]), 'program:allodial-suite')
            if more is None:
                self.assertEqual(bodies[1], 'In identity:\n#2')
                self.assertEqual(bodies[-3:-1], ['The one made with\nthe first seed\nonly', 'The one from before\na seed was\nreplaced'])
        for label in ('W' * 60, 'i' * 60, 'a ' * 29 + 'b'):         # whole, on as many pages as it takes, or not at all
            r = req(label)
            got = run_req_set([r])[0]['pages']
            self.assertEqual(got, None if self.py(r) is None else [list(p) for p in self.py(r)])
            if got:
                self.assertEqual(''.join(''.join(b.split('\n')[1:]) for _, b in got if b.startswith('File')), label)
        for label in ('x' * 61, ' x', 'a  b', 'caf\u00e9'.encode()):
            self.assertIsNone(run_req_set([req(label)])[0]['pages'], label)

    def test_a_passkey_names_its_site(self):
        def bodies(kind, w=0, old=()):
            out = run_req_set([(kind, w, 0, 'bank.example', None, 0, 1, 1, 1, (), old)])[0]['pages']
            return out and [b for _, b in out]
        made, used = 'It signs in there\nwith no password.\nMake it?', 'Are you signing in\nthere now?'
        self.assertEqual(bodies(screen.PASSKEY_NEW), ['Make a passkey for:\nbank.example', made])
        self.assertEqual(bodies(screen.PASSKEY_USE), ['Sign in at:\nbank.example', used])
        self.assertEqual(bodies(screen.PASSKEY_USE, 2, (1,)), ['Sign in at:\nbank.example', 'In identity:\n#2',
                                                              'The one from before\na seed was\nreplaced', used])
        self.assertIsNone(bodies(screen.PASSKEY_NEW, 0, (1,)))      # a new one is made from the seeds there are

    def test_a_password_of_fewer_seeds_says_so(self):
        def req(n, seeds, old=()):
            return screen.PASSWORD, 0, 0, 'bank.example', None, 0, n, 1, seeds, (), old

        def bodies(*a):
            return [b for _, b in run_req_set([req(*a)])[0]['pages']][1:-1]
        self.assertEqual(bodies(3, 3), [])
        self.assertEqual(bodies(3, 1), ['The one made with\nthe first seed\nonly'])
        self.assertEqual(bodies(15, 14), ['The one made with\nthe first 14 seeds\nonly'])
        self.assertEqual(bodies(3, 2, (1,)), ['The one made with\nthe first 2 seeds\nonly', 'The one from before\na seed was\nreplaced'])
        for bad in (req(3, 0), req(3, 4), req(1, 2), req(3, 1, (2,))):
            self.assertEqual((run_req_set([bad])[0]['pages'], self.py(bad)), (None, None))

    def test_a_move_says_where_to_and_who_signs_for_what(self):
        def bodies(n, m, sg, old):
            return [b for _, b in run_req_set([(screen.MOVE, 0, 4, 'bank.example', None, 9, n, m, 1, sg, old)])[0]['pages']]
        where, numbers = 'Move to this device the account at:\nbank.example', 'Everyday key\ngeneration #4,\nsequence #9'
        end = 'Move the account?\nID deadbeef'
        self.assertEqual(bodies(1, 1, (1,), ()), [where, numbers, end])
        self.assertEqual(bodies(1, 1, (1,), (1,)), [where, numbers, 'This seed signs for\nthe old keys too', end])
        keys = 'New account keys:\n3 seeds,\n2 needed'
        self.assertEqual(bodies(3, 2, (1, 3), ()), [where, keys, numbers, '2 of 3 seeds sign:\n1 3', end])
        self.assertEqual(bodies(3, 2, (1, 2), (3, 1)), [where, keys, numbers, '2 of 3 seeds sign:\n1 2',
                                                       'Seeds signing for\nthe old keys:\n1 3', end])
        bad = [(screen.MOVE, 0, 1, 'a', None, 1, 3, 2, 1, (1, 2), (4,)),      # a slot the device does not have
               (screen.MOVE, 0, 1, 'a', None, 1, 1, 1, 1, (1,), (2,)),
               (screen.MOVE, 0, 1, 'a', None, 1, 3, 2, 1, (1,), ()),          # not the threshold
               (screen.MOVE, 0, 1, 'a', None, 1, 3, 2, 1, (1, 1), ()),
               (screen.MOVE, 0, 1, None, None, 1, 1, 1, 1, (1,), ())]
        for req, cv in zip(bad, run_req_set(bad)):
            self.assertIsNone(cv['pages'], req)
            if req[3]:
                self.assertIsNone(self.py(req), req)

    def test_one_seed_reads_as_before(self):
        for req in [(screen.SIGN, 0, 0, 'a', 'hello', 0, 1, 1, 1, ()), (screen.SIGNUP, 0, 3, 'a', bytes(16), 0, 1, 1, 1, ()),
                    (screen.SHARE_KEY, 0, 0, 'a', None, 0, 1, 1, 1, ()), (screen.EVERYDAY, 0, 0, None, None, 0, 1, 1, 1, ())]:
            cv = run_req_set([req])[0]['pages']
            plain = screen.pages(req[0], context=req[3], message=req[4] if req[0] == screen.SIGN else None,
                                 generation=req[2], hash32=bytes.fromhex('deadbeef'),
                                 challenge=req[4] if req[0] == screen.SIGNUP else None)
            self.assertEqual(cv, [list(p) for p in plain])
            self.assertFalse(any('seeds' in b for _, b in cv))

    def test_bad_signers_refused(self):
        bad = [(2, 2, (1,)), (2, 2, (1, 1)), (2, 2, (1, 3)), (3, 2, (0, 1)), (3, 2, (1, 2, 3)), (3, 2, ()),
               (3, 4, (1, 2, 3, 3)), (16, 2, (1, 2)), (3, 0, ())]
        reqs = [(screen.SIGN, 0, 0, 'a', 'hello', 0, n, m, 1, sg) for n, m, sg in bad]
        for req, cv in zip(reqs, run_req_set(reqs)):
            self.assertIsNone(cv['pages'], req)
            self.assertIsNone(self.py(req), req)


class OldSeedScreens(KeySetScreens):
    """A request signed (partly) by old seeds says so on a page of its own, also with one seed; C and Python agree,
    it fits at 15 signers all old, and an old seed that is not a signer, or in a request that cannot use one,
    is refused."""

    SETS = [(1, 1, (1,), (1,)), (2, 2, (1, 2), (1,)), (2, 2, (1, 2), (2,)), (2, 2, (1, 2), (1, 2)),
            (3, 2, (1, 3), (3,)), (3, 2, (3, 1), (1, 3)), (5, 3, (1, 3, 5), (3,)),
            (15, 8, tuple(range(1, 9)), tuple(range(1, 9))), (15, 15, tuple(range(1, 16)), tuple(range(1, 16))),
            (15, 15, tuple(range(15, 0, -1)), (15, 1, 7)), (15, 1, (15,), (15,)), (15, 15, tuple(range(1, 16)), (9,))]

    def reqs(self):
        out = []
        for n, m, sg, old in self.SETS:
            for c in ('a', 'x' * 64):
                for w in (0, 3):
                    out += [(screen.SIGN, w, 0, c, 'Pay 4 USD', 0, n, m, 1, sg, old),
                            (screen.REPLACE, w, 9, c, None, 0, n, m, 1, sg, old),
                            (screen.CONTACT, w, 0, c, 'me@example.org', 7, n, m, 1, sg, old),
                            (screen.CONTACT, w, 0, c, None, 7, n, m, 1, sg, old),
                            (screen.SWAP, w, 0, c, None, 1048576, n, m, n, sg, old),
                            (screen.SWAP, w, 0, c, None, 0, n, m, 1, sg, old),
                            (screen.SHARE_KEY, w, 0, c, None, 0, n, m, old[0], (), (old[0],))]
        return out

    def test_the_old_seeds_are_named(self):
        req = (screen.SIGN, 0, 0, 'a', 'hello', 0, 3, 2, 1, (1, 3), (3,))
        pages = run_req_set([req])[0]['pages']
        self.assertIn(['Old Seed', 'Signed with the\nold seed of slot:\n3'], pages)
        req = (screen.SIGN, 0, 0, 'a', 'hello', 0, 1, 1, 1, (1,), (1,))
        pages = run_req_set([req])[0]['pages']
        self.assertEqual([p for p in pages if p[0] == 'Old Seed'], [['Old Seed', 'Signed with the\nold seed of slot:\n1']])
        self.assertFalse(any('seeds sign' in b for _, b in pages))
        req = (screen.SIGN, 0, 0, 'a', 'hello', 0, 15, 15, 1, tuple(range(1, 16)), tuple(range(1, 16)))
        pages = run_req_set([req])[0]['pages']
        self.assertIn(['Old Seed', 'Signed with the\nold seeds of slots:\n1 2 3 4 5\n6 7 8 9 10\n11 12 13 14 15'], pages)
        for _, body in pages:
            self.assertLessEqual(screen_lines(body), TEXT_LINES, body)
        # the share-key page says the key is the old seed's
        req = (screen.SHARE_KEY, 0, 0, 'a', None, 0, 3, 2, 2, (), (2,))
        self.assertIn(['Share Key', 'Key of the old\nseed #2 of 3'], run_req_set([req])[0]['pages'])
        req = (screen.SHARE_KEY, 0, 0, 'a', None, 0, 1, 1, 1, (), (1,))
        self.assertIn(['Share Key', 'Key of the old\nseed'], run_req_set([req])[0]['pages'])

    def test_the_seeds_of_an_everyday_key(self):
        """Each seed's mark and where it comes from, in words that fit, for every value there can be"""
        for n in 1, 2, 3, 15:
            for value in (0, 2, 3, 16, 18, 19):
                marks = [bytes([0xcd] * 7 + [i]) for i in range(n)]
                origins = bytes([value] + [3] * (n - 1))
                got = run_req_set([(screen.EVERYDAY, 1, 5, None, None, 0, n, 1, 1, (), (),
                                    b''.join(m + bytes([o]) for m, o in zip(marks, origins)))])[0]['pages']
                want = screen.pages(screen.EVERYDAY, wallet=1, generation=5, slots=n, marks=marks, origins=origins)
                self.assertEqual(got, [list(p) for p in want])
                seeds = [b for _, b in got if 'cdcd cdcd cdcd cd' in b]
                self.assertEqual(len(seeds), n)
                self.assertEqual('Words typed back.' in seeds[0], value >= 16)
                self.assertEqual('Made on this device.' in seeds[0], value & 15 == 3)
                self.assertTrue(all(len(b) < 100 and screen_lines(b) <= TEXT_LINES
                                    and all(screen_lines(x) == 1 for x in b.split('\n')) for b in seeds))

    def test_no_old_seed_reads_as_before(self):
        for n, m, sg in KeySetScreens.SETS:
            base = (screen.SIGN, 0, 0, 'a', 'hello', 0, n, m, 1, sg)
            self.assertEqual(run_req_set([base])[0], run_req_set([base + ((),)])[0])
            self.assertFalse(any(t == 'Old Seed' for t, _ in run_req_set([base])[0]['pages']))

    def test_bad_old_refused(self):
        bad = [(screen.SIGN, 0, 0, 'a', 'hello', 0, 3, 2, 1, (1, 3), (2,)),      # not a signer
               (screen.SIGN, 0, 0, 'a', 'hello', 0, 2, 2, 1, (1, 2), (3,)),
               (screen.SIGNUP, 0, 3, 'a', bytes(16), 0, 2, 2, 1, (1, 2), (1,)),   # a sign-up uses current seeds
               (screen.SIGNUP, 0, 3, 'a', bytes(16), 0, 1, 1, 1, (1,), (1,)),
               (screen.WATCHONLY, 0, 0, None, None, 0, 2, 2, 1, (), (1,)),
               (screen.EVERYDAY, 0, 0, None, None, 0, 2, 2, 1, (), (1,)),
               (screen.SHARE_KEY, 0, 0, 'a', None, 0, 3, 2, 2, (), (1,)),           # not the slot's own
               (screen.SHARE_KEY, 0, 0, 'a', None, 0, 3, 2, 2, (), (1, 2)),
               (screen.SIGN, 0, 0, 'a', 'hello', 0, 1, 1, 1, (1,), (2,))]
        for req, cv in zip(bad, run_req_set(bad)):
            self.assertIsNone(cv['pages'], req)
            self.assertIsNone(self.py(req), req)


if __name__ == '__main__':
    unittest.main()
