"""The Python half of the tests: `make DIR` writes what the phone's code has to read, `check DIR` reads what it wrote, and
`computer DIR PORT SEEDS` and later `again DIR PORT SEEDS` are a computer beside the software device at that port."""

import hashlib
import json
import os
import random
import re
import shutil
import struct
import sys
import tempfile
import unittest.mock
import urllib.parse
from itertools import islice

HOST = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'host')
sys.path.insert(0, HOST)

from authority import aead, app as APP, asking, cbor, contacts as C, device, encryption, hashsig, keys as K, passkeys as PK, secp, passwords as W, protocol as P, sites as S     # noqa: E402
from authority.holder import SoftwareHolder     # noqa: E402
from authority.recognizer import Recognizer     # noqa: E402
from browser import address     # noqa: E402
from authority.secret_store import FileStore, StoreHolder, everyday_record, put_everyday     # noqa: E402
from tests import p256     # noqa: E402
from desktop import carry, computers, hot, phone, qr, replace      # noqa: E402

WORDS = ['abandon ' * 11 + 'about', 'legal winner thank year wave sausage worth useful legal winner thank yellow',
         'zoo ' * 11 + 'wrong']
SEEDS = [K.bip39_seed(m) for m in WORDS]
OLD_WORDS = ['letter advice cage absurd amount doctor acoustic avoid letter advice cage above',
             'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic']
MOVED = [(67726584, 'chat/ana/3sz27b3v'), (67726584, 'chat/ben/3sz27b3v'), (70737669, 'file/ana/3sz27b3v')]
P_LONGEST = 40000, 40000, 80000, 80000, 120000        # characters of the answers behind the "#"
LOGINS = ['me@mail.example', '', 'J\u00fcrgen \u5c71\u7530', '\U0001f511 key "x" \\ /', 'a\u0301']
TYPED = '''https://www.Shop.example/login?x=1#a|shop.example| Shop.Example. |http://me:pw@shop.example:8443/|www.com|localhost:3000
https://b\u00fccher.example|xn--bcher-kva.example|10.0.0.7||   |my bank|https://|/|a..b|.|a/../b c|http://[::1|\u2603.\x00|shop!.example|me@
a%41.example|x..|\uff33\uff28\uff2f\uff30.example|sho\u00adp.example|a\u2100b.example|\u00df.example|\u0130.example|a\u3002b|b\u00fccher\u3002|www.a.b.
www.shop.example.|-a.example|a_b.c|1e5|http:///x|//shop.example|ftp://a.b|http://a.b:abc|a.b:1:2|me@x@shop.example|shop.example\\x
\x01http://a.b|ht!tp://a.b|://a.b|http:a.b|foo:bar|www.|www..a|WWW.WWW.example|a\u200db.example|\u0645\u062b\u0627\u0644.example|\u0430pple.example
\u00a0shop.example\u2003|shop\u00a0x.example|user@www.shop.example|https://shop.example@evil.example/|https://evil.example\\@shop.example/
xn--.example|\u212a.example|a.example:443|HTTPS://A.EXAMPLE|https:/a.example|a;b.example|a.example.|\x85a.example|a\x1fb.example'''


def branches(generation, seeds):
    return [K.everyday_branch(s, 0, generation) for s in seeds]


def now(generation: int, seeds: int) -> S.Now:
    return S.Now(generation, branches(generation, SEEDS[:seeds]), [hot.mark_of(s) for s in SEEDS[:seeds]])


def pack(bs) -> str:
    return ' '.join(c.hex() + k.hex() for c, k in bs)


def a_list(rng, n: int, clock=1_800_000_000) -> S.Sites:
    s = S.Sites()
    S.time.time = lambda: clock
    for i in range(n):
        s.add(f's{i % 7}.example', now(i % 3, rng.choice([1, 1, 3])), f'{rng.choice(LOGINS)} {i}', rng.choice([S.EVERYDAY, S.DEVICE]), rng.choice(list(W.STYLES)))
    for e in s.shown()[::3]:
        s.change(e['id'], now(2, 3))
    s.remove(s.shown()[0]['id'])
    for i in range(n // 4):
        s.add_passkey(rng.randbytes(32), f's{i % 7}.example', rng.randbytes(rng.choice([0, 1, 16, 64])),
                      f'{rng.choice(LOGINS)} {i}', now(i % 3, rng.choice([1, 3]))) if i % 4 else \
            s.add_passkey(rng.randbytes(32), 'long.example', rng.randbytes(64), '', now(0, 1))
        if i % 5 == 0:
            s.add_passkey(rng.randbytes(32), f's{i % 7}.example', rng.randbytes(16), 'me', now(i % 3, 1), S.EVERYDAY)
    s.remove_passkey(s.shown_passkeys()[1]['id'])
    return s


def gray(rows, scale: int = 4) -> bytes:
    size = len(rows) + 8
    out = bytearray(b'\xff' * (size * size * scale * scale))
    for y, row in enumerate(rows):
        line = b'\xff' * 4 * scale + b''.join((b'\0' if d else b'\xff') * scale for d in row) + b'\xff' * 4 * scale
        for k in range(scale):
            at = ((y + 4) * scale + k) * size * scale
            out[at:at + size * scale] = line
    return struct.pack('>I', size * scale) + bytes(out)


def alone(d: str, write):
    """What a phone without a device gets"""
    rng = random.Random(4)
    lines = []      # seeds as somebody types them, and what a device or a computer would give for each
    for n in (12, 15, 18, 21, 24):
        for _ in range(6):
            words = K._entropy_to_words(rng.randbytes(n * 4 // 3))
            seed = K.bip39_seed(' '.join(words))
            g = rng.choice([0, 1, 16, 1023])
            lines.append('|'.join([' '.join(words), str(g), pack([K.everyday_branch(seed, 0, g)]), hot.mark_of(seed)]))
    write('words.txt', '\n'.join(lines))

    words, home = K._entropy_to_words(rng.randbytes(32)), tempfile.mkdtemp(dir=d)       # a computer that keeps the seed itself
    seed, store = K.bip39_seed(' '.join(words)), FileStore(home)
    old, key = [K.everyday_branch(seed, 0, 1)], [K.everyday_branch(seed, 0, 2)]
    put_everyday(store, '0', everyday_record(0, 2, key))
    replace.keep(store, 1, old)
    book = computers.Book(home)
    book.generation, book.seeds = 2, [hot.mark_of(seed)]
    book.save()
    s, now = S.Sites(), S.Now(2, key, book.seeds)
    s.add('old.example', S.Now(1, old, book.seeds), 'me')
    s.add('shop.example', now, 'me@mail.example')
    S.write(os.path.join(home, S.NAME), s.seal(key, 0, 2))
    text, fits = phone.code(home, store, 'ABCD EFGH 2345')
    write('brought.json', text)
    write('brought.txt', '\n'.join([str(fits), ' '.join(words), pack(old), pack(key),
                                    W.write(W.everyday_key(old, 'old.example', 0)), W.write(W.everyday_key(key, 'shop.example', 0))]))
    shutil.rmtree(home)



def make(d: str):
    rng = random.Random(1)

    def write(name, data):
        with open(os.path.join(d, name), 'wb') as f:
            f.write(data if isinstance(data, bytes) else data.encode())
    lines = []
    texts = [t for line in TYPED.split('\n') for t in line.split('|')] + ['x' * 64, 'x' * 65, '\u00fc' * 70]
    parts = ['shop', 'www.', '.', '..', 'example', '@', ':', '/', '://', 'http', '#', '?', '%', '\u00fc', '\u3002', 'XN--', '-', '_', ' ',
             '\t', '\x00', '\uff0f', '\u2024', '9', 'a', '\\', '\ufeff', '\u1e9e', '\u03c2', '[', '\U0001f511', '\u0378']
    texts += [''.join(rng.choice(parts) for _ in range(rng.randrange(1, 8))) for _ in range(20000)]
    for t in texts:
        if '[' in t or '%' in t:        # an IPv6 address or a zone is not looked into on the phone
            continue
        try:
            site = W.site_name(t)
        except ValueError:
            site = ''
        lines.append(t.encode('utf-16-be').hex() + ' ' + site)
    write('names.txt', '\n'.join(lines))

    lines = []
    for n in (1, 3):
        for _ in range(12):
            site, number, g = rng.choice(['a.example', 'xn--bcher-kva.example', 'x' * 64]), rng.randrange(1024), rng.randrange(3)
            bs = branches(g, SEEDS[:n])
            for style in W.STYLES:
                lines.append('|'.join([pack(bs), site, str(number), style, W.write(W.everyday_key(bs, site, number), style),
                                       W.device_key(SEEDS[:n], 0, site, number).hex(),
                                       W.write(W.device_key(SEEDS[:n], 0, site, number), style)]))
    write('passwords.txt', '\n'.join(lines))

    lines = []      # links that ask to sign in, and what the app on a computer makes of them
    back = '/authority/v0/return/signin'
    def link(**q):
        q = {'context': 'shop.example', 'challenge': 'ab' * 16, 'action': 'signin', **q}
        q.setdefault('return', APP.return_url(q['context'], 'signin') if APP.context_valid(q['context']) else 'https://x' + back)
        return urllib.parse.urlencode({k: v for k, v in q.items() if v is not None})
    asks = [link(), link(context='shop.example:8443'), link(context='127.0.0.1:8080'), link(context='localhost'),
            link(context='xn--bcher-kva.example'), link(more='x'), link(action='signup', **{'return': 'https://shop.example' + back}),
            link(action='signup', **{'return': 'https://shop.example' + back.replace('signin', 'signup')}),
            link(**{'return': 'https://shop.example' + back.replace('signin', 'signup')}),
            link(action='contact'), link(action='replace'), link(action=None), link(challenge='AB' * 16), link(challenge='ab' * 15),
            link(challenge=None), link(context='evil.example', **{'return': 'https://shop.example' + back}),
            link(**{'return': 'http://shop.example' + back}), link(**{'return': 'https://shop.example' + back + '?x'}),
            link(**{'return': 'https://shop.example/x'}), link(**{'return': 'https://shop.example.evil.example' + back}),
            link(context='shop.example@evil.example'), link(context='shop.example/x'), link(context='Shop.example'), link(context='a' * 65),
            link() + '&context=evil.example', link() + '&action=signin', link(context='shop.example\n'), link(context='sh\u00f6p.example'),
            link(context='127.0.0.1.evil.example'), link(context='localhost:1@evil.example')]
    for a in asks:
        try:
            r = APP.request_of(a)
            what = {'signin': 'ok ', 'signup': 'new '}[r['action']] + r['context'] if r['action'] != 'contact' else 'ELSEWHERE'
        except P.ProtocolError:
            what = 'ELSEWHERE' if 'action=contact' in a else 'NOT_A_LINK'
        lines.append(f'allodialkey://authorize?{a}|{what}')
    write('links.txt', '\n'.join(lines))

    alone(d, write)
    write('marks.txt', '\n'.join(hot.mark_of(s) for s in SEEDS))
    for n in (1, 3):
        s = a_list(rng, 60)
        write(f'list{n}.sealed', s.seal(branches(2, SEEDS[:n]), 0, 2))
        write(f'list{n}.keys', '\n'.join(pack(branches(g, SEEDS[:n])) for g in range(4)))
        write(f'list{n}.json', json.dumps(s.inside(), separators=(',', ':')))
        write(f'list{n}.ranks', '\n'.join(i + ' ' + S._rank(e)[2].hex() for i, e in s.entries.items()))
        write(f'list{n}.carried', s.carry(branches(2, SEEDS[:n]), 2))
    write('empty.sealed', S.Sites().seal(branches(2, SEEDS[:1]), 0, 2))
    write('identity.sealed', S.Sites().seal(branches(2, SEEDS[:1]), 5, 2))

    # one list, then changed apart in two places
    one = a_list(rng, 20)
    write('merge0.sealed', one.seal(branches(2, SEEDS[:1]), 0, 2))
    two = S.Sites(one.entries.values(), one.passkeys.values())
    S.time.time = lambda: 1_800_000_100
    ids = [e['id'] for e in one.shown() if not e['before']]
    two.change(ids[0], now(2, 1))
    two.remove(ids[1])
    two.add('new.example', now(2, 1))
    two.remove_passkey(two.shown_passkeys()[0]['id'])
    two.add_passkey(rng.randbytes(32), 'new.example', b'me', 'me', now(2, 1))
    write('merge1.sealed', two.seal(branches(2, SEEDS[:1]), 0, 2))
    S.time.time = lambda: 1_800_000_050
    one.change(ids[0], now(2, 1), style=W.SYMBOL)
    one.rename(ids[2], 'other')
    one.add('new.example', now(2, 1))
    write('merge2.sealed', one.seal(branches(2, SEEDS[:1]), 0, 2))
    n = one.merge(two)
    write('merged.json', f'{n}\n' + json.dumps([e for e in sorted(one.entries.values(), key=lambda e: e['id'])], separators=(',', ':')))

    # two lists that were changed apart in every way: merging gives the same as here, and the same from either side
    for i in range(40):
        ids = iter(rng.sample(range(10 ** 15, 10 ** 16), 80))

        def some(old):
            out = S.Sites(old.entries.values(), old.passkeys.values())
            for _ in range(12):
                S.time.time = lambda: 1_800_000_000 + rng.randrange(40)
                have = [e['id'] for e in out.shown()]
                what, one = rng.randrange(8 if have else 1), rng.choice(have) if have else ''
                try:
                    if what < 2:
                        e = out.add(f'm{rng.randrange(6)}.example', now(1, rng.choice([1, 3])), kind=rng.choice([S.EVERYDAY, S.DEVICE]))
                        del out.entries[e['id']]
                        e = dict(e, id=str(next(ids)))
                        out.entries[e['id']] = e
                    else:
                        [None, None, lambda: out.change(one, now(rng.randrange(3), rng.choice([1, 3]))), lambda: out.undo(one), lambda: out.done(one),
                         lambda: out.remove(one), lambda: out.rename(one, rng.choice(['', 'x', 'y'])),
                         lambda: out.settle(one, rng.choice(list(islice(out.could_be(one, now(1, 1)), 9))))][what]()
                except S.SitesError:
                    pass
            for _ in range(rng.randrange(6)):
                S.time.time = lambda: 1_800_000_000 + rng.randrange(3)
                key, have = rng.choice(pool), out.shown_passkeys()
                if rng.randrange(3) or not have:
                    out.add_passkey(key, f'm{rng.randrange(3)}.example', rng.choice([b'a', b'b']), rng.choice(LOGINS), now(rng.randrange(3), 1))
                else:
                    out.remove_passkey(rng.choice(have)['id'])
            return out
        pool = [rng.randbytes(32) for _ in range(5)]
        base = some(S.Sites())
        left, right = some(base), some(base)
        for one, when in ((left, 2 << S.CLOCK | S.ENDLESS), (right, 1_800_000_100), (right, 1 << S.CLOCK | S.ENDLESS)):     # and the last times there are
            if one.entries and i % 3 == 0:
                e = rng.choice(list(one.entries.values()))
                one.entries[e['id']] = dict(e, changed=when)
        bs, both = branches(2, SEEDS[:1]), []
        for name, one in (('a', left), ('b', right)):
            raw = one.carry(bs, 2)
            write(f'apart{i}{name}.carried', raw)
            both.append(S.Sites.carried(raw, bs))
        left, right = both
        again = S.Sites(left.entries.values(), left.passkeys.values())
        n, m = left.merge(right), again.merge(right, earlier=True)
        write(f'apart{i}.json', '\n'.join([str(n), json.dumps(left.inside(), separators=(',', ':')),
                                           str(m), json.dumps(again.inside(), separators=(',', ':'))]))
        # what each password could be, and the list once one of them is said to be right
        lines = [hot.mark_of(SEEDS[0])]
        for e in left.shown():
            could = list(islice(left.could_be(e['id'], now(2, 1)), 60))
            told = S.Sites(left.entries.values(), left.passkeys.values(), left.generation)
            told.settle(e['id'], could[len(could) // 3])
            inside = json.dumps(told.inside(), separators=(',', ':'))
            lines += [e['id'], json.dumps(could, separators=(',', ':')),
                      re.sub(f'("id":"{e["id"]}".*?"changed":)[0-9]+', r'\g<1>0', inside)]       # by the clock
        write(f'could{i}.json', '\n'.join(lines))

    # whatever the wire carries
    lines = []

    def thing(depth=0):
        k = rng.randrange(8 if depth < 3 else 6)
        if k == 6:
            return [thing(depth + 1) for _ in range(rng.randrange(30))]
        if k == 7:
            return {rng.choice('abcdefgh') * rng.randrange(1, 30): thing(depth + 1) for _ in range(rng.randrange(5))}
        return [None, True, False, rng.choice([0, 23, 24, 255, 256, 65535, 65536, 2**32, 2**53, -1, -25, -2**40]),
                rng.randbytes(rng.choice([0, 1, 23, 24, 300])), rng.choice(LOGINS)][k]
    for _ in range(300):
        m = {'id': str(rng.randrange(1000)), 'method': 'x', 'params': thing()}
        lines.append(cbor.encode(m).hex() + ' ' + device.framed(m).hex())
    write('cbor.txt', '\n'.join(lines))

    # which entry of a list an address belongs to
    sites = ['shop.example', 'login.shop.example', 'github.io', 'me.github.io', 'co.uk', 'shop.co.uk', '10.0.0.7', 'localhost',
             'www.com', 'ck', 'www.ck', 'foo.ck', 'kawasaki.jp', 'city.kawasaki.jp', 'xn--bcher-kva.example', 'blogspot.com', 'azure.com',
             'example']
    hosts = ['shop.example', 'www.shop.example', 'a.login.shop.example', 'evilshop.example', 'shop.example.evil.example', 'x.github.io',
             'me.github.io', 'a.me.github.io', 'shop.co.uk', 'www.shop.co.uk', 'a.shop.co.uk', 'x.co.uk', '1.10.0.0.7', '10.0.0.7', 'a.localhost',
             'www.www.com', 'a.www.com', 'b.www.ck', 'a.foo.ck', 'a.b.foo.ck', 'a.city.kawasaki.jp', 'a.b.kawasaki.jp', 'xn--bcher-kva.example',
             'a.blogspot.com', 'www.github.io', 'a.eastus.cloudapp.azure.com', 'portal.azure.com', 'shop.example.', 'SHOP.example', 'shop.example:8443', 'a..b', '']
    lines = []
    for h in hosts:
        try:
            host = address.host('https://' + h)
        except address.NoAddress:
            host = ''
        found = {e['site'] for e in address.closest([{'site': s} for s in sites], host)} if host else set()
        lines.append(f'{h}|{host if ":" not in h else ""}|{",".join(sorted(found)) if ":" not in h else ""}')
    write('addresses.txt', ' '.join(sites) + '\n' + '\n'.join(lines))
    lines = []      # and around every kind of rule there is
    for rule in rng.sample(sorted(address._rules()), 3000):
        name = rule.lstrip('!').replace('*', 'any')
        site = rng.choice([name, name.partition('.')[2] or name, 'shop.' + name])
        host = rng.choice(['', 'www.', 'a.', 'a.b.']) + rng.choice([name, site])
        lines.append(f'{site} {host} {int(address.covers(site, host))}')
    write('covers.txt', '\n'.join(lines))

    # what pages ask for as a passkey, and the answers that the helper on a computer gives them
    lines = []
    for i in range(60):
        site, origin = rng.choice([('shop.example', 'https://shop.example'), ('shop.example', 'https://login.shop.example:8443'),
                                   ('localhost', 'http://localhost:8080')])
        key, pubkey, sig, user = rng.randbytes(32), rng.randbytes(64), rng.randbytes(rng.randint(60, 72)), rng.randbytes(rng.choice([1, 16, 64]))
        challenge, props, others = PK.b64(rng.randbytes(rng.choice([16, 32, 33]))), rng.random() < .5, [rng.randbytes(n) for n in (16, 32, 64)]
        named = [{'type': 'public-key', 'id': PK.b64(x), 'transports': ['internal']} for x in others[:rng.randrange(4)]]
        new = {'rp': {'name': 'The shop', 'id': site}, 'user': {'id': PK.b64(user), 'name': rng.choice(LOGINS), 'displayName': 'Me'},
               'challenge': challenge, 'pubKeyCredParams': [{'type': 'public-key', 'alg': a} for a in (-8, -7, -257)], 'timeout': 60000,
               'excludeCredentials': named, 'authenticatorSelection': {'residentKey': 'required'}, 'extensions': {'credProps': True} if props else {}}
        use = {'challenge': challenge, 'rpId': site, 'allowCredentials': named, 'userVerification': 'required'}
        made = PK.created(site, key, pubkey, PK.client_data(PK.CREATE, challenge, origin, False), props=props)
        client = PK.client_data(PK.GET, challenge, origin, False)
        lines += [json.dumps([origin + rng.choice(['', '/']), new, use, S.clean_login(new['user']['name']), key.hex(), pubkey.hex(), sig.hex(), user.hex(),
                              hashlib.sha256(client).hexdigest(), made, PK.signed(key, PK.use_data(site), sig, client, user)])]
    write('passkeys.txt', '\n'.join(lines))

    with open(os.path.join(d, 'list1.sealed')) as f:
        raw = f.read()
    os.makedirs(os.path.join(d, 'codes'), exist_ok=True)
    for i, p in enumerate(qr.pieces(raw)):
        write(f'codes/{i:03}.gray', gray(qr.code(p)))
    write('codes.txt', '\n'.join(p.encode().hex() for p in qr.pieces(raw)))


def check(d: str):
    for n in (1, 3):
        with open(os.path.join(d, f'java{n}.sealed'), 'rb') as f:
            raw = f.read()
        s = S.Sites.open(raw, branches(2, SEEDS[:n]), 0, 2)
        with open(os.path.join(d, f'java{n}.json')) as f:
            assert json.load(f) == s.inside(), n
        assert len(s.shown()) > 10
        with open(os.path.join(d, f'java{n}.carried'), 'rb') as f:
            assert S.Sites.carried(f.read(), branches(2, SEEDS[:n])).inside() == s.inside()
        # the same nonce gives the same file, byte for byte
        nonce = bytes.fromhex(json.loads(raw)['nonce'])
        real, os.urandom = os.urandom, lambda n: nonce
        try:
            assert s.seal(branches(2, SEEDS[:n]), 0, 2) == raw
        finally:
            os.urandom = real
    changes = [hashlib.sha256(bytes([i])).digest() for i in range(7)]
    with open(os.path.join(d, 'tops.txt')) as f:
        assert f.read().split() == [C.signed(806589, C.tree(changes[:i])[0]).hex() for i in range(1, 8)]
    with open(os.path.join(d, 'answers.txt')) as f:
        answers = f.read().split('\n')
    assert len(answers) == 5
    for i, line in enumerate(answers):
        to, _, body = line.partition('#')
        assert to == 'https://shop.example/authority/v0/return/' + ('signin' if i < 2 else 'signup'), to
        q = urllib.parse.parse_qs(body, strict_parsing=True)
        assert list(q) == ['body'] and re.fullmatch('body=[0-9a-z_%]+', body) and len(line) < P_LONGEST[i], len(line)
        body, rec = json.loads(q['body'][0]), Recognizer('shop.example')
        n = (1, 3, 1, 1, 3)[i]
        h = SoftwareHolder(SEEDS[:n])
        h.generation = 2
        asked = {'context': 'shop.example', 'challenge': 'ab' * 16}
        if i < 2:       # the recognizer finds the account by it, as for a computer that never saw the account made
            rec.signup(h.signup(rec.info(), 'shop.example'))
            assert set(body) == set(SoftwareHolder(SEEDS[:n]).signin(asked, 'shop.example'))
        elif i == 2:        # the words of a seed make the very account that a computer makes of them
            ours = h.signup(asked, 'shop.example')
            assert set(body) == set(ours) and all(body[k] == ours[k] for k in ('keys', 'threshold', 'everyday', 'everyday_hash', 'generation'))
        with unittest.mock.patch.object(rec, '_consume', lambda b: bytes.fromhex(b['challenge'])):
            act = rec.signin if i < 2 else rec.signup
            for name in [k for k in body if 'sig' in k] + ['challenge']:
                old = body[name]
                body[name] = 'cd' * (len(old) // 2) if name != 'sigs' else [dict(old[0], hash_sig='00' * 17088), *old[1:]]
                r = act(body)
                assert not r['ok'] and r['error'] in ('bad signature', 'bad owner signature', 'bad everyday signature'), (name, r)
                body[name] = old
            r = act(body)
            assert r['ok'], r
            if i < 2:
                assert r['generation'] == 2
            else:
                account = rec.accounts[r['account']]
                assert (account['generation'], len(account['keys']), account['threshold']) == (2, n, (n + 1) // 2)
                assert rec.signin(h.signin(rec.info() | asked, 'shop.example'))['ok']      # and a computer signs in there
    with open(os.path.join(d, 'errand.txt')) as f:      # what Allodial Drive gets, opened as it would
        for line in f.read().split('\n'):
            n, asked, answer, origins = line.split('|')
            n, asked, raw = int(n), [int(g) for g in asked.split(',') if g], bytes.fromhex(answer)
            secret = 5
            to, theirs, name = secp.ser_compressed(secp.point_mul(secp.G, secret)), raw[1:34], 'program:allodial-suite'
            shared = hashlib.sha256(secp.ser_compressed(secp.point_mul(secp.parse_compressed(theirs), secret))).digest()
            seal = secp.tagged_hash('authority/v0/key-answer-1', shared + to + theirs + name.encode())
            plain = aead.decrypt(seal, bytes(12), b'', raw[34:])
            assert raw[0] == 1 and plain[0] == n and plain[1:1 + 9 * n].hex() == ''.join(
                hot.mark_of(s) + origins[2 * i:2 * i + 2] for i, s in enumerate(SEEDS[:n]))
            pairs = plain[1 + 9 * n:]
            got = [(int.from_bytes(pairs[i:i + 4], 'big'), pairs[i + 4:i + 36]) for i in range(0, len(pairs), 36)]
            want = [k for g in (2, *sorted(asked, reverse=True)) for k in encryption.keys_for(name, [(g, branches(g, SEEDS[:n]))])]
            assert got[0] == want[0] and sorted(got) == sorted(want), (n, asked)
            assert [g for g, _ in got] == sorted((g for g, _ in got), reverse=True)
    with open(os.path.join(d, 'lock.txt')) as f:
        for line in f.read().split('\n'):
            n, raw = line.split('|')
            raw = bytes.fromhex(raw)
            assert raw[0] == 1 and asking.open_file_key(bytes(31) + b'\5', bytes(range(16)), 'Taxes 2026.pdf', raw[1:]) == (int(n), b'\xcd' * 32)
    print('python reads what the phone wrote')


def _home(d: str):
    home = os.path.join(d, 'home')
    return home, FileStore(home), computers.Book(home)


def computer(d: str, port: str, seeds: str):
    """Leaves the device locked, with a list, and in DIR the codes the app would show to connect a phone."""
    n = int(seeds)
    home, store, book = _home(d)
    with device.Device.tcp('127.0.0.1', int(port)) as dev:
        dev.call('debug_clean_reset')
        dev.debug_set_mnemonic(WORDS[0], mnemonics=WORDS[1:n], threshold=(n + 1) // 2)
        assert dev.auth_user(holder=StoreHolder(store))      # sets the PIN
        dev.call('logout')
        assert dev.auth_user(holder=StoreHolder(store))
        book.generation = 1
        text = computers.add_phone(dev, 'My phone', store, book)
        replace.move(dev, home, store, generation=1)
        s = S.Sites()
        for site, login, kind in (('shop.example', 'me@mail.example', S.EVERYDAY), ('bank.example', '', S.DEVICE),
                                  ('forum.example', 'somebody', S.EVERYDAY), ('mail.example', 'me', S.EVERYDAY)):
            s.add(site, now(1, n), login, kind)
        s.change(next(e['id'] for e in s.shown() if e['site'] == 'forum.example'), now(1, n))
        S.write(os.path.join(home, S.NAME), s.seal(branches(1, SEEDS[:n]), 0, 1))
        assert carry.sync(dev, home, store) == 0 and carry.state(home) == (carry.SAME, 0)
        dev.call('logout')
    for i, p in enumerate(qr.pieces(text)):
        with open(os.path.join(d, f'pairing-{i:03}.gray'), 'wb') as f:
            f.write(gray(qr.code(p)))
    want = {e['site'] + ' ' + which: W.write((W.everyday_key(branches(1, SEEDS[:n]), e['site'], e[which]['number'])
            if e[which]['kind'] == S.EVERYDAY else W.device_key(SEEDS[:n], 0, e['site'], e[which]['number'])), e[which]['style'])
            for e in s.shown() for which in ('now', 'before') if e[which]}
    with open(os.path.join(d, 'want.txt'), 'w') as f:
        f.write('\n'.join(f'{k} {v}' for k, v in want.items()))


def again(d: str, port: str, seeds: str):
    """The same computer once more, after the phones: it takes in what they did, and replaces the everyday key."""
    n = int(seeds)
    home, store, book = _home(d)

    def mine():
        return S.Sites.open(S.read(home), branches(book.generation, SEEDS[:n]), 0, book.generation)
    with device.Device.tcp('127.0.0.1', int(port)) as dev:
        assert dev.auth_user(holder=StoreHolder(store))
        ours = mine()       # changed here too meanwhile
        ours.add('computer.example', now(1, n))
        ours.add('both.example', now(1, n))
        S.write(os.path.join(home, S.NAME), ours.seal(branches(1, SEEDS[:n]), 0, 1))
        assert carry.sync(dev, home, store) == 3      # one added, one changed, one removed on the phones
        ours = mine()
        assert [e['site'] for e in ours.shown()] == ['bank.example', 'both.example', 'computer.example', 'forum.example',
                                                     'phone.example', 'shop.example'], ours.shown()
        assert not next(e for e in ours.shown() if e['site'] == 'forum.example')['before']
        replace.move(dev, home, store, generation=2)
        assert carry.sync(dev, home, store) == 0 and carry.state(home) == (carry.SAME, 0)
        assert S.Sites.carried_generation(dev.get_list()[1]) == 2
        dev.call('logout')
    # contacts who have two other seeds of this person (OnDevice.java moves them)
    with open(os.path.join(d, 'old_words.txt'), 'w') as f:
        f.write('\n'.join(OLD_WORDS))
    shutil.copy(os.path.join(HOST, 'authority', 'bip39-english.txt'), os.path.join(d, 'list.txt'))
    with open(os.path.join(d, 'had.txt'), 'w') as f:
        for w, c in MOVED:
            f.write(' '.join(x.hex() for e in C.entry([K.bip39_seed(s) for s in OLD_WORDS], w, c) for x in e) + '\n')
    with open(os.path.join(d, 'again.json'), 'w') as f:
        json.dump(S.Sites.open(S.read(home), branches(2, SEEDS[:n]), 0, 2).inside(), f, separators=(',', ':'))


def signed(d: str, seeds: str):
    """What Messages does with the answers of the device: OnDevice.java had it sign."""
    n, chat = int(seeds), 67726584
    with open(os.path.join(d, 'signed.txt')) as f:
        lines = [[bytes.fromhex(x) for x in line.split()] for line in f]
    assert len(lines) == (3 if n == 1 else 9)
    site, b = 'keys.example', PK.secret(SEEDS[:n], 0, 'keys.example')       # what the phone gave the page
    with open(os.path.join(d, 'passkeys.txt')) as f:
        made, *uses = map(json.loads, f)
    key = PK.unb64(made['id'])
    pubkey = p256.public(PK.key_of(b, key))
    assert made == PK.created(site, key, pubkey, PK.client_data(PK.CREATE, 'AAAA', 'https://keys.example', False))
    assert [PK.unb64(u['response'].pop('userHandle', '')) for u in uses] == [b'\x01', b''] and len(uses) == 2
    for u in uses:
        r = {k: PK.unb64(v) for k, v in u['response'].items()}
        assert u['id'] == made['id'] and r['authenticatorData'] == PK.use_data(site)
        assert r['clientDataJSON'] == PK.client_data(PK.GET, 'AAAA', 'https://keys.example', False)
        assert p256.verify(pubkey, hashlib.sha256(r['authenticatorData'] + hashlib.sha256(r['clientDataJSON']).digest()).digest(), r['signature'])
    with open(os.path.join(d, 'everyday-passkeys.txt')) as f:
        made, used = map(json.loads, f)
    key, r = PK.unb64(made['id']), {k: PK.unb64(v) for k, v in used['response'].items()}
    g = next(g for g in range(8) if PK.is_of(PK.everyday_secret(branches(g, SEEDS[:n]), site), key, PK.EVERYDAY))
    pubkey = p256.public(PK.key_of(PK.everyday_secret(branches(g, SEEDS[:n]), site), key, PK.EVERYDAY))
    assert made == PK.created(site, key, pubkey, PK.client_data(PK.CREATE, 'AAAA', 'https://keys.example', False))
    assert r['userHandle'] == b'\x01' and r['authenticatorData'] == PK.use_data(site) and not PK.is_of(b, key)
    assert p256.verify(pubkey, hashlib.sha256(r['authenticatorData'] + hashlib.sha256(r['clientDataJSON']).digest()).digest(), r['signature'])
    for request, raw in lines:
        q = cbor.decode(request)
        p = q['params']
        assert raw[:2] == bytes([1, n]) and raw[2:2 + 9 * n].hex() == ''.join(hot.mark_of(s) + '00' for s in SEEDS[:n])
        answer = cbor.decode(raw[2 + 9 * n:])
        if q['method'] == 'authority_get_watchonly':
            assert (answer['chain_code'], answer['pubkey']) == K.watchonly_key(SEEDS[p['slot'] - 1], chat)
            assert answer['hash_owner'] == C.hash_owner_key(SEEDS[p['slot'] - 1], chat).public
            continue
        assert set(answer) == ({'signatures'} if q['method'] == 'authority_sign' else {'signatures', 'everyday_pubkey', 'everyday_hash'})
        if q['method'] == 'authority_sign':
            h = device.message_hash(p['context'], p['message'])
        else:
            new = answer['everyday_pubkey'] + answer['everyday_hash']
            assert new == K.everyday_pubkey_from_seeds(SEEDS[:n], chat, p['generation'], p['context'])
            h = K.replace_hash(p['context'], p['generation'], new)
        assert len(p['signers']) == len(answer['signatures'])
        for slot, rho, (key, commitment, sig) in zip(p['signers'], p['entropies'], answer['signatures']):
            assert key == K.owner_pubkey(SEEDS[slot - 1], chat, p['context']) and secp.ae_host_verify(h, key, sig, rho, commitment)
    many(d, n)
    moved(d, n)
    print('python checks what the device signed for the phone')


def moved(d: str, n: int):
    """A row 3 for each contact: the old seeds were typed into the phone, the new ones signed on the device"""
    with open(os.path.join(d, 'moved.txt')) as f:
        request, raw = [bytes.fromhex(x) for x in f.read().split()]
    answer, old = cbor.decode(raw[2 + 9 * n:]), [K.bip39_seed(s) for s in OLD_WORDS]
    assert set(answer) == {'keys', 'tops', 'rows', 'typed_tops', 'typed_rows'}
    wallets, changes = [67726584, 70737669], []
    for (w, c), key in zip(MOVED, answer['keys'], strict=True):
        assert key == K.EverydayKey.of([K.everyday_branch(s, w, 1) for s in SEEDS[:n]], c).public
        changes.append(C.move_hash(c, (2, C.entry(old, w, c)), (min(n, 2), C.entry(SEEDS[:n], w, c)), key, 1, 2))
    ways = [way for w in wallets for way in C.tree([h for (x, _), h in zip(MOVED, changes) if x == w])[1]]
    for (w, c), key, way, sigs, typed in zip(MOVED, answer['keys'], ways, answer['rows'], answer['typed_rows'], strict=True):
        at, new = wallets.index(w), (min(n, 2), C.entry(SEEDS[:n], w, c))
        by_new = [(C.hash_owner_key(s, w).public, C.blind(K.watchonly_key(s, w)[0], c), sig, top)
                  for s, (_, sig), (_, top) in zip(SEEDS[:n], sigs, answer['tops'][at], strict=True)]
        by_old = []
        for s, sig, (chain, point, public, top) in zip(old, typed, answer['typed_tops'][at], strict=True):
            assert (chain, point, public) == (*K.watchonly_key(s, w), C.hash_owner_key(s, w).public)
            by_old.append((public, C.blind(chain, c), sig, top))
        row = C.write_move(2, 1, key, new, (way, by_old), (way, by_new))
        assert C.check(row, C.Contact(w, c, 2, C.entry(old, w, c), 30, 1)) == C.Contact(w, c, *new, 1, 2, key)


def many(d: str, n: int):
    """The rows for many contacts, put together from the answer (docs/PROTOCOL.md section 14) and read as a contact reads them"""
    with open(os.path.join(d, 'many.txt')) as f:
        request, raw = [bytes.fromhex(x) for x in f.read().split()]
    p, answer = cbor.decode(request)['params'], cbor.decode(raw[2 + 9 * n:])
    rows = [(w, a + name) for i, (w, a) in enumerate(C.NAMES.items()) for name, which in p['names'] if which >> i & 1]
    assert set(answer) == {'keys', 'tops', 'rows'} and len(answer['keys']) == len(answer['rows']) == len(rows) > 60
    k, threshold = len(p['signers']), 1 if n == 1 else 2

    def rho(i):
        return secp.tagged_hash('authority/v0/many-random', p['random'] + i.to_bytes(4, 'big'))

    ways = {}
    for w in C.NAMES:
        some = [(c, K.replace_hash(c, 3, key)) for (wallet, c), key in zip(rows, answer['keys']) if wallet == w]
        ways.update(zip([c for c, _ in some], C.tree([h for _, h in some])[1]))
    for r, ((w, c), key, sigs) in enumerate(zip(rows, answer['keys'], answer['rows'])):
        assert key == K.EverydayKey.of([K.everyday_branch(s, w, 3) for s in SEEDS[:n]], c).public
        signers = []
        for s, (slot, (commitment, sig)) in enumerate(zip(p['signers'], sigs)):
            seed, (part, top) = SEEDS[slot - 1], answer['tops'][list(C.NAMES).index(w)][s]
            assert top[:16] == hashsig.randomizer(part, rho(s))
            assert secp.ae_host_verify(K.replace_hash(c, 3, key), K.owner_pubkey(seed, w, c), sig, rho((r + 1) * k + s), commitment)
            signers.append((C.hash_owner_key(seed, w).public, C.blind(K.watchonly_key(seed, w)[0], c), sig, top))
        if r % 9 == 0:
            have = C.Contact(w, c, threshold, C.entry(SEEDS[:n], w, c))
            assert C.check(C.write(3, key, ways[c], signers), have) == have._replace(generation=3, everyday=key)


if __name__ == '__main__':
    {'make': make, 'check': check, 'computer': computer, 'again': again, 'signed': signed}[sys.argv[1]](*sys.argv[2:])
