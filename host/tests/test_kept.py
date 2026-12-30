"""What a released version wrote has to be read by every later one, and the same words have to give the same keys.

  python3 -m unittest tests.test_kept                                 what tests/kept/ holds, as it was written
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_kept      and the flash of a device, with the software device
  DEVICE=tcp:127.0.0.1:30121 python3 -m tests.test_kept write 0.1.0   writes the files of a version, once, when it is released

Nothing in tests/kept/ is ever changed.  If a test here fails, the code is wrong and not the file: somebody's keys,
passwords or list are not coming back.  All of it is made from the seeds of docs/examples.json, which everyone knows."""

import functools
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

from authority import keys as K
from authority import passkeys as PK
from authority import passwords as W
from authority import sites as S
from authority.holder_store import HolderFile
from authority.message import message_hash
from authority.protocol import signin_statement
from authority.secp import schnorr_verify
from authority.secret_store import FileStore, StoreHolder, everyday_record, get_everyday, put_everyday
from desktop import computers, hot, replace, signing
from tests import listed, p256
from tests import test_examples as E
from tests.test_device import connect

KEPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'kept')
VERSIONS = sorted(os.listdir(KEPT)) if os.path.isdir(KEPT) else []
WORDS = [E.ABANDON, E.LEGAL, E.ZOO]
PASSWORD = 'four rather plain words'
CHALLENGE = '5a' * 16
SITES = 'shop.example', 'bank.example', 'xn--bcher-kva.example', 'a.b.c.example'


def digest(v) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()


def examples() -> dict:
    """Each example by a name of its own, as a digest."""
    d = E.examples()
    out = {f'{kind} {n}': digest(e) for kind in ('one_seed', 'accounts', 'passwords', 'passkeys')
           for n, e in enumerate(d[kind], 1)}
    return dict(out, signatures=digest(d['signatures']))


def many() -> dict:
    """More of them than anyone would read, for what only some seeds and sites show."""
    keys, words, passkeys = [], [], []
    for n in range(64):
        entropy = hashlib.sha256(b'kept %d' % n).digest()[:32 if n % 2 else 16]
        seed, site = K.bip39_seed(' '.join(K._entropy_to_words(entropy))), f's{n}.' + 'x' * min(n + 1, 50) + '.example'
        everyday = [K.everyday_branch(seed, n % 3, n)]
        keys.append([seed.hex(), K.owner_pubkey(seed, n % 3, site).hex(), K.owner_hash_key(seed, n % 3, site).public.hex(),
                     K.everyday_seckey_from_branches(everyday, site).hex()])
        for key in (W.everyday_key(everyday, site, n), W.device_key([seed], n % 3, site, n)):
            words.append([W.write(key, style) for style in (W.LONG, W.PLAIN, W.SYMBOL)])
        b = PK.secret([seed], n % 3, site)
        passkey_id = PK.id_of(b, bytes([n]) * 16)
        passkeys.append([passkey_id.hex(), p256.public(PK.key_of(b, passkey_id)).hex()])
    return {'keys': digest(keys), 'passwords': digest(words), 'passkeys': digest(passkeys)}


def shown(sites: S.Sites, branches, seeds) -> dict:
    """Every password on a list, and which passkeys are on it, with the public key that each site has."""
    def one(site, how):
        key = W.device_key(seeds, 0, site, how['number']) if how['kind'] == S.DEVICE else \
            W.everyday_key(branches[:how['seeds']], site, how['number'])
        return W.write(key, how['style'])
    return {'passwords': {e['id']: [one(e['site'], e[k]) for k in ('now', 'before') if e[k]] for e in sites.shown()},
            'passkeys': {e['id']: p256.public(PK.key_of(PK.secret(seeds, 0, e['site']), bytes.fromhex(e['id']))).hex()
                         for e in sites.shown_passkeys()}}


def a_list(seeds) -> S.Sites:
    sites, now = S.Sites(), listed.now(0, *seeds)
    for n, site in enumerate(SITES):
        for kind in (S.EVERYDAY, S.DEVICE):
            sites.add(site, now, 'me@mail.example' if kind == S.DEVICE else '', kind, (W.LONG, W.PLAIN, W.SYMBOL)[n % 3])
    sites.change(next(e['id'] for e in sites.shown() if e['now']['kind'] == S.EVERYDAY), now)
    sites.remove(sites.shown()[-1]['id'])
    for site in SITES[:2]:
        passkey_id = PK.id_of(PK.secret(seeds, 0, site), hashlib.sha256(site.encode()).digest()[:16])
        sites.add_passkey(passkey_id, site, b'\1' * 16, 'me', now)
    return sites


def each_version(test):
    """Run a test with a copy of what each version wrote, and what has to come out of it."""
    @functools.wraps(test)
    def run(self):
        self.assertTrue(VERSIONS)
        for version in VERSIONS:
            with self.subTest(version), tempfile.TemporaryDirectory() as tmp:
                shutil.copytree(os.path.join(KEPT, version), tmp, dirs_exist_ok=True)
                with open(os.path.join(tmp, 'expect.json')) as f:
                    test(self, tmp, json.load(f))
    return run


class Kept(unittest.TestCase):

    @each_version
    def test_the_same_words_give_the_same_keys(self, _, expect):
        now = examples()
        self.assertEqual({k: now.get(k) for k in expect['examples']}, expect['examples'])
        self.assertEqual(many(), expect['many'])

    @each_version
    def test_the_seed_stays_where_it_is(self, _, expect):
        self.assertEqual(partitions(), expect['partitions'])

    @each_version
    def test_the_folder_of_a_computer_with_a_device(self, tmp, expect):
        home = os.path.join(tmp, 'computer')
        store = FileStore(home)
        record = get_everyday(store, 0)
        branches = replace.keys(store, record['generation'])[0]
        self.assertEqual(branches, [K.everyday_branch(K.bip39_seed(WORDS[0]), 0, record['generation'])])
        holder = StoreHolder(store)
        self.assertEqual({i.hex(): holder.get(i).hex() for i in holder.ids()}, expect['holders'])
        book = computers.Book(home)
        self.assertEqual([book.names, book.generation, book.seeds], expect['book'])
        sites = S.Sites.open(S.read(home), branches, 0, record['generation'])
        self.assertEqual(sites.inside(), expect['list'])
        self.assertEqual(shown(sites, branches, [K.bip39_seed(WORDS[0])]), expect['shown'])
        with open(os.path.join(tmp, 'carried'), 'rb') as f:
            raw = f.read()
        self.assertEqual(S.Sites.carried(raw, branches).inside(), expect['list'])

    @each_version
    def test_a_pairing_file(self, tmp, expect):
        class Dev:
            def prove(self, holder):
                pass
        home, path = os.path.join(tmp, 'other'), os.path.join(tmp, 'pairing.json')
        store = FileStore(home)
        self.assertTrue(computers.accept(path, store, computers.Book(home), Dev()))
        self.assertEqual({i.hex(): StoreHolder(store).get(i).hex() for i in StoreHolder(store).ids()}, expect['paired'])
        self.assertFalse(os.path.exists(path))

    @each_version
    def test_the_folder_of_a_computer_with_the_seed(self, tmp, expect):
        home = os.path.join(tmp, 'seed')
        store = FileStore(home)
        with self.assertRaises(computers.SetupError):
            hot.open_it(store, PASSWORD + '!')
        self.assertEqual(hot.open_it(store, PASSWORD).seed, K.bip39_seed(WORDS[2]))
        body = signing.sign(home, store, request('signin'))
        self.assertEqual(body['account'], expect['account'])
        self.assertTrue(schnorr_verify(message_hash(SITES[0], signin_statement(bytes.fromhex(CHALLENGE))),
                                       bytes.fromhex(expect['everyday_key']), bytes.fromhex(body['sig'])))

    @unittest.skipUnless(os.environ.get('DEVICE', '').startswith('tcp'), 'no software device')
    @each_version
    def test_the_flash_of_a_device(self, tmp, expect):
        with open(os.path.join(tmp, 'flash'), 'rb') as f:
            image = f.read()
        with connect() as dev:
            self.addCleanup(reset)
            dev.call('libjade_request', {'request': 'set_nvs', 'bytes': image})
            self.assertTrue(dev.auth_user(holder=HolderFile(os.path.join(tmp, 'flash-holder.json'))))
            self.assertEqual(asked(dev), expect['device'])


def partitions() -> list:
    """Where the T-Display keeps what.  An update leaves the seed where it is, so the new software has to look there."""
    with open(os.path.join(os.path.dirname(KEPT), '..', '..', 'partitions.csv')) as f:
        return [[v.strip() for v in line.split(',')] for line in f if line.strip() and not line.startswith('#')]


def reset():
    with connect() as dev:
        dev.call('debug_clean_reset')
        dev.debug_set_mnemonic(WORDS[0])


def request(action: str) -> dict:
    return {'context': SITES[0], 'challenge': CHALLENGE, 'action': action, 'return': f'https://{SITES[0]}/back'}


def asked(dev) -> dict:
    """What a device says of the seeds in it."""
    n, m, only, old = dev.key_set_info()
    return {'seeds': [n, m, list(only), list(old)],
            'owner': [[k.hex() for k in dev.get_owner_keys(SITES[0], 0, slot)] for slot in range(1, n + 1)],
            'everyday': [[c.hex(), k.hex()] for c, k in dev.get_everyday_branches(0)],
            'password': W.write(dev.get_password_key(SITES[0], 0))}


def write(version: str):
    folder = os.path.join(KEPT, version)
    if os.path.exists(folder):
        sys.exit(f'{folder} is there already, and is never written again')
    if not os.environ.get('DEVICE', '').startswith('tcp'):
        sys.exit('the software device has to be running, and DEVICE to say where')
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp)
        shutil.copytree(tmp, folder, ignore=shutil.ignore_patterns('*.lock'))


def _write(tmp: str):
    expect = {'examples': examples(), 'many': many(), 'partitions': partitions()}
    seeds, branches = [K.bip39_seed(WORDS[0])], [K.everyday_branch(K.bip39_seed(WORDS[0]), 0, 0)]
    # a computer beside a device
    home = os.path.join(tmp, 'computer')
    store, book = FileStore(home), computers.Book(home)
    put_everyday(store, 0, everyday_record(0, 0, branches))
    ids = [hashlib.sha256(b'kept id %d' % n).digest()[:16] for n in range(2)]
    secrets = [hashlib.sha256(b'kept secret %d' % n).digest() for n in range(2)]
    StoreHolder(store).save(ids[0], secrets[0])
    book.names, book.seeds = {ids[1].hex(): 'Laptop'}, [hot.mark_of(seeds[0])]
    book.save()
    sites = a_list(seeds)
    S.write(os.path.join(home, S.NAME), sites.seal(branches, 0, 0))
    with open(os.path.join(tmp, 'carried'), 'wb') as f:
        f.write(sites.carry(branches, 0))
    computers.PairingFile(os.path.join(tmp, 'pairing.json'), book.names, 0).save(ids[1], secrets[1])
    expect |= {'holders': {ids[0].hex(): secrets[0].hex()}, 'paired': {ids[1].hex(): secrets[1].hex()},
               'book': [book.names, book.generation, book.seeds], 'list': sites.inside(),
               'shown': shown(sites, branches, seeds)}
    # a computer with the seed on it
    home = os.path.join(tmp, 'seed')
    store = FileStore(home)
    seed = hot.keep(home, store, WORDS[2].split(), PASSWORD)
    replace.move(seed, home, store)
    body = signing.sign(home, store, request('signup'), seed)
    expect |= {'account': signing.sign(home, store, request('signin'))['account'], 'everyday_key': body['everyday']}
    # the flash of a device with three seeds, two of which have to agree
    with connect() as dev:
        dev.call('debug_clean_reset')
        dev.debug_set_mnemonic(WORDS[0], mnemonics=WORDS[1:], threshold=2, device_only=[3])
        dev.auth_user(holder=HolderFile(os.path.join(tmp, 'flash-holder.json')))
        expect['device'] = asked(dev)
        with open(os.path.join(tmp, 'flash'), 'wb') as f:
            f.write(dev.call('libjade_request', {'request': 'get_nvs'}))
    reset()
    with open(os.path.join(tmp, 'expect.json'), 'w') as f:
        json.dump(expect, f, indent=1)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'write':
        write(sys.argv[2])
    else:
        unittest.main()
