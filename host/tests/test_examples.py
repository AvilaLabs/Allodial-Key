"""docs/examples.json: seeds and the keys, statements and signatures they must give, for whoever writes their own
version of this.

  python3 -m unittest tests.test_examples                                  this code gives what the file says
  DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_examples       and so does the firmware (a debug build)
  python3 -m tests.test_examples write                                     writes the file; only ever for a new version
"""

import hashlib
import json
import os
import sys
import unittest
import urllib.parse

from authority import aead
from authority import asking as Q
from authority import contacts as C
from authority import encryption as N
from authority import hashsig, locks
from authority import keys as K
from authority import message as M
from authority import passkeys as PK
from authority import passwords as W
from authority import plc
from authority import protocol as P
from authority.secp import G, point_mul, schnorr_sign, ser_compressed, tagged_hash
from desktop import hot
from tests import p256
from tests.test_device import connect

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'docs', 'examples.json')
ABANDON = 'abandon ' * 11 + 'about'
LEGAL = 'legal winner thank year wave sausage worth useful legal winner thank yellow'
ZOO = 'zoo ' * 11 + 'wrong'
LONG = 'abandon ' * 23 + 'art'
CONTEXT = 'shop.example'
DID = 'did:plc:abcdefghijklmnopqrstuvwx'
CHALLENGE = bytes(range(16))
AUX, RANDOMIZER, SALT = bytes(32), bytes(16), bytes(range(16))      # fixed here so that signatures repeat; never fixed in use


def both(everyday: bytes) -> dict:
    """An everyday key: its curve key and its hash-based one"""
    return {'everyday_key': everyday[:32].hex(), 'everyday_hash_key': everyday[32:].hex()}


def digest_of(signature: bytes) -> str:
    """For the hash-based signatures but one, or the file would be five times as long"""
    return hashlib.sha256(signature).hexdigest()


def one_seed(words: str, passphrase: str, identity: int, generation: int, context: str) -> dict:
    seed = K.bip39_seed(words, passphrase)
    return {
        'words': words, 'passphrase': passphrase, 'identity': identity, 'generation': generation, 'context': context,
        'bip39_seed': seed.hex(),
        'context_path': K.context_words(context),
        'watch_only': dict(zip(('chain_code', 'public_key'), (v.hex() for v in K.watchonly_key(seed, identity)))),
        'owner_key': K.owner_pubkey(seed, identity, context).hex(),
        'owner_hash_key': K.owner_hash_key(seed, identity, context).public.hex(),
        'everyday_branch': dict(zip(('chain_code', 'private_key'),
                                    (v.hex() for v in K.everyday_branch(seed, identity, generation)))),
        **both(K.everyday_pubkey(seed, identity, generation, context)),
    }


def account(words: list, threshold: int) -> dict:
    seeds = [K.bip39_seed(w) for w in words]
    pairs = [(K.owner_pubkey(s, 0, CONTEXT), K.owner_hash_key(s, 0, CONTEXT).public) for s in seeds]
    branches = [K.everyday_branch(s, 0, 0) for s in seeds]
    key, name = K.EverydayKey.of(branches, CONTEXT), K.key_set(pairs, threshold)
    everyday, sign_in = key.public, M.message_hash(CONTEXT, P.signin_statement(CHALLENGE))
    statements = {
        'sign_up': P.signup_statement(name, everyday, 0, CHALLENGE),
        'sign_in': P.signin_statement(CHALLENGE),
        'contact': P.contact_statement('me@mail.example', 1),
        'other_ways': P.ways_statement('none', 1),
        'swap': P.swap_statement(1, *pairs[-1], 1),
    }
    return {
        'words': words, 'threshold': threshold, 'context': CONTEXT, 'challenge': CHALLENGE.hex(),
        'account': name.hex(), **both(everyday), 'everyday_secret': key.private[32:].hex(),
        'sign_in': {'sig': schnorr_sign(sign_in, key.seckey, AUX).hex(), 'hash_sig_sha256': digest_of(hashsig.sign(key.hash_key, sign_in, RANDOMIZER))},
        'statements': {k: {'text': s, 'hash': M.message_hash(CONTEXT, s).hex()} for k, s in statements.items()},
        'replace_hash': K.replace_hash(CONTEXT, 1, everyday).hex(),
    }


def everyday_proofs(words: list, threshold: int) -> dict:
    """docs/PROTOCOL.md section 2: what the new everyday key signs in the three requests that bring one.  The key set stays the
    same here in the move, so that each depends on nothing but the seeds."""
    seeds = [K.bip39_seed(w) for w in words]
    name = K.key_set([(K.owner_pubkey(s, 0, CONTEXT), K.owner_hash_key(s, 0, CONTEXT).public) for s in seeds], threshold)
    key = K.EverydayKey.of([K.everyday_branch(s, 0, 1) for s in seeds], CONTEXT)
    everyday = key.public
    sign_up, move = P.signup_statement(name, everyday, 1, CHALLENGE), P.move_statement(name, name, everyday, 1, 1)
    owners = {'sign_up': M.message_hash(CONTEXT, sign_up), 'replace': K.replace_hash(CONTEXT, 1, everyday),
              'move': M.message_hash(CONTEXT, move)}
    out = {}
    for k, h in owners.items():
        proof = K.proof_hash(name, h)
        out[k] = {'owners_sign': h.hex(), 'hash': proof.hex(), 'everyday_sig': schnorr_sign(proof, key.seckey, AUX).hex(),
                  'everyday_hash_sig_sha256': digest_of(hashsig.sign(key.hash_key, proof, RANDOMIZER))}
    out['sign_up']['text'], out['move']['text'] = sign_up, move
    return {'words': words, 'threshold': threshold, 'context': CONTEXT, 'challenge': CHALLENGE.hex(), 'generation': 1,
            'account': name.hex(), **both(everyday), **out}


def password(words: list, identity: int, generation: int, site: str, number: int) -> dict:
    seeds = [K.bip39_seed(w) for w in words]
    everyday = W.everyday_key([K.everyday_branch(s, identity, generation) for s in seeds], site, number)
    device = W.device_key(seeds, identity, site, number)
    return {
        'words': words, 'identity': identity, 'generation': generation, 'site': site, 'number': number,
        'everyday_key': everyday.hex(), 'everyday': W.write(everyday), 'everyday_plain': W.write(everyday, W.PLAIN),
        'everyday_symbol': W.write(everyday, W.SYMBOL),
        'device_key': device.hex(), 'device': W.write(device), 'device_plain': W.write(device, W.PLAIN),
        'device_symbol': W.write(device, W.SYMBOL),
    }


def passkey(words: list, identity: int, site: str) -> dict:
    b = PK.secret([K.bip39_seed(w) for w in words], identity, site)
    passkey_id = PK.id_of(b, SALT)
    key = PK.key_of(b, passkey_id)
    return {'words': words, 'identity': identity, 'site': site, 'salt': SALT.hex(), 'id': passkey_id.hex(),
            'private_key': key.to_bytes(32, 'big').hex(), 'public_key': p256.public(key).hex()}


def everyday_passkey(words: list, generation: int, site: str) -> dict:
    b = PK.everyday_secret([K.everyday_branch(K.bip39_seed(w), 0, generation) for w in words], site)
    passkey_id = PK.id_of(b, SALT, PK.EVERYDAY)
    key = PK.key_of(b, passkey_id, PK.EVERYDAY)
    return {'words': words, 'generation': generation, 'site': site, 'salt': SALT.hex(), 'secret': b.hex(), 'id': passkey_id.hex(),
            'private_key': key.to_bytes(32, 'big').hex(), 'public_key': p256.public(key).hex()}


def public_account(words: list, identity: int, did: str) -> dict:
    key = plc.secret([K.bip39_seed(w) for w in words], identity, did)
    return {'words': words, 'identity': identity, 'did': did, 'private_key': key.hex(), 'public_key': plc.did_key(plc.public(key))}


def signatures() -> dict:
    seed = K.bip39_seed(ABANDON)
    key, digest = K.owner_hash_key(seed, 0, CONTEXT), M.message_hash(CONTEXT, 'hello')
    return {
        'words': ABANDON, 'context': CONTEXT, 'message': 'hello', 'hash': digest.hex(),
        'owner_key': K.owner_pubkey(seed, 0, CONTEXT).hex(), 'aux': AUX.hex(),
        'signature': schnorr_sign(digest, K.owner_seckey(seed, 0, CONTEXT), AUX).hex(),
        'owner_hash_key': key.public.hex(), 'randomizer': RANDOMIZER.hex(),
        'hash_signature': hashsig.sign(key, digest, RANDOMIZER).hex(),
    }


def everyday_secret(words: list, generation: int, context: str) -> dict:
    branches = [K.everyday_branch(K.bip39_seed(w), 0, generation) for w in words]
    return {'words': words, 'identity': 0, 'generation': generation, 'context': context,
            'secret': K.everyday_secret(branches, context).hex()}


def encryption_key(words: list, generation: int, name: str) -> dict:
    """docs/PROTOCOL.md section 12, with fixed key pairs"""
    keys = N.keys_for(name, [(generation, [K.everyday_branch(K.bip39_seed(w), 0, generation) for w in words])])
    asks, ours = 5, 7
    to = ser_compressed(point_mul(G, asks))
    return {'words': words, 'identity': 0, 'name': name, 'keys': [[g, k.hex()] for g, k in keys],
            'asks': {'private_key': asks.to_bytes(32, 'big').hex(), 'to': to.hex()}, 'answers': {'private_key': ours.to_bytes(32, 'big').hex()},
            'answer': N.seal(to, name, keys, ours).hex()}


def phone_answer(words: list, generation: int, origins: bytes) -> dict:
    """docs/PROTOCOL.md section 14, what Allodial Drive gets on a phone, with fixed key pairs"""
    seeds, name = [K.bip39_seed(w) for w in words], 'program:allodial-suite'
    keys = N.keys_for(name, [(generation, [K.everyday_branch(s, 0, generation) for s in seeds])])
    marks, asks, ours = [bytes.fromhex(hot.mark_of(s)) for s in seeds], 5, 7
    to, at = ser_compressed(point_mul(G, asks)), ser_compressed(point_mul(G, ours))
    shared = hashlib.sha256(ser_compressed(point_mul(G, asks * ours))).digest()
    key = tagged_hash('authority/v0/key-answer-1', shared + to + at + name.encode())
    plain = bytes([len(marks)]) + b''.join(m + bytes([o]) for m, o in zip(marks, origins, strict=True)) + b''.join(g.to_bytes(4, 'big') + k for g, k in keys)
    return {'words': words, 'generation': generation, 'marks': [m.hex() for m in marks], 'origins': origins.hex(), 'keys': [[g, k.hex()] for g, k in keys],
            'asks': {'private_key': asks.to_bytes(32, 'big').hex(), 'to': to.hex()}, 'answers': {'private_key': ours.to_bytes(32, 'big').hex()},
            'answer': (b'\1' + at + aead.encrypt(key, bytes(12), b'', plain)).hex()}


def sites_request(words: list, generation: int) -> dict:
    """docs/PROTOCOL.md section 13, with a fixed key pair, time, random part and nonce.  The list stands for any bytes: only the app
    opens a real one."""
    key = N.keys_for(Q.NAME, [(generation, [K.everyday_branch(K.bip39_seed(w), 0, generation) for w in words])])[0][1]
    asks, ours, carried = 5, 7, b'AKL1' + bytes(range(32))
    typed = {'site': 'shop.example', 'login': 'me@mail.example'}
    to, about = ser_compressed(point_mul(G, asks)).hex(), Q.about(typed, key, bytes(range(12)))
    begin = {'action': 'sites', 'context': Q.NAME, 'to': to, 'return': 'http://127.0.0.1:7391/'}
    end = {'time': 1800000000, 'random': CHALLENGE.hex()}
    shown = {'entries': [{'id': 'ab' * 8, 'site': 'shop.example', 'login': 'me@mail.example', 'kind': 'everyday', 'changed': 1800000000,
                          'changing': False, 'old': False, 'passkey': False}], 'waiting': 0, 'unread': 0, 'damaged': 0}
    queries = {'list': {**begin, 'list': Q.to_text(carried), **end}, 'entry': {**begin, 'list': '', **end, 'do': 'get', 'entry': 'ab' * 8},
               'add': {**begin, 'list': '', **end, 'do': 'add', 'about': about}}
    return {'words': words, 'generation': generation, 'encryption_key': key.hex(), 'ask': Q.key_of(key).hex(),
            'asks': {'private_key': asks.to_bytes(32, 'big').hex(), 'to': to}, 'answers': {'private_key': ours.to_bytes(32, 'big').hex()},
            'typed': typed, 'nonce': bytes(range(12)).hex(), 'about': about, 'carried': carried.hex(),
            'queries': {k: Q.prove(urllib.parse.urlencode(q), key) for k, q in queries.items()},
            'shown': shown, 'answer': Q.seal({'to': to, 'context': Q.NAME}, carried, shown, ours)}


def locked_file(words: list, name: str, file: bytes, label: str) -> dict:
    """docs/LOCKS.md, with fixed key pairs"""
    asks, ours = 5, 7
    to, key = ser_compressed(point_mul(G, asks)).hex(), locks.file_key([K.bip39_seed(w) for w in words], 0, name, file, label)
    program = N.keys_for(name, [(0, [K.everyday_branch(K.bip39_seed(w), 0, 0) for w in words])])[0][1]
    query = Q.prove(f'action=lock&context={name}&to={to}&return=http://127.0.0.1:7391/&id={file.hex()}'
                         f'&label={Q.label(label, program, bytes(12))}&time=1800000000&random={"ab" * 16}', program)
    request = Q.read(query, program)
    return {'words': words, 'identity': 0, 'name': name, 'id': file.hex(), 'label': label, 'hash': locks.file_hash(name, file, label).hex(),
            'key': key.hex(), 'encryption_key': program.hex(), 'request': query,
            'asks': {'private_key': asks.to_bytes(32, 'big').hex(), 'to': to}, 'answers': {'private_key': ours.to_bytes(32, 'big').hex()},
            'answer': Q.seal_file_key(request, len(words), key, ours)['answer']}


def contact_signers(seeds: list, wallet: int, name: str, change: bytes, message: bytes) -> list:
    return [(k.public, C.blind(K.watchonly_key(s, wallet)[0], name), schnorr_sign(change, K.owner_seckey(s, wallet, name), AUX),
             hashsig.sign(k, message, RANDOMIZER)) for s in seeds for k in [C.hash_owner_key(s, wallet)]]


def contacts_told(words: list, threshold: int, wallet: int, names: list, generation: int) -> dict:
    """docs/PROTOCOL.md section 15: a new everyday key for everybody in one wallet, signed by the first seeds"""
    seeds = [K.bip39_seed(w) for w in words]
    new = [K.EverydayKey.of([K.everyday_branch(s, wallet, generation) for s in seeds], n).public for n in names]
    changes = [K.replace_hash(n, generation, key) for n, key in zip(names, new)]
    top, ways = C.tree(changes)
    message, out = C.signed(wallet, top), []
    for name, key, change, way in zip(names, new, changes, ways):
        row = C.write(generation, key, way, contact_signers(seeds[:threshold], wallet, name, change, message))
        out.append({'name': name, 'owners': [[a.hex(), b.hex()] for a, b in C.entry(seeds, wallet, name)], **both(key), 'change': change.hex(),
                    'way_up': [x.hex() for x in way], 'row_bytes': len(row), 'row_sha256': digest_of(row),
                    'by_two_signers_sha256': [digest_of(p) for p in C.split(row)]})
    return {'words': words, 'threshold': threshold, 'identity': wallet, 'generation': generation,
            'hash_owners': [C.hash_owner_key(s, wallet).public.hex() for s in seeds], 'signed': message.hex(), 'contacts': out}


def contact_moved(old: list, new: list, threshold: int, wallet: int, name: str, generation: int, sequence: int) -> dict:
    """From one set of seeds, one of which signs, to another one, of which all do"""
    before, after = ([K.bip39_seed(w) for w in some] for some in (old, new))
    had, has = (1, C.entry(before, wallet, name)), (threshold, C.entry(after, wallet, name))
    key = K.EverydayKey.of([K.everyday_branch(s, wallet, generation) for s in after], name).public
    statement = P.move_statement(C.owner_list(*had), C.owner_list(*has), key, generation, sequence)
    change = M.message_hash(name, statement)
    top, (way,) = C.tree([change])
    row = C.write_move(sequence, generation, key, has, (way, contact_signers(before[:1], wallet, name, change, C.signed(wallet, top))),
                       (way, contact_signers(after, wallet, name, change, C.signed(wallet, top))))
    return {'from_words': old, 'to_words': new, 'threshold': threshold, 'identity': wallet, 'name': name, 'generation': generation,
            'sequence': sequence, 'owners': [[a.hex(), b.hex()] for a, b in has[1]], 'statement': statement, 'change': change.hex(),
            'row_bytes': len(row), 'row_sha256': digest_of(row), 'by_two_signers_sha256': [digest_of(p) for p in C.split(row)]}


def examples() -> dict:
    return {
        'about': 'Seeds and what they must give, by docs/DESIGN.md (the tree, the signature) and docs/PROTOCOL.md '
                 '(names, statements). Everyone knows these seeds: never use one. Bytes are hex; public keys '
                 'are 32 bytes, x only, but the watch-only one is compressed, and those of passkeys are x and y on P-256. "identity" is w in the paths. The '
                 'signatures use a fixed aux and randomizer so that they repeat; a real signer never does. A hash-based signature has '
                 '17,088 bytes: one of them is here in full, and of the others the SHA-256.',
        'version': 0,
        'one_seed': [
            one_seed(ABANDON, '', 0, 0, CONTEXT), one_seed(ABANDON, '', 1, 0, CONTEXT),
            one_seed(ABANDON, '', 0, 1, CONTEXT), one_seed(ABANDON, '', 0, 0, 'mail.example'),
            one_seed(ABANDON, 'TREZOR', 0, 0, CONTEXT), one_seed(LONG, '', 0, 0, 'ssh://me@host'),
        ],
        'accounts': [account([ABANDON], 1), account([ABANDON, LEGAL, ZOO], 2)],
        'signatures': signatures(),
        'everyday_proofs': [everyday_proofs([ABANDON], 1), everyday_proofs([ABANDON, LEGAL, ZOO], 2)],
        'everyday_secrets': [everyday_secret(w, g, c) for w in ([ABANDON], [ABANDON, LEGAL]) for g in (0, 1)
                             for c in (CONTEXT, 'program:allodial-suite')],
        'passwords': [password([ABANDON], 0, 0, CONTEXT, 0), password([ABANDON], 0, 0, CONTEXT, 1),
                      password([ABANDON], 0, 1, CONTEXT, 0), password([ABANDON], 1, 0, 'mail.example', 0),
                      password([ABANDON, LEGAL, ZOO], 0, 0, CONTEXT, 0)],
        'passkeys': [passkey([ABANDON], 0, CONTEXT), passkey([ABANDON], 1, 'mail.example'),
                     passkey([ABANDON, LEGAL, ZOO], 0, CONTEXT)],
        'everyday_passkeys': [everyday_passkey([ABANDON], 0, CONTEXT), everyday_passkey([ABANDON], 1, 'mail.example'),
                              everyday_passkey([ABANDON, LEGAL, ZOO], 0, CONTEXT)],
        'public_accounts': [public_account([ABANDON], 0, DID), public_account([ABANDON], 1, 'did:plc:' + 'a' * 24),
                            public_account([ABANDON, LEGAL, ZOO], 0, DID)],
        'encryption_keys': [encryption_key(w, g, 'program:allodial-suite') for w in ([ABANDON], [ABANDON, LEGAL]) for g in (0, 1)]
                           + [encryption_key([ABANDON], 1, CONTEXT), encryption_key([ABANDON, LEGAL], 0, CONTEXT)],
        'phone_answers': [phone_answer([ABANDON], 0, b'\1'), phone_answer([ABANDON, LEGAL], 1, b'\x13\2')],
        'locked_files': [locked_file([ABANDON], 'program:allodial-suite', bytes(range(16)), 'Taxes 2026.pdf'),
                         locked_file([ABANDON, LEGAL, ZOO], 'program:allodial-suite', bytes(range(16)), 'Taxes 2026.pdf')],
        'sites_requests': [sites_request([ABANDON], 0), sites_request([ABANDON, LEGAL], 1)],
        'contacts': [contacts_told([ABANDON], 1, 806589, ['pay/ana/m3x8p5tz', 'pay/ben/k7q2m4xa', 'pay/cem/r6w9n2hd'], 1),
                     contacts_told([ABANDON, LEGAL, ZOO], 2, 67726584, ['chat/ben/k7q2m4xa'], 200)],
        'contacts_moved': [contact_moved([ABANDON], [LEGAL], 1, 806589, 'pay/ben/k7q2m4xa', 1, 4),
                           contact_moved([ABANDON, ZOO], [ZOO, LEGAL], 2, 70737669, 'file/ben/k7q2m4xa', 1, 300)],
    }


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(PATH) as f:
            cls.file = json.load(f)

    def test_this_code_agrees(self):
        self.assertEqual(examples(), self.file)

    def test_everyday_secrets(self):
        """By the words of docs/DESIGN.md section 3, step by step"""
        for e in self.file['everyday_secrets']:
            tag = hashlib.sha256(b'authority/v0/context').digest()
            h, ends = hashlib.sha256(tag + tag + e['context'].encode()).digest(), b''
            for words in e['words']:
                path = [75698983, e['identity'], 1, e['generation'], *(int.from_bytes(h[i:i + 4], 'big') & 0x7fffffff for i in range(0, 16, 4))]
                k, c = K.derive(K.bip39_seed(words), [i + 2**31 for i in path])
                ends += k.to_bytes(32, 'big') + c
            tag = hashlib.sha256(b'authority/v0/everyday-hash').digest()
            self.assertEqual(hashlib.sha256(tag + tag + ends).hexdigest(), e['secret'])
        self.assertEqual(len({e['secret'] for e in self.file['everyday_secrets']}), 8)
        with self.assertRaises(ValueError):
            K.everyday_secret([], CONTEXT)

    def test_the_signatures_verify(self):
        s = {k: bytes.fromhex(v) for k, v in self.file['signatures'].items()
             if k in ('owner_key', 'owner_hash_key', 'signature', 'hash_signature')}
        args = (s['owner_key'], s['owner_hash_key'], CONTEXT, 'hello', s['signature'])
        self.assertTrue(M.verify_owner_message(*args, s['hash_signature']))
        self.assertFalse(M.verify_owner_message(*args, s['hash_signature'][:-1] + b'\0'))

    @unittest.skipUnless(os.environ.get('DEVICE'), 'DEVICE is not set')
    def test_the_firmware_agrees(self):
        with connect() as dev:
            for e in self.file['one_seed']:
                dev.call('debug_clean_reset')
                dev.debug_set_mnemonic(e['words'], passphrase=e['passphrase'] or None, temporary=True)
                cc, pk = dev.get_watchonly(e['identity'])
                self.assertEqual({'chain_code': cc.hex(), 'public_key': pk.hex()}, e['watch_only'])
                keys = dev.get_owner_keys(e['context'], e['identity'])
                self.assertEqual([k.hex() for k in keys], [e['owner_key'], e['owner_hash_key']])
                cc, k = dev.get_everyday(e['generation'], e['identity'])
                self.assertEqual({'chain_code': cc.hex(), 'private_key': k.hex()}, e['everyday_branch'])
                everyday, _ = dev.replace(e['context'], e['generation'], e['identity'])
                self.assertEqual(both(everyday), {k: e[k] for k in ('everyday_key', 'everyday_hash_key')})

            def seeds(words):
                dev.call('debug_clean_reset')
                if len(words) == 1:
                    dev.debug_set_mnemonic(words[0])
                else:
                    dev.debug_set_mnemonic(words[0], mnemonics=words[1:], threshold=2)
            for e in self.file['passkeys']:
                seeds(e['words'])
                passkey_id, client = bytes.fromhex(e['id']), bytes(32)
                got, data, sig = dev.use_passkey(e['site'], [passkey_id], client, e['identity'])
                self.assertEqual(got, passkey_id)
                self.assertTrue(p256.verify(bytes.fromhex(e['public_key']), hashlib.sha256(data + client).digest(), sig))
            for e in self.file['public_accounts']:
                seeds(e['words'])
                self.assertEqual(dev.get_plc_key(e['did'], e['identity']), e['public_key'])
            for e in self.file['passwords']:
                seeds(e['words'])
                key = dev.get_password_key(e['site'], e['number'], e['identity'])
                self.assertEqual((key.hex(), W.write(key)), (e['device_key'], e['device']))
            for e in self.file['locked_files']:
                seeds(e['words'])
                self.assertEqual(dev.get_lock_key(e['name'], bytes.fromhex(e['id']), e['label'], e['identity']).hex(), e['key'])
            dev.call('debug_clean_reset')


if __name__ == '__main__':
    if sys.argv[1:] == ['write']:
        with open(PATH, 'w') as f:
            json.dump(examples(), f, indent=1)
            f.write('\n')
    else:
        unittest.main()
