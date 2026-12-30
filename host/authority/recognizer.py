"""The reference recognizer.  See docs/PROTOCOL.md.

Verifies everything from its own record and stores public data only.  Each
request takes the JSON body (a dict) and returns {'ok': True, ...} or
{'ok': False, 'error': reason}; malformed input is refused, never raised.
"""

import hmac
import json
import os
import threading
import time

from . import protocol as P
from .keys import INDEX_MAX, SLOTS_MAX, key_set, key_set_of, proof_hash, replace_hash
from .message import context_valid, message_hash, verify, verify_owner
from .secp import is_xonly_pubkey, schnorr_verify
from . import hashsig

BACK_MAX = 300                  # seconds the clock may be set back before every challenge ends
ANSWERED_MAX = 1000000          # challenges that came back, while they are remembered: CHALLENGE_TTL + BACK_MAX
SECOND_MAX = 100000             # challenges of one second that are kept apart
SEQUENCE_MAX = 2**63 - 1
BODY_FIELDS = {
    'signup': ('keys', 'threshold', 'everyday', 'generation', 'challenge', 'sigs', 'everyday_sig'),
    'signin': ('account', 'challenge', 'sig'),      # or 'everyday' in the place of 'account'
    'replace': ('account', 'generation', 'everyday', 'sigs', 'everyday_sig'),
    'contact': ('account', 'address', 'sequence', 'sigs'),
    'chain': ('account', 'generation', 'series', 'anchor', 'length', 'sigs'),
    'swap': ('account', 'slot', 'curve', 'hash', 'sequence', 'sigs'),
    'move': ('account', 'keys', 'threshold', 'everyday', 'generation', 'sequence', 'sigs', 'new_sigs', 'everyday_sig'),
    'signin-chain': ('account', 'value'),
}
TOO_OLD = 'the app that signed this is too old for this site: update it, then try again'


class Refuse(Exception):
    pass


def _refuse(reason: str):
    return {'ok': False, 'error': reason}


class Recognizer:
    def __init__(self, context: str, store_path: str = None, cutoff=None, now=time.time):
        if not context_valid(context):
            raise ValueError('invalid context')
        self.context = context
        self.store_path = store_path
        self.cutoff = cutoff
        self.ended = None       # the cutoff, once it has passed: kept, whatever the clock says later
        self.now = now
        self.accounts = {}      # account id (the sign-up key set, hex) -> record (public data only)
        self.challenge_key = os.urandom(32)
        self.answered = {}      # the challenges that came back -> the latest time until then (not persisted)
        self.latest = now()     # the latest time there was
        self.second = 0, set()  # a second, and the random parts given out in it
        self.lock = threading.RLock()
        if store_path and os.path.exists(store_path):
            self._load()

    # -- persistence -------------------------------------------------------------

    def _load(self):
        with open(self.store_path) as f:
            d = json.load(f)
        if d.get('context') != self.context:
            raise ValueError('store belongs to another context')
        self.accounts, self.ended = d['accounts'], d.get('curve_ended')

    def _save(self):
        if not self.store_path:
            return
        tmp = f'{self.store_path}.tmp{os.getpid()}'
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                ended = {} if self.ended is None else {'curve_ended': self.ended}
                json.dump({'context': self.context, **ended, 'accounts': self.accounts}, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.store_path)
        except BaseException:       # the request is refused, so nothing of it may count here either
            self.accounts = {}
            if os.path.exists(self.store_path):
                self._load()
            raise

    # -- helpers ---------------------------------------------------------------

    def _curve_trusted(self) -> bool:
        if self.ended is None and self.cutoff is not None and self.now() >= self.cutoff:
            self.ended = self.cutoff
            self._save()
        return self.ended is None

    def _issue(self) -> str:
        """A challenge that says itself when it was made, and that only this program can have made.  It is not written
        down until it comes back: anyone may ask for one, and a flood of requests would push out a list's oldest,
        which somebody's device is about to answer."""
        now, part = self._clock(), os.urandom(4)
        if self.second[0] != now:
            self.second = now, set()
        given = self.second[1]
        while part in given and len(given) < SECOND_MAX:        # only one of two that are the same would count
            part = os.urandom(4)
        if len(given) < SECOND_MAX:
            given.add(part)
        head = now.to_bytes(4, 'big') + part
        return (head + self._seal(head)).hex()

    def _clock(self) -> int:
        """The time as it is in a challenge.  When the clock is set back, a challenge from before can be within its time once
        more, so one that came back is remembered for longer than that.  If the clock goes back further, they all end."""
        now = self.now()
        if now < self.latest - BACK_MAX:
            self.challenge_key, self.latest, self.second = os.urandom(32), now, (0, set())
            self.answered.clear()
        self.latest = max(self.latest, now)
        self._curve_trusted()
        return int(now) % 2**32

    def _seal(self, head: bytes) -> bytes:
        return hmac.digest(self.challenge_key, head, 'sha256')[:P.CHALLENGE_LEN - 8]

    def _consume(self, body) -> bytes:
        c = P.hex_field(body.get('challenge'), P.CHALLENGE_LEN, 'challenge')
        now, head = self._clock(), c[:8]        # (this first: it may end them all)
        if not hmac.compare_digest(self._seal(head), c[8:]) or head in self.answered:
            raise Refuse('unknown challenge')
        if (now - int.from_bytes(head[:4], 'big')) % 2**32 > P.CHALLENGE_TTL:
            raise Refuse('challenge expired')
        while self.answered and self.latest - next(iter(self.answered.values())) > P.CHALLENGE_TTL + BACK_MAX + 1:
            del self.answered[next(iter(self.answered))]
        if len(self.answered) >= ANSWERED_MAX:
            raise Refuse('busy, try later')
        self.answered[head] = self.latest       # single use, whatever happens next
        return c

    def _account(self, body) -> tuple:
        account = P.hex_field(body.get('account'), 32, 'account')
        acct = self.accounts.get(account.hex())
        if acct is None:
            raise Refuse('unknown account')
        return account, acct

    def _by_everyday(self, everyday: str):
        """(account id, record) of the one account with this everyday key now, or None."""
        return next(((i, a) for i, a in self.accounts.items() if a['everyday'] == everyday), None)

    def _free(self, everyday: bytes):
        """An everyday key names its account at sign-in, so no two may hold the same.  Nor one that was replaced: a
        phone that has not heard of it would sign in to the account of whoever took it."""
        if any(everyday.hex() in (a['everyday'], *a.get('past', ())) for a in self.accounts.values()):
            raise Refuse('an account has that everyday key already')

    @staticmethod
    def _generation(body) -> int:
        """The generation that a replacement or a move brings.  No device signs a higher one, and it bounds _past."""
        generation = P.int_field(body.get('generation'), 0, INDEX_MAX, 'generation')
        if generation > P.GENERATION_MAX:
            raise Refuse(f'{P.GENERATION_MAX} is the last everyday key generation an account can have')
        return generation

    @staticmethod
    def _past(acct) -> list:
        return [*acct.get('past', ()), acct['everyday']]

    @staticmethod
    def _key_pair(curve, hash_pk) -> tuple:
        """(curve key, hash-based key) as bytes, from hex."""
        return P.hex_field(curve, 32, 'curve key'), P.hex_field(hash_pk, hashsig.PK_LEN, 'hash key')

    def _owner_sigs(self, acct, body, h: bytes, field: str = 'sigs'):
        """Check the owner signatures in body[field] over the hash h: from exactly m different slots, the
        account's threshold, each with both its signatures, by the key pair the slot holds now."""
        keys = acct['keys']
        sigs = body.get(field)
        need = acct['threshold']
        if not isinstance(sigs, list) or len(sigs) != need:
            raise Refuse(f'needs signatures from {need} slot' + ('s' if need > 1 else ''))
        seen, parsed = set(), []
        for item in sigs:
            if not isinstance(item, dict):
                raise Refuse('bad signature')
            slot = item.get('slot')
            if not isinstance(slot, int) or isinstance(slot, bool):
                raise Refuse('bad slot')
            if not 1 <= slot <= len(keys):
                raise Refuse('unknown slot')
            if slot in seen:
                raise Refuse('duplicate slot')
            seen.add(slot)
            parsed.append((slot, P.hex_field(item.get('sig'), 64, 'signature'),
                           P.hex_field(item.get('hash_sig'), hashsig.SIG_LEN, 'hash signature')))
        for slot, sig, hsig in parsed:
            curve, hash_pk = self._key_pair(keys[slot - 1]['curve'], keys[slot - 1]['hash'])
            if not verify_owner(curve, hash_pk, h, sig, hsig):
                raise Refuse('bad owner signature')
        return parsed

    @staticmethod
    def _proof(account: bytes, everyday: bytes, h: bytes, body) -> bytes:
        """The signature by the everyday key that this request brings.  Else somebody could take one they only saw, before the
        person whose it is comes here with it."""
        if body.get('everyday_sig') is None:
            raise Refuse(TOO_OLD)
        sig = P.hex_field(body['everyday_sig'], 64, 'everyday signature')
        if not schnorr_verify(proof_hash(account, h), everyday, sig):
            raise Refuse('bad everyday signature')
        return sig

    def _owner_message(self, acct, body, statement: str):
        return self._owner_sigs(acct, body, message_hash(self.context, statement))

    def _run(self, name: str, fn, body):
        try:
            if not isinstance(body, dict):
                raise Refuse('malformed request')
            with self.lock:
                return fn(body)
        except Refuse as e:
            return _refuse(str(e))
        except P.ProtocolError as e:
            return _refuse(str(e))
        except Exception:
            return _refuse('malformed request')

    # -- requests (section 8) ----------------------------------------------------

    def info(self) -> dict:
        with self.lock:
            return {'context': self.context, 'challenge': self._issue(), 'cutoff': self.cutoff if self.ended is None else self.ended}

    def signup(self, body):
        return self._run('signup', self._signup, body)

    def _new_keys(self, body) -> tuple:
        """The key pairs and the threshold that a sign-up or a move brings."""
        raw = body.get('keys')
        if not isinstance(raw, list) or not 1 <= len(raw) <= SLOTS_MAX or not all(isinstance(k, dict) for k in raw):
            raise Refuse(f'1 to {SLOTS_MAX} key pairs')
        pairs = [self._key_pair(k.get('curve'), k.get('hash')) for k in raw]
        return pairs, P.int_field(body.get('threshold'), 1, len(pairs), 'threshold')

    @staticmethod
    def _sound(pairs, everyday: bytes):
        if not (all(is_xonly_pubkey(c) for c, _ in pairs) and is_xonly_pubkey(everyday)):
            raise Refuse('bad key')
        if len({c for c, _ in pairs}) != len(pairs) or len({h for _, h in pairs}) != len(pairs):
            raise Refuse('the slots must hold different keys')

    def _signup(self, body):
        challenge = self._consume(body)     # first, and used up by that: without one nobody gets any further
        pairs, threshold = self._new_keys(body)
        everyday = P.hex_field(body.get('everyday'), 32, 'everyday key')
        generation = P.int_field(body.get('generation'), 0, P.SIGNUP_GENERATION_MAX, 'generation')
        account = key_set(pairs, threshold)
        if account.hex() in self.accounts:
            raise Refuse('account exists')
        self._sound(pairs, everyday)
        statement = P.signup_statement(account, everyday, generation, challenge)
        acct = {'keys': [{'curve': c.hex(), 'hash': h.hex()} for c, h in pairs], 'threshold': threshold}
        sigs = self._owner_message(acct, body, statement)
        proof = self._proof(account, everyday, message_hash(self.context, statement), body)
        self._free(everyday)
        self.accounts[account.hex()] = {
            'keys': acct['keys'], 'threshold': threshold, 'swap_sequence': 0, 'everyday': everyday.hex(), 'generation': generation,
            'contact': None, 'sequence': 0, 'chain': None,
            'signup': {'statement': statement, 'everyday_sig': proof.hex(), 'sigs': [{'slot': n, 'sig': g.hex(), 'hash_sig': hs.hex()}
                                                         for n, g, hs in sigs]}}
        self._save()
        return {'ok': True, 'account': account.hex()}

    def signin(self, body):
        return self._run('signin', self._signin, body)

    def _signin(self, body):
        challenge = self._consume(body)
        if not self._curve_trusted():
            raise Refuse('curve signatures are no longer accepted')
        if 'account' in body:
            account = self._account(body)[0].hex()
        else:           # from a computer or phone that has the everyday key and never saw the account made
            named = self._by_everyday(P.hex_field(body.get('everyday'), 32, 'everyday key').hex())
            if named is None:
                raise Refuse('unknown account')
            account = named[0]
        acct = self.accounts[account]
        sig = P.hex_field(body.get('sig'), 64, 'signature')
        if not verify(bytes.fromhex(acct['everyday']), self.context, P.signin_statement(challenge), sig):
            raise Refuse('bad signature')
        return {'ok': True, 'account': account, 'generation': acct['generation']}

    def replace(self, body):
        return self._run('replace', self._replace, body)

    def _replace(self, body):
        account, acct = self._account(body)
        generation = self._generation(body)
        everyday = P.hex_field(body.get('everyday'), 32, 'everyday key')
        if generation <= acct['generation']:
            raise Refuse('generation must grow')
        if generation > acct['generation'] + P.REPLACE_STEP:
            raise Refuse(f'generation must grow by at most {P.REPLACE_STEP}')
        if not is_xonly_pubkey(everyday):
            raise Refuse('bad key')
        h = replace_hash(self.context, generation, everyday)
        self._owner_sigs(acct, body, h)
        self._proof(account, everyday, h, body)
        self._free(everyday)
        acct['past'] = self._past(acct)
        acct['everyday'], acct['generation'] = everyday.hex(), generation   # the chain, bound to the old one, ends
        self._save()
        return {'ok': True}

    def contact(self, body):
        return self._run('contact', self._contact, body)

    def _contact(self, body):
        account, acct = self._account(body)
        address = body.get('address')
        sequence = P.int_field(body.get('sequence'), 0, SEQUENCE_MAX, 'sequence')
        if sequence <= acct['sequence']:
            raise Refuse('sequence must grow')
        if sequence > acct['sequence'] + P.COUNTER_STEP:
            raise Refuse(f'sequence must grow by at most {P.COUNTER_STEP}')
        self._owner_message(acct, body, P.contact_statement(address, sequence))
        acct['contact'] = None if address == P.NO_CONTACT else address
        acct['sequence'] = sequence
        self._save()
        return {'ok': True}

    def chain(self, body):
        return self._run('chain', self._chain, body)

    def _chain(self, body):
        account, acct = self._account(body)
        generation = P.int_field(body.get('generation'), 0, INDEX_MAX, 'generation')
        series = P.int_field(body.get('series'), 0, SEQUENCE_MAX, 'series')
        anchor = P.hex_field(body.get('anchor'), 32, 'anchor')
        length = P.int_field(body.get('length'), 1, P.CHAIN_LENGTH_MAX, 'length')
        if generation != acct['generation']:
            raise Refuse('not the current generation')
        stored = acct['chain']['series'] if acct['chain'] else 0
        if series <= stored:
            raise Refuse('series must grow')
        if series > stored + P.COUNTER_STEP:
            raise Refuse(f'series must grow by at most {P.COUNTER_STEP}')
        self._owner_message(acct, body, P.chain_statement(generation, series, anchor, length))
        acct['chain'] = {'generation': generation, 'series': series, 'value': anchor.hex(), 'position': length}
        self._save()
        return {'ok': True}

    def swap(self, body):
        return self._run('swap', self._swap, body)

    def _swap(self, body):
        account, acct = self._account(body)
        slot = P.int_field(body.get('slot'), 1, len(acct['keys']), 'slot')
        curve, hash_pk = self._key_pair(body.get('curve'), body.get('hash'))
        sequence = P.int_field(body.get('sequence'), 0, SEQUENCE_MAX, 'sequence')
        if sequence <= acct['swap_sequence']:
            raise Refuse('sequence must grow')
        if sequence > acct['swap_sequence'] + P.SWAP_STEP:
            raise Refuse(f'sequence must grow by at most {P.SWAP_STEP}')
        if not is_xonly_pubkey(curve):
            raise Refuse('bad key')
        others = [k for i, k in enumerate(acct['keys']) if i != slot - 1]
        if any(k['curve'] == curve.hex() or k['hash'] == hash_pk.hex() for k in others):
            raise Refuse('another slot already holds that key')
        statement = P.swap_statement(slot, curve, hash_pk, sequence)
        self._owner_message(acct, body, statement)     # any m current slots, the replaced one too
        acct['keys'][slot - 1] = {'curve': curve.hex(), 'hash': hash_pk.hex()}
        acct['swap_sequence'] = sequence
        self._save()
        return {'ok': True}

    def move(self, body):
        return self._run('move', self._move, body)

    def _move(self, body):
        """All the keys at once, as from a seed on a computer to a device, or from one seed to a set.  The new keys
        sign too: keys that nobody has would lose the account for good."""
        account, acct = self._account(body)
        pairs, threshold = self._new_keys(body)
        everyday = P.hex_field(body.get('everyday'), 32, 'everyday key')
        generation = self._generation(body)
        sequence = P.int_field(body.get('sequence'), 0, SEQUENCE_MAX, 'sequence')
        if generation <= acct['generation']:
            raise Refuse('generation must grow')
        if generation > acct['generation'] + P.REPLACE_STEP:
            raise Refuse(f'generation must grow by at most {P.REPLACE_STEP}')
        if sequence <= acct['swap_sequence']:
            raise Refuse('sequence must grow')
        if sequence > acct['swap_sequence'] + P.SWAP_STEP:
            raise Refuse(f'sequence must grow by at most {P.SWAP_STEP}')
        self._sound(pairs, everyday)
        h = message_hash(self.context, P.move_statement(key_set_of(acct), key_set(pairs, threshold), everyday,
                                                         generation, sequence))
        new = {'keys': [{'curve': c.hex(), 'hash': k.hex()} for c, k in pairs], 'threshold': threshold}
        self._owner_sigs(acct, body, h)
        self._owner_sigs(new, body, h, 'new_sigs')
        self._proof(account, everyday, h, body)
        self._free(everyday)
        acct.update(new, past=self._past(acct), everyday=everyday.hex(), generation=generation, swap_sequence=sequence)
        self._save()        # the chain, bound to the old everyday key, ends
        return {'ok': True}

    def signin_chain(self, body):
        return self._run('signin-chain', self._signin_chain, body)

    def _signin_chain(self, body):
        account, acct = self._account(body)
        value = P.hex_field(body.get('value'), 32, 'value')
        ch = acct['chain']
        if ch is None:
            raise Refuse('no chain')
        if ch['generation'] != acct['generation']:
            raise Refuse('chain ended by a replacement')
        if ch['position'] < 1:
            raise Refuse('chain used up')
        position = P.chain_find(bytes.fromhex(ch['value']), ch['position'], value)
        if position is None:
            raise Refuse('wrong value')
        ch['value'], ch['position'] = value.hex(), position
        self._save()
        return {'ok': True, 'position': ch['position']}

    def find(self, body):
        return self._run('find', self._find, body)

    def _find(self, body):
        """Every account that holds this curve key in a slot now: its public record, for a holder whose computer
        is gone (docs/PROTOCOL.md section 5).  No signature is asked: the key is public.  The contact address and
        the signatures are left out."""
        curve = P.hex_field(body.get('curve'), 32, 'curve key').hex()
        found = []
        for account, a in self.accounts.items():
            if any(k['curve'] == curve for k in a['keys']):
                ch = a['chain']
                found.append({'account': account, 'threshold': a['threshold'], 'keys': [dict(k) for k in a['keys']],
                              'generation': a['generation'], 'everyday': a['everyday'], 'sequence': a['sequence'],
                              'swap_sequence': a['swap_sequence'],
                              'chain': ch and {'generation': ch['generation'], 'series': ch['series'],
                                               'position': ch['position']}})
        return {'ok': True, 'accounts': found}

    def handle(self, name: str, body):
        """Dispatch by request name (the transport's path)."""
        if name == 'signin-chain':
            return self.signin_chain(body)
        if name in P.REQUESTS:
            return getattr(self, name)(body)
        return _refuse('unknown request')
