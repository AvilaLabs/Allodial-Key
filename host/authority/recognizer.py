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
from .message import context_valid, message_hash, verify_both
from .secp import is_xonly_pubkey
from . import hashsig

BACK_MAX = 300                  # seconds the clock may be set back before every challenge ends
ANSWERED_MAX = 1000000          # challenges that came back, while they are remembered: CHALLENGE_TTL + BACK_MAX
SECOND_MAX = 100000             # challenges of one second that are kept apart
SEQUENCE_MAX = 2**63 - 1
BODY_FIELDS = {
    'signup': ('keys', 'threshold', 'everyday', 'everyday_hash', 'generation', 'challenge', 'sigs', 'everyday_sig',
               'everyday_hash_sig'),
    'signin': ('account', 'challenge', 'sig', 'hash_sig'),      # or 'everyday' in the place of 'account'
    'replace': ('account', 'generation', 'everyday', 'everyday_hash', 'sigs', 'everyday_sig', 'everyday_hash_sig'),
    'contact': ('account', 'address', 'sequence', 'sigs'),
    'ways': ('account', 'ways', 'sequence', 'sigs'),
    'swap': ('account', 'slot', 'curve', 'hash', 'sequence', 'sigs'),
    'move': ('account', 'keys', 'threshold', 'everyday', 'everyday_hash', 'generation', 'sequence', 'sigs', 'new_sigs', 'everyday_sig',
             'everyday_hash_sig'),
}
TOO_OLD = 'the app that signed this is too old for this site: update it, then try again'


class Refuse(Exception):
    pass


def _refuse(reason: str):
    return {'ok': False, 'error': reason}


class Recognizer:
    def __init__(self, context: str, store_path: str = None, now=time.time, trial_days: int = None, notice=None):
        """`trial_days`: the site lets people allow no other way in (docs/PROTOCOL.md section 5), and that is how long a key is on
        trial at an account that had another way in before.  Such a site has to keep to it wherever it lets anybody in: ask
        only_keys.  `notice(account, ways)` is called when that setting has changed."""
        if not context_valid(context):
            raise ValueError('invalid context')
        if trial_days is not None and not P.ways_offered({'ways': trial_days}):
            raise ValueError(f'a key is on trial for {P.WAYS_TRIAL_MIN} days at least')
        self.trial_days, self.notice = trial_days, notice or (lambda account, ways: None)
        self.context = context
        self.store_path = store_path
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
        if any('everyday_hash' not in a for a in d['accounts'].values()):
            raise ValueError('it has accounts from before the everyday key had a hash-based half, and they cannot be used any more. '
                             'Nothing was changed. Start with another file, and have people sign up again')
        self.accounts = d['accounts']

    def _save(self):
        if not self.store_path:
            return
        tmp = f'{self.store_path}.tmp{os.getpid()}'
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump({'context': self.context, 'accounts': self.accounts}, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.store_path)
        except BaseException:       # the request is refused, so nothing of it may count here either
            self.accounts = {}
            if os.path.exists(self.store_path):
                self._load()
            raise

    # -- helpers ---------------------------------------------------------------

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

    @staticmethod
    def _named(everyday: bytes) -> dict:
        """An everyday key as it is in a record"""
        return {'everyday': everyday[:32].hex(), 'everyday_hash': everyday[32:].hex()}

    def _free(self, everyday: bytes):
        """The curve half of an everyday key names its account at sign-in, so no two may hold the same.  Nor one that was
        replaced: a phone that has not heard of it would sign in to the account of whoever took it."""
        if any(everyday[:32].hex() in (a['everyday'], *a.get('past', ())) for a in self.accounts.values()):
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
            if not verify_both(curve, hash_pk, h, sig, hsig):
                raise Refuse('bad owner signature')
        return parsed

    @staticmethod
    def _everyday(body) -> bytes:
        """Both halves of the everyday key that a sign-up, a replacement or a move brings"""
        if body.get('everyday_hash') is None:
            raise Refuse(TOO_OLD)
        return (P.hex_field(body.get('everyday'), 32, 'everyday key')
                + P.hex_field(body['everyday_hash'], hashsig.PK_LEN, 'everyday hash key'))

    @staticmethod
    def _both_sigs(body, sig: str, hash_sig: str) -> tuple:
        """The two signatures of an everyday key.  Neither may be left out, whatever the account looks like."""
        if body.get(sig) is None or body.get(hash_sig) is None:
            raise Refuse(TOO_OLD)
        return (P.hex_field(body[sig], 64, 'everyday signature'),
                P.hex_field(body[hash_sig], hashsig.SIG_LEN, 'everyday hash signature'))

    def _proof(self, account: bytes, everyday: bytes, h: bytes, body) -> tuple:
        """The signatures by the everyday key that this request brings.  Else somebody could take one they only saw, before the
        person whose it is comes here with it."""
        sigs = self._both_sigs(body, 'everyday_sig', 'everyday_hash_sig')
        if not verify_both(everyday[:32], everyday[32:], proof_hash(account, h), *sigs):
            raise Refuse('bad everyday signature')
        return sigs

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
            offers = {'ways': self.trial_days} if self.trial_days else {}
            return {'context': self.context, 'challenge': self._issue(), **offers}

    def signup(self, body, had_another_way: bool = False):
        """`had_another_way`: the person has an account here already, with a password say, and has just proved it once more.  The
        key is on trial then."""
        return self._run('signup', lambda b: self._signup(b, had_another_way), body)

    def _new_keys(self, body) -> tuple:
        """The key pairs and the threshold that a sign-up or a move brings."""
        raw = body.get('keys')
        if not isinstance(raw, list) or not 1 <= len(raw) <= SLOTS_MAX or not all(isinstance(k, dict) for k in raw):
            raise Refuse(f'1 to {SLOTS_MAX} key pairs')
        pairs = [self._key_pair(k.get('curve'), k.get('hash')) for k in raw]
        return pairs, P.int_field(body.get('threshold'), 1, len(pairs), 'threshold')

    @staticmethod
    def _sound(pairs, everyday: bytes):
        if not (all(is_xonly_pubkey(c) for c, _ in pairs) and is_xonly_pubkey(everyday[:32])):
            raise Refuse('bad key')
        if len({c for c, _ in pairs}) != len(pairs) or len({h for _, h in pairs}) != len(pairs):
            raise Refuse('the slots must hold different keys')

    def _signup(self, body, had_another_way: bool):
        challenge = self._consume(body)     # first, and used up by that: without one nobody gets any further
        pairs, threshold = self._new_keys(body)
        everyday = self._everyday(body)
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
            'keys': acct['keys'], 'threshold': threshold, 'swap_sequence': 0, **self._named(everyday), 'generation': generation,
            'contact': None, 'sequence': 0,
            'signup': {'statement': statement, 'everyday_sig': proof[0].hex(), 'everyday_hash_sig': proof[1].hex(),
                       'sigs': [{'slot': n, 'sig': g.hex(), 'hash_sig': hs.hex()} for n, g, hs in sigs]},
            **({'added': int(self.now())} if had_another_way else {})}
        self._save()
        return {'ok': True, 'account': account.hex()}

    def signin(self, body):
        return self._run('signin', self._signin, body)

    def _signin(self, body):
        challenge = self._consume(body)
        sigs = self._both_sigs(body, 'sig', 'hash_sig')
        if 'account' in body:
            account = self._account(body)[0].hex()
        else:           # from a computer or phone that has the everyday key and never saw the account made
            named = self._by_everyday(P.hex_field(body.get('everyday'), 32, 'everyday key').hex())
            if named is None:
                raise Refuse('unknown account')
            account = named[0]
        acct = self.accounts[account]
        h = message_hash(self.context, P.signin_statement(challenge))
        if not verify_both(bytes.fromhex(acct['everyday']), bytes.fromhex(acct['everyday_hash']), h, *sigs):
            raise Refuse('bad signature')
        return {'ok': True, 'account': account, 'generation': acct['generation']}

    def replace(self, body):
        return self._run('replace', self._replace, body)

    def _replace(self, body):
        account, acct = self._account(body)
        generation = self._generation(body)
        everyday = self._everyday(body)
        if generation <= acct['generation']:
            raise Refuse('generation must grow')
        if generation > acct['generation'] + P.REPLACE_STEP:
            raise Refuse(f'generation must grow by at most {P.REPLACE_STEP}')
        if not is_xonly_pubkey(everyday[:32]):
            raise Refuse('bad key')
        h = replace_hash(self.context, generation, everyday)
        self._owner_sigs(acct, body, h)
        self._proof(account, everyday, h, body)
        self._free(everyday)
        acct.update(self._named(everyday), past=self._past(acct), generation=generation)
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

    def ways(self, body):
        r = self._run('ways', self._ways, body)
        if r['ok']:
            self.notice(body['account'], body['ways'])
        return r

    def _ways(self, body):
        account, acct = self._account(body)
        ways = body.get('ways')
        sequence = P.int_field(body.get('sequence'), 0, SEQUENCE_MAX, 'sequence')
        stored = acct.get('ways_sequence', 0)
        if sequence <= stored:
            raise Refuse('sequence must grow')
        if sequence > stored + P.COUNTER_STEP:
            raise Refuse(f'sequence must grow by at most {P.COUNTER_STEP}')
        self._owner_message(acct, body, P.ways_statement(ways, sequence))
        if ways == 'none' and not self.trial_days:
            raise Refuse('this site has other ways in for every account')
        if ways == 'none' and self._trial_ends(acct):
            raise Refuse('this key is still on trial here, because the account had another way in before')
        acct['ways'], acct['ways_sequence'] = ways, sequence
        self._save()
        return {'ok': True}

    def _trial_ends(self, acct) -> int:
        """When, in seconds since 1970, if the key is on trial now."""
        ends = acct['added'] + (self.trial_days or P.WAYS_TRIAL_MIN) * 86400 if 'added' in acct else 0
        return ends if ends > self.now() else 0

    def only_keys(self, account: str) -> bool:
        """Nobody may get into this account without its keys: with no password, no code, and no help from the site's people."""
        with self.lock:
            return self.accounts.get(account, {}).get('ways') == 'none'

    def take_off(self, account: str) -> dict:
        """The key of an account that had another way in before, while it is on trial.  The site has just asked for that other
        way once more."""
        with self.lock:
            acct = self.accounts.get(account)
            if acct is None:
                return _refuse('unknown account')
            if not self._trial_ends(acct):
                return _refuse('only the owner keys can change this account')
            del self.accounts[account]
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
        everyday = self._everyday(body)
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
        acct.update(new, **self._named(everyday), past=self._past(acct), generation=generation, swap_sequence=sequence)
        self._save()
        return {'ok': True}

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
                ends = self._trial_ends(a) if self.trial_days else 0
                found.append({'account': account, 'threshold': a['threshold'], 'keys': [dict(k) for k in a['keys']],
                              'generation': a['generation'], 'everyday': a['everyday'], 'everyday_hash': a['everyday_hash'],
                              'sequence': a['sequence'], 'swap_sequence': a['swap_sequence'],
                              'ways': a.get('ways', 'allowed'), 'ways_sequence': a.get('ways_sequence', 0),
                              **({'ways_from': ends} if ends else {})})
        return {'ok': True, 'accounts': found}

    def handle(self, name: str, body):
        """Dispatch by request name (the transport's path)."""
        if name in P.REQUESTS:
            return getattr(self, name)(body)
        return _refuse('unknown request')
