"""Command line for Allodial Key: the computer's side of the key tree.

  python3 -m authority.cli [--device serial:/dev/ttyACM0 | tcp:localhost:30121 | ble:AA:BB:CC:DD:EE:FF[/random] | qr] [--home DIR] [--store keyring|files] <command> ...

The device holds the seed.  This computer keeps only what the device gives it: a wallet's
watch-only key and, if you allow it, one everyday branch, plus the holder secrets that unlock the
device.  The watch-only key and the state files (public data) are files in --home (default
./authority-home).  The secrets, the everyday branch and the holder secrets, go in the OS login
keyring (the Secret Service on the session bus; on macOS the login keychain, on Windows files in
--home that it encrypts for you), or with --store files (or AUTHORITY_STORE=files) in --home as
everyday-N.json and holder-secrets.json (readable only by you).  The keyring is the default; if it
is unavailable the command stops and says so, it never falls back to files.

Device commands (each is shown on the device and needs your accept; the pages
are printed here too, for a device whose screen you cannot read):
  info                                  firmware version and state
  unlock [--network mainnet] [--new]    PIN unlock, with this computer's holder secret (from the store, see --store).
                                        --new: the device has no PIN yet, though this computer knows another one
  holders                               the ids of the holders that can unlock the device (unlocked)
  add-holder [--holder-home DIR]        add a holder: its secret is kept in the store; with --holder-home it is a file
                                        in DIR (put it on other media, or another computer, for a second holder).
                                        Confirm and enter the PIN on the device
  move-to-keyring                       copy the everyday-N.json and holder-secrets.json in --home into the keyring,
                                        read each back, and only then erase the files (zeros, fsync, unlink); all or
                                        nothing, and it refuses if the keyring has a different value for one
  remove-holder ID_HEX                  remove a holder (confirm on the device); the last one cannot be removed
  test-seed                             DEBUG BUILDS ONLY: load the public test mnemonic
  watchonly                             fetch and keep the wallet's watch-only key
  everyday GENERATION                   fetch and keep the wallet's everyday branch for GENERATION
  pubkey CONTEXT                        the owner key for CONTEXT, from the device
  sign CONTEXT MESSAGE                  owner signature on MESSAGE for CONTEXT
  replace CONTEXT GENERATION            owner signature moving CONTEXT to the everyday key of GENERATION

No device needed:
  address CONTEXT                       owner key (from the watch-only key) and everyday key for CONTEXT
  sign-everyday CONTEXT MESSAGE         sign with the kept everyday branch
  password SITE [--number N] [--style S] the site's password, made from the everyday branch (docs/PASSWORDS.md); with
                                        --device-only the one the device makes, which it asks about first.
                                        --seeds K for one made when the device had only its first K seeds
  verify KEY HASHKEY CONTEXT MESSAGE SIG HASHSIG_FILE
                                        check both signatures of an owner key or an everyday key
  verify-replace OWNER HASHKEY CONTEXT GENERATION NEWKEY SIG HASHSIG_FILE
                                        check a replacement; NEWKEY is both halves of the everyday key, 128 characters

Recognizer protocol (docs/PROTOCOL.md), against a server given by --url, e.g. one
started with `python3 -m authority.server --context shop.example`.  CONTEXT is
the context you expect the server to have: the holder refuses anything else.
The owner actions need the device; or --software-seed "MNEMONIC" does it all in
software (tests only).  The (software) generation is kept in --home.
  signup CONTEXT                        create the account
  signin CONTEXT                        sign in with the everyday key
  replace CONTEXT GENERATION            (with --url) replace the everyday key on the server
  contact CONTEXT ADDRESS SEQUENCE      set the contact address ("none" removes it)
  ways CONTEXT none|allowed SEQUENCE    none: from now on the site lets nobody in without your keys, so if you lose your words
                                        the account is gone.  The words come first: type them on the device under
                                        Options, Device, Check paper.  allowed: it may have other ways in again
  swap CONTEXT SLOT                     one seed or several: the seed now in SLOT replaces the one the server knows,
                                        signed by m slots, the other seeds if they are enough, else the replaced
                                        seed too (kept on the device; in software --old-seed SLOT=MNEMONIC); then
                                        the everyday key is replaced, since it comes from all the seeds.  Give
                                        --software-seed once per seed, the new seed in its slot
  swap-all SLOT                         the same at every recognizer in the list, one by one (no --url), and a
                                        summary: each one still lacking the swap, by name, and whether the old seed
                                        can be removed on the device
  grow CONTEXT                          after seeds were added on the device: move the account to the keys of all of them.
                                        Until then only signing in works there.  In software give the added seeds
                                        after the ones there were, with --name
  grow-all                              the same at every recognizer in the list that needs it, one by one (no --url), and
                                        which are left
  move CONTEXT                          move an account from seeds on a computer (--software-seed, as they were given at
                                        the sign-up) to the device
  recognizers                           the list: where this holder signed up (kept in --home with the state)
  find CONTEXT [--account HEX]          a new computer: ask the server (--url) for the accounts that hold this
                                        holder's keys, and keep the one that is this holder's (same number of seeds
                                        and threshold, every slot from a current or an old seed); with several, or
                                        a slot not known, it lists them and --account takes one

Several seeds: a device that holds them needs no option here.  In software, for tests only: --software-seed
MNEMONIC once per seed, in slot order, 1 to 15, and --threshold m (default a majority).  Every owner action is then signed by m of them, and
the everyday key needs every seed.  --name keeps the state file after a seed is replaced.

  new-test-seed                         print a fresh 12-word mnemonic (TEST ONLY)

Every device command takes --identity N (default 0).  Before anything else the device has to prove that it gave this
computer its unlock secret, so that a look-alike gets no PIN and is not believed.  A temporary signer and a debug
build's test seed cannot do that: --unproved takes any device, for tests.
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.parse

from . import keys as K
from . import passwords, screen, secp, sites, transport
from . import protocol as P
from .device import Device, DeviceError
from .holder import AlreadySwapped, DeviceHolder, HolderError, SoftwareHolder
from .holder_store import HolderFileError
from .message import MessageError, check, message_hash, verify_owner_message, verify_owner_replace
from .secret_store import FileStore, SecretStoreError, StoreHolder, get_everyday, make_store, move_to_keyring, put_everyday, \
    record_branches
from .secret_store import everyday_record as secret_everyday_record
from .server import Client

TEST_MNEMONIC = 'abandon ' * 11 + 'about'


def connect(spec: str, home: str = 'authority-home') -> Device:
    kind, _, rest = spec.partition(':')
    if spec == 'qr':
        from .webcam import Page, WebcamTransport
        try:
            return Device(WebcamTransport(Page.open(home).exchange))
        except OSError as e:
            raise SystemExit(f'the page for the device\'s codes would not start: {e}')
    if kind == 'serial':
        dev = Device.serial(rest, on_log=lambda m: print(f'  device: {m}', file=sys.stderr))
        try:
            return dev.awake()
        except TimeoutError:
            dev.close()
            raise SystemExit('The device does not answer. Unplug it, plug it in again, and wait until its screen is on.') from None
    if kind == 'tcp':
        host, _, port = rest.rpartition(':')
        return Device.tcp(host or 'localhost', int(port))
    if kind == 'ble':
        from .ble import parse_address
        try:
            addr, atype = parse_address(rest)
        except ValueError as e:
            raise SystemExit(str(e))
        return Device.ble(addr, atype, on_log=lambda m: print(f'  device: {m}', file=sys.stderr))
    raise SystemExit(f'bad --device {spec!r}')


def connect_known(a, store) -> Device:
    """The device in the options, which has to prove that it is one this computer knows before it is used."""
    dev = connect(a.device, a.home)
    return dev if a.unproved else dev.expect(StoreHolder(store()))


def show(pages):
    print('The device shows:')
    for i, (title, body) in enumerate(pages, 1):
        print(f'  [{title} {i}/{len(pages)}] ' + body.replace('\n', ' / '))
    print('Step through every page, then accept (or press X to refuse)...')


class FileDamaged(ValueError):
    def __init__(self, path: str):
        super().__init__(f'The file {path} is damaged or cannot be read. If you have a backup of its folder, put the file back from '
                         'there.')


class Home:
    def __init__(self, path: str):
        self.path = path

    def _file(self, name: str) -> str:
        return os.path.join(self.path, name)

    def save(self, name: str, data: dict):
        """Readable by this user only, also when nothing in it is secret: it says which places know the key."""
        sites.write(self._file(name), json.dumps(data, indent=1).encode())

    def save_bytes(self, name: str, data: bytes) -> str:
        os.makedirs(self.path, mode=0o700, exist_ok=True)
        fd = os.open(self._file(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        return self._file(name)

    def load(self, name: str) -> dict:
        try:
            with open(self._file(name)) as f:
                return json.load(f)
        except FileNotFoundError:
            raise SystemExit(f'no {name} in {self.path}: fetch it from the device first')

    def load_optional(self, name: str) -> dict:
        """{} if there is none, and FileDamaged if it cannot be made out."""
        try:
            with open(self._file(name)) as f:
                d = json.load(f)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError):
            d = None
        if not isinstance(d, dict):
            raise FileDamaged(self._file(name))
        return d

    def watchonly(self, wallet: int):
        d = self.load(f'watchonly-{wallet}.json')
        return bytes.fromhex(d['chain_code']), bytes.fromhex(d['pubkey'])



def everyday(store, wallet: int):
    """The kept everyday branch of a one-seed holder: (generation, chain code, private key)."""
    d = get_everyday(store, wallet)
    if d is None:
        raise SystemExit(f'no everyday branch of identity {wallet} in {store.describe()}: fetch it from the device first')
    branches = record_branches(d)
    if len(branches) != 1:
        raise SystemExit(f'the everyday record of identity {wallet} holds several branches; the device here holds one seed')
    return d['generation'], branches[0][0], branches[0][1]


def everyday_all(store, wallet):
    """The kept everyday branches of a holder with one seed or several: (generation, [(chain code, private key)])."""
    d = get_everyday(store, wallet)
    if d is None:
        raise SystemExit(f'no everyday branch of identity {wallet} in {store.describe()}: fetch it from the device first')
    return d['generation'], record_branches(d)


def everyday_record(wallet: int, generation: int, cc: bytes, k: bytes) -> dict:
    return secret_everyday_record(wallet, generation, [(cc, k)])


PROTOCOL_COMMANDS = ('signup', 'signin', 'contact', 'ways', 'swap', 'swap-all', 'grow', 'grow-all', 'move', 'recognizers', 'find')
LOCAL_COMMANDS = ('swap-all', 'grow-all', 'recognizers')      # no --url: they use the list of recognizers


def reach(a, url: str) -> Client:
    """What reaches a site: directly, or through --proxy and never around it."""
    if not getattr(a, 'proxy', None):
        if transport.is_onion(urllib.parse.urlsplit(url).hostname):
            raise transport.NeedsTor
        return Client(url)
    proxy = transport.parse_proxy(a.proxy)
    transport.check_url(url, proxy)
    return Client(url, transport.opener(proxy))


def swap_at(holder, client, context: str, slot: int, target: int) -> bool:
    """Swap the seed in `slot` at one recognizer, then replace the everyday key there (it comes from all the
    seeds, so a new seed makes a new one).  True if both were accepted.  The holder is left as it was if the
    replacement is refused, so that only the swap is kept."""
    body = holder.swap(client.info(), context, slot)
    reply = client.post('swap', body)
    print(f'{context} swap {json.dumps(reply)}')
    if not reply.get('ok'):
        return False
    holder.swap_applied(context, body)
    before = holder.generation
    reply = client.post('replace', holder.replace(client.info(), context, target))
    print(f'{context} replace {json.dumps(reply)}')
    if not reply.get('ok'):
        holder.generation = before
    return bool(reply.get('ok'))


def move_at(source, holder, save, client, context: str) -> bool:
    """Move the account at one recognizer to the keys of `holder`, from `source`, or from the first of its own seeds
    (None).  True if it was accepted.  What the new keys need is kept before the recognizer hears of them."""
    info = client.info()
    body = source.move(info, context, holder) if source else holder.grow(info, context)
    save()
    reply = client.post('move', body)
    print(f'{context} move {json.dumps(reply)}')
    if not reply.get('ok'):
        return False
    holder.moved(context, body)
    save()
    return True


def grow_all(a, holder, save) -> int:
    """Move every account in the list that lacks the added seeds, or the one of `grow`"""
    todo = {a.context: a.url} if a.cmd == 'grow' else \
        {c: r.get('url') for c, r in sorted(holder.known.items()) if holder.grown(c)}
    left = {}       # context -> why it still lacks the added seeds
    for context, url in todo.items():
        if not url:
            left[context] = 'not tried: no url'
            continue
        try:
            if not move_at(None, holder, save, reach(a, url), context):
                left[context] = 'refused'
        except (DeviceError, HolderError, ValueError, OSError) as e:
            print(f'{context} not moved: {e}')
            left[context] = 'not done'
    if a.cmd == 'grow-all':
        print(f'{len(todo) - len(left)} of {len(todo)} accounts moved to all the seeds')
        for context in left:
            print(f'  still to move: {context}  ({left[context]})')
        if left:
            print('Replace no seed before these are moved.')
    return 1 if left else 0


def find_account(holder, client, info, context: str, account: str = None, ask=None) -> dict:
    """Ask a recognizer which accounts hold this holder's keys (`find`), with each current key and each old key; then
    keep the one account that is this holder's (Holder.adopt)."""
    found = {}
    for old in (False, True):
        for key in holder.find_keys(context, old):
            reply = client.post('find', {'curve': key.hex()})
            if not reply.get('ok') or not isinstance(reply.get('accounts'), list):
                raise HolderError(f'the recognizer refused: {reply.get("error")}')
            for c in reply['accounts']:
                if isinstance(c, dict):
                    found.setdefault(c.get('account'), c)       # (all of them: a stranger's may have a current key)
    return holder.adopt(info, context, list(found.values()), account, ask)


def print_swap_summary(holder, slot: int, lacking: dict):
    """What swap-all leaves: every recognizer in the list still without the swap, by name, and whether the old
    seed of the slot can be removed on the device.  Recognizers not in the list are not known here."""
    if lacking:
        print(f'{len(lacking)} of {len(holder.known)} recognizers in the list still lack the swap of seed {slot}:')
        for context in sorted(lacking):
            print(f'  {context}  ({lacking[context]})')
        print(f'Keep the old seed of slot {slot} on the device: it can still sign for those.')
    else:
        print(f'every recognizer in the list ({len(holder.known)}) has the swap of seed {slot}.')
        print(f'The old seed of slot {slot} can be removed on the device (Options, Remove old seed), unless some '
              'recognizer is not in this list: it is not checked here.')


def safe_signing():
    if not secp.native():
        raise SystemExit('the signing library is missing: run host/curve/build.sh once')


def open_holder(a, home: Home, store):
    """(holder, save) for the options in `a`: the seeds given with --software-seed, or the device with what this
    computer keeps of it.  save() writes the holder's state back, a new everyday key included."""
    w = a.wallet
    if a.software_seed:
        if not 1 <= len(a.software_seed) <= K.SLOTS_MAX:
            raise SystemExit(f'give --software-seed 1 to {K.SLOTS_MAX} times')
        if not all(K.mnemonic_valid(m) for m in a.software_seed):
            raise SystemExit('a mnemonic is not valid (words or checksum)')
        seeds = [K.bip39_seed(m) for m in a.software_seed]
        name, label = software_state(a, seeds)
        state = home.load_optional(name)
        holder = SoftwareHolder(seeds, w, state.get('generation', 0), a.threshold)
        # the everyday branches kept for the generations in use: a replaced seed leaves them as they were
        for g in state.get('kept_generations', []):
            d = get_everyday(store(), f'{w}-{g}')
            if d is None or d.get('holder') != label:
                raise SystemExit(f'the kept everyday branches of generation {g} are missing from '
                                 f'{store().describe()} or belong to another holder')
            holder.kept[g] = record_branches(d)
        for item in a.old_seed or []:
            slot, _, m = item.partition('=')
            if not slot.isdigit() or not K.mnemonic_valid(m):
                raise SystemExit('--old-seed is SLOT=MNEMONIC')
            holder.retired[int(slot)] = K.bip39_seed(m)
    else:
        safe_signing()
        name = f'protocol-{w}.json'
        state = home.load_optional(name)
        g, branches = everyday_all(store(), w)
        wo = home.watchonly(w) if os.path.exists(home._file(f'watchonly-{w}.json')) else None
        if getattr(a, 'hot_seed', None):    # the desktop app's, for a seed that is on no device
            holder, stored = SoftwareHolder(a.hot_seed, w, g), [g]
            holder.kept[g] = branches
        else:
            holder, stored = DeviceHolder(
                getattr(a, 'open_device', None) or (lambda: connect_known(a, store)), g, branches, w, wo), [g]
        # the branches kept for the generations the recognizers are at (a replaced seed leaves them)
        for kg in state.get('kept_generations', []):
            d = get_everyday(store(), f'{w}-{kg}')
            if d is not None:
                holder.kept[kg] = record_branches(d)
    holder.known = state.get('recognizers', {})

    def save():
        out = {'recognizers': holder.known}
        if a.software_seed:
            out['generation'] = holder.generation
            for g, branches in holder.kept.items():
                rec = dict(secret_everyday_record(w, g, branches), holder=label)
                if get_everyday(store(), f'{w}-{g}') != rec:
                    put_everyday(store(), f'{w}-{g}', rec)
            for g in set(state.get('kept_generations', [])) - set(holder.kept):
                store().delete('everyday', f'{w}-{g}')       # no recognizer is at it any more
            out['kept_generations'] = sorted(holder.kept)
        else:
            # the other generations in use, as for a software holder.  In this order, so that whatever is written down
            # as in use is there, wherever this stops
            others = {g: b for g, b in holder.kept.items() if g != holder.generation}
            for g, branches in others.items():
                rec = secret_everyday_record(w, g, branches)
                if get_everyday(store(), f'{w}-{g}') != rec:
                    put_everyday(store(), f'{w}-{g}', rec)
            unused = set(state.get('kept_generations', [])) - set(others)
            if others or unused:
                out['kept_generations'] = sorted(unused | set(others))
                home.save(name, out)
                out['kept_generations'] = sorted(others)
            if holder.generation != stored[0]:
                put_everyday(store(), w, dict(secret_everyday_record(w, holder.generation, holder.kept[holder.generation]),
                                              **getattr(a, 'beside_key', {})))
                stored[0] = holder.generation
            for g in unused:
                store().delete('everyday', f'{w}-{g}')
        home.save(name, out)
        state['kept_generations'] = out.get('kept_generations', [])
    return holder, save


def software_state(a, seeds) -> tuple:
    """(name of the state file, its label) of a software holder."""
    label = a.name or hashlib.sha256(b''.join(seeds)).hexdigest()[:8]
    return f'protocol-software-{a.wallet}-{label}.json', label


def run_protocol(a, home: Home, store) -> int:
    if not a.url and a.cmd not in LOCAL_COMMANDS:
        raise SystemExit('this command needs --url')
    if a.cmd == 'move' and not a.software_seed:
        raise SystemExit('move takes --software-seed: the seeds the account has now')
    w = a.wallet
    name = software_state(a, [K.bip39_seed(m) for m in a.software_seed])[0] if a.software_seed else f'protocol-{w}.json'
    if a.cmd == 'recognizers':
        for context, rec in sorted(home.load_optional(name).get('recognizers', {}).items()):
            print(f'{context}  account {rec["account"][:16]}...  swap sequence {rec["swap_sequence"]}'
                  f'  {rec.get("url", "(no url)")}')
        return 0
    holder = None
    try:
        holder, save = open_holder(a, home, store)
        if a.cmd == 'move' or not a.software_seed and a.cmd != 'signin':
            print('Approve on the device each page it shows.')

        if a.cmd in ('swap', 'swap-all'):
            slot = a.slot
            # one new everyday generation for every recognizer swapped now, above the one each is at
            target = max([holder.generation] + [r.get('generation', 0) for r in holder.known.values()]) + 1
            if a.cmd == 'swap':
                todo = [(a.context, a.url)]
            else:
                todo = [(c, r['url']) for c, r in sorted(holder.known.items()) if r.get('url')]
                if not todo:
                    raise SystemExit('no recognizer with a url in the list: sign up with --url first')
            lacking = {}        # context -> why it still lacks the swap
            for context, url in todo:
                try:
                    if not swap_at(holder, reach(a, url), context, slot, target):
                        lacking[context] = 'refused'
                except AlreadySwapped:
                    print(f'{context} already has the swap')
                except (HolderError, ValueError, OSError) as e:
                    print(f'{context} refused: {e}')
                    lacking[context] = 'not done'
                if holder.known.get(context, {}).get('swap_sequence'):
                    save()          # keep what was accepted, whatever happens at the next one
            if a.cmd == 'swap-all':
                for context in sorted(holder.known):
                    if context not in dict(todo):
                        lacking[context] = 'not tried: no url'
                print_swap_summary(holder, slot, lacking)
            return 1 if lacking else 0
        if a.cmd in ('grow', 'grow-all'):
            return grow_all(a, holder, save)
        client = reach(a, a.url)
        if a.cmd == 'move':
            to, keep = open_holder(argparse.Namespace(**dict(vars(a), software_seed=None)), home, store)
            try:
                if not move_at(holder, to, keep, client, a.context):
                    return 1
                to.known[a.context]['url'] = a.url
                keep()
            finally:
                to.close()
            del holder.known[a.context]     # its keys do nothing there any more
            save()
            return 0
        info = client.info()
        if a.cmd == 'find':
            rec = find_account(holder, client, info, a.context, a.account, lambda g: print(
                f'An account there has your owner keys. To see whether its everyday key is yours too, this computer needs '
                f'everyday key generation {g}. Your device asks you to give it.'))
            if not holder.sure:
                print('Its everyday key is not from your seeds, so somebody else may have it. It is replaced now, before anything '
                      'else is done with the account.')
                body = holder.replace(info, a.context, max(rec['generation'] + 1, holder.generation))
                reply = client.post('replace', body)
                print(f'{a.context} replace {json.dumps(reply)}')
                if not reply.get('ok'):
                    print('The account was not taken.')
                    return 1
            rec['url'] = a.url
            save()
            print(f'found account {rec["account"]}: {len(rec["keys"])} seeds, {rec["threshold"]} needed, '
                  f'generation {rec["generation"]}, swap sequence {rec["swap_sequence"]}')
            if holder.left_out:
                print(f'{holder.left_out} more there had a key of yours, but could not be shown to be yours. Anyone can make '
                      'such an account, because your public keys are no secret.')
            if holder.sure:
                print(f'If it refuses to sign you in, its everyday key is an older one: replace {a.context} '
                      f'{rec["generation"] + 1}')
            else:
                print('Set the contact address there again too. If somebody else had the account, it can still be theirs.')
            return 0
        if a.cmd == 'signup':
            req, body = 'signup', holder.signup(info, a.context)
        elif a.cmd == 'signin':
            req, body = 'signin', holder.signin(info, a.context)
        elif a.cmd == 'replace':
            req, body = 'replace', holder.replace(info, a.context, a.generation)
        elif a.cmd == 'ways':
            none = a.ways == 'none'
            if none and not a.software_seed and not holder.device.words_checked():
                raise SystemExit('Type your words on the device first, under Options, Device, Check paper. If you lose them after '
                                 'this, the account is gone, and the site can\'t give it back.')
            req, body = 'ways', holder.set_ways(info, a.context, none, a.sequence)
        else:
            req, body = 'contact', holder.set_contact(info, a.context, a.address, a.sequence)
        reply = client.post(req, body)
        print(json.dumps(reply))
        if not reply.get('ok'):
            return 1
        if req == 'signup':
            holder.known[a.context]['url'] = a.url
            if a.software_seed:
                print(f'state kept as {name} (give --name {name[len(f"protocol-software-{w}-"):-5]} '
                      'after a seed is replaced)', file=sys.stderr)
        save()
        return 0
    finally:
        if holder is not None:
            getattr(holder, 'close', lambda: None)()


def holder_options(p):
    """The options open_holder reads."""
    p.add_argument('--device', default=os.environ.get('DEVICE', 'serial:/dev/ttyACM0'))
    p.add_argument('--home', default=os.environ.get('AUTHORITY_HOME', 'authority-home'))
    p.add_argument('--store', choices=('keyring', 'files'), default=os.environ.get('AUTHORITY_STORE', 'keyring'),
                   help='where the everyday key and holder secrets are kept: the OS login keyring (default) or '
                        'files in --home (env AUTHORITY_STORE)')
    p.add_argument('--unproved', action='store_true',
                   help='take a device that cannot prove it is yours: a temporary signer or a test seed (tests only)')
    p.add_argument('--identity', '--wallet', dest='wallet', type=int, default=0)
    p.add_argument('--software-seed', metavar='MNEMONIC', action='append',
                   help='protocol commands in software, from this mnemonic (tests only); once per seed, '
                        'in slot order')
    p.add_argument('--threshold', type=int, help='with several seeds, how many sign (default: a majority)')
    p.add_argument('--old-seed', metavar='SLOT=MNEMONIC', action='append',
                   help='swap: the seed being replaced in SLOT, if still held, which may sign the swap')
    p.add_argument('--name', help='with --software-seed, the label of the state file in --home (default: a hash of '
                                  'the seeds; give it after a seed is replaced, since the hash then changes)')


def main(argv=None):
    p = argparse.ArgumentParser(prog='authority', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    holder_options(p)
    p.add_argument('--proxy', help='go through it for the protocol commands: "tor", or socks5://HOST:PORT')
    p.add_argument('--url', help='recognizer server for the protocol commands, e.g. http://127.0.0.1:8080')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('info')
    s = sub.add_parser('unlock')
    s.add_argument('--network', default='mainnet')
    s.add_argument('--new', action='store_true', help='the device has no PIN yet: set it up for this computer')
    sub.add_parser('holders')
    sub.add_parser('add-holder').add_argument('--holder-home', metavar='DIR',
                                              help='where the new holder\'s secret is kept (default --home)')
    sub.add_parser('move-to-keyring')
    sub.add_parser('remove-holder').add_argument('id_hex')
    sub.add_parser('test-seed')
    sub.add_parser('watchonly').add_argument('--slot', type=int, default=1, help='the seed (default 1)')
    sub.add_parser('everyday').add_argument('generation', type=int)
    s = sub.add_parser('pubkey')
    s.add_argument('context')
    s.add_argument('--slot', type=int, default=1, help='the seed (default 1)')
    s = sub.add_parser('sign')
    s.add_argument('context')
    s.add_argument('message')
    s = sub.add_parser('replace')
    s.add_argument('context')
    s.add_argument('generation', type=int)
    sub.add_parser('new-test-seed')
    sub.add_parser('signup').add_argument('context')
    sub.add_parser('signin').add_argument('context')
    s = sub.add_parser('contact')
    s.add_argument('context')
    s.add_argument('address')
    s.add_argument('sequence', type=int)
    s = sub.add_parser('ways')
    s.add_argument('context')
    s.add_argument('ways', choices=P.WAYS)
    s.add_argument('sequence', type=int)
    s = sub.add_parser('swap')
    s.add_argument('context')
    s.add_argument('slot', type=int)
    sub.add_parser('swap-all').add_argument('slot', type=int)
    sub.add_parser('grow').add_argument('context')
    sub.add_parser('grow-all')
    sub.add_parser('move').add_argument('context')
    sub.add_parser('recognizers')
    s = sub.add_parser('find')
    s.add_argument('context')
    s.add_argument('--account', metavar='HEX', help='take this account when several (or none matching every slot) '
                                                    'are found')
    sub.add_parser('address').add_argument('context')
    s = sub.add_parser('password')
    s.add_argument('site')
    s.add_argument('--number', type=int, default=0, help='one more for each time it was changed (default 0)')
    s.add_argument('--device-only', action='store_true', help='the one only the device can make')
    s.add_argument('--seeds', type=int, help='how many seeds the device had then, if some were added since')
    s.add_argument('--style', choices=tuple(passwords.STYLES), default=passwords.LONG,
                   help='for a site that takes at most 16 characters: plain has letters and digits, symbol a ! too')
    s = sub.add_parser('sign-everyday')
    s.add_argument('context')
    s.add_argument('message')
    s = sub.add_parser('verify')
    for f in ('key', 'hashkey', 'context', 'message', 'sig', 'hashsig_file'):
        s.add_argument(f)
    s = sub.add_parser('verify-replace')
    for f in ('owner', 'hashkey', 'context', 'generation', 'newkey', 'sig', 'hashsig_file'):
        s.add_argument(f)
    a = p.parse_args(argv)
    home, w = Home(a.home), a.wallet
    chosen = []

    def store():
        if not chosen:
            chosen.append(make_store(a.store, a.home))
        return chosen[0]

    try:
        # -- no device ---------------------------------------------------------
        if a.cmd == 'new-test-seed':
            print('TEST ONLY: this mnemonic was printed on a screen and typed into a computer.')
            print('Never use it for anything of value; real seeds are made on the device.')
            print(K.new_mnemonic(12))
            return 0
        if a.cmd in PROTOCOL_COMMANDS or (a.cmd == 'replace' and a.url):
            return run_protocol(a, home, store)
        if a.cmd == 'verify':
            with open(a.hashsig_file, 'rb') as f:
                hsig = f.read()
            ok = verify_owner_message(bytes.fromhex(a.key), bytes.fromhex(a.hashkey), a.context, a.message,
                                      bytes.fromhex(a.sig), hsig)
            print('valid' if ok else 'INVALID')
            return 0 if ok else 1
        if a.cmd == 'verify-replace':
            with open(a.hashsig_file, 'rb') as f:
                hsig = f.read()
            ok = verify_owner_replace(bytes.fromhex(a.owner), bytes.fromhex(a.hashkey), a.context,
                                      int(a.generation), bytes.fromhex(a.newkey), bytes.fromhex(a.sig), hsig)
            print('valid' if ok else 'INVALID')
            return 0 if ok else 1
        if a.cmd == 'address':
            check(a.context, 'x')
            cc, pk = home.watchonly(w)
            print(f'owner     {K.owner_pubkey_from_watchonly(cc, pk, a.context).hex()}')
            try:
                g, bcc, bk = everyday(store(), w)
                key = K.EverydayKey.of([(bcc, bk)], a.context).public
                print(f'everyday  {key[:32].hex()}  hash key {key[32:].hex()}  (generation {g})')
            except SystemExit:
                print('everyday  (no everyday branch kept)')
            return 0
        if a.cmd == 'password' and not a.device_only:
            g, branches = everyday_all(store(), w)
            if a.seeds is not None and not 1 <= a.seeds <= len(branches):
                raise SystemExit(f'--seeds is 1 to {len(branches)}')
            key = passwords.everyday_key(branches[:a.seeds], passwords.site_name(a.site), a.number)
            print(passwords.write(key, a.style))
            return 0
        if a.cmd == 'sign-everyday':
            safe_signing()
            g, bcc, bk = everyday(store(), w)
            key = K.EverydayKey.of([(bcc, bk)], a.context)
            sig, hash_sig = key.sign(message_hash(a.context, a.message))
            out = home.save_bytes('everyday-signature.hashsig', hash_sig)
            print(f'everyday  {key.public[:32].hex()}  (generation {g})')
            print(f'hash key  {key.public[32:].hex()}')
            print(f'signature {sig.hex()}')
            print(f'hash signature ({len(hash_sig)} bytes) in {out}')
            return 0

        if a.cmd == 'move-to-keyring':
            n = move_to_keyring(FileStore(a.home), make_store('keyring', a.home))
            print(f'{n} secret(s) from {a.home} are in the keyring and the files are erased' if n
                  else f'no everyday-N.json or holder-secrets.json in {a.home}: nothing to move')
            return 0

        # -- device ----------------------------------------------------------
        if a.cmd in ('unlock', 'add-holder'):
            (FileStore(a.holder_home) if a.cmd == 'add-holder' and a.holder_home else store()).names('holder')
        elif a.cmd == 'everyday':
            store().names('everyday')   # fail before the device asks for an approval, not after
        with connect(a.device, a.home) if a.cmd in ('info', 'test-seed') else connect_known(a, store) as dev:
            if a.cmd == 'info':
                for k, v in sorted(dev.version_info().items()):
                    print(f'{k:24} {v}')
            elif a.cmd == 'unlock':
                print('unlocked' if dev.auth_user(a.network, holder=StoreHolder(store()), new=a.new, asking=lambda: print(
                    'Enter your PIN on the device...')) else 'not unlocked')
            elif a.cmd == 'holders':
                held = set(StoreHolder(store()).ids())
                for hid in dev.list_holders():
                    print(hid.hex() + ('  (held here)' if hid in held else ''))
            elif a.cmd == 'add-holder':
                target = FileStore(a.holder_home) if a.holder_home else store()
                print('Confirm and enter your PIN on the device...')
                hid = dev.add_holder(StoreHolder(target))
                print(f'added holder {hid.hex()}, its secret is kept in {target.describe()}')
            elif a.cmd == 'remove-holder':
                try:
                    hid = bytes.fromhex(a.id_hex)
                except ValueError:
                    hid = b''
                if len(hid) != 16:
                    raise SystemExit('a holder id is 32 hex characters (see: holders)')
                print('Confirm on the device...')
                dev.remove_holder(hid)
                print(f'removed holder {hid.hex()}')
            elif a.cmd == 'test-seed':
                print('The device shows "Warning: debug seed": press Continue...')
                dev.debug_set_mnemonic(TEST_MNEMONIC)
                print('test seed loaded (public mnemonic: never use for anything real)')
            elif a.cmd == 'watchonly':
                n, m = dev.key_set_info()[:2]
                show(screen.pages(screen.WATCHONLY, wallet=w, slots=n, slot=a.slot))
                cc, pk = dev.get_watchonly(w, a.slot)
                if a.slot == 1:
                    home.save(f'watchonly-{w}.json', {'wallet': w, 'chain_code': cc.hex(), 'pubkey': pk.hex()})
                    print(f'kept in {home.path}: watch-only key of identity {w}')
                else:
                    print(f'seed {a.slot} of {n}: chain code {cc.hex()}  key {pk.hex()}  (only seed 1\'s is kept)')
            elif a.cmd == 'everyday':
                n, m = dev.key_set_info()[:2]
                marks = [bytes.fromhex(m) for m in dev.seed_marks()[0]]
                show(screen.pages(screen.EVERYDAY, wallet=w, generation=a.generation, slots=n, marks=marks,
                                  origins=dev.seed_origins()[0]))
                put_everyday(store(), w, secret_everyday_record(w, a.generation,
                                                                dev.get_everyday_branches(a.generation, w)))
                print(f'kept in {store().describe()}: everyday branch of identity {w}, generation {a.generation}')
            elif a.cmd == 'password':
                site = passwords.site_name(a.site)
                print('Approve on the device: the password for ' + site, file=sys.stderr)
                key = dev.get_password_key(site, a.number, w, seeds=a.seeds)
                print(passwords.write(key, a.style))
            elif a.cmd == 'pubkey':
                n, m = dev.key_set_info()[:2]
                show(screen.pages(screen.SHARE_KEY, wallet=w, context=a.context, slots=n, slot=a.slot))
                pk, hpk = dev.get_owner_keys(a.context, w, a.slot)
                print(f'owner     {pk.hex()}')
                print(f'hash key  {hpk.hex()}')
            elif a.cmd == 'sign':
                check(a.context, a.message)
                n, m = dev.key_set_info()[:2]
                signers = tuple(range(1, m + 1))
                show(screen.pages(screen.SIGN, wallet=w, context=a.context, message=a.message,
                                  hash32=message_hash(a.context, a.message), slots=n, threshold=m,
                                  signers=signers) or [])
                expect = None
                if os.path.exists(home._file(f'watchonly-{w}.json')):
                    expect = K.owner_pubkey_from_watchonly(*home.watchonly(w), a.context)
                sigs = dev.sign(a.context, a.message, w, expect_pubkey=[expect] + [None] * (m - 1) if expect else None,
                                slots=signers)
                for slot, sig in zip(signers, sigs if isinstance(sigs, list) else [sigs]):
                    out = home.save_bytes('owner-signature.hashsig' if m == 1 else f'owner-signature-{slot}.hashsig',
                                          sig.hash_sig)
                    print(f'{f"seed {slot} " if m > 1 else ""}signature {sig.sig.hex()}  (anti-exfil checked'
                          f'{", owner key matches the watch-only key" if expect and slot == 1 else ""})')
                    print(f'hash signature ({len(sig.hash_sig)} bytes, checked) in {out}')
            elif a.cmd == 'replace':
                expect = None
                if os.path.exists(home._file(f'watchonly-{w}.json')):
                    expect = K.owner_pubkey_from_watchonly(*home.watchonly(w), a.context)
                n, m = dev.key_set_info()[:2]
                signers = tuple(range(1, m + 1))
                show(screen.pages(screen.REPLACE, wallet=w, generation=a.generation, context=a.context,
                                  hash32=b'\0' * 4, slots=n, threshold=m, signers=signers) or [])
                print('(the ID is the replacement\'s hash; the device computes it)')
                new, sigs = dev.replace(a.context, a.generation, w,
                                        expect_pubkey=[expect] + [None] * (m - 1) if expect else None, slots=signers)
                print(f'new everyday key {new.hex()}  (generation {a.generation})')
                for slot, sig in zip(signers, sigs if isinstance(sigs, list) else [sigs]):
                    out = home.save_bytes('replace-signature.hashsig' if m == 1 else f'replace-signature-{slot}.hashsig',
                                          sig.hash_sig)
                    print(f'{f"seed {slot} " if m > 1 else ""}signature {sig.sig.hex()}  (anti-exfil checked)')
                    print(f'hash signature   ({len(sig.hash_sig)} bytes, checked) in {out}')
    except (DeviceError, MessageError, HolderError, HolderFileError, SecretStoreError, ValueError, OSError) as e:
        print(f'refused: {e}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
