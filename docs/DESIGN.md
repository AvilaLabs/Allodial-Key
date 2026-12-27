# Key tree design

How one seed phrase turns into every key a person uses, who holds which part, and what still
works when a part is lost.

The design keeps to a few rules, with the reasons in [PROJECT.md](PROJECT.md) section 3.

- Keys are BIP32 on secp256k1, from a BIP39 seed.
- Only primitives that Bitcoin uses. An answer to quantum computers is therefore
  hash-based.
- Every owner signature is also a hash-based one, on SHA-256 alone, and recognizers require
  both (section 8).
- There is no network. Bitcoin inspires the architecture and is not part of it.
- The key tree is for signing. Encryption has branches of its own where it is used.
- There is no reset. Nobody can restore or reissue a key.
- Nobody has to run anything for anyone else. Whoever recognizes a key enforces the rules
  from its own record, the way a full node verifies the chain. A shared record is allowed
  only if every party verifies it for itself.


## 1. What this is for

The device holds a seed, derives a general key tree and hands out keys of lower privilege,
while the root stays out of reach. It survives the leak of any key it handed out, has a
hash-based answer to a quantum forger, contains no Bitcoin, and offers a plain interface that
any application could build on. Uses are not part of this document.


## 2. Words

The names are Bitcoin's, for clarity.

| Bitcoin | Here | Meaning |
|---|---|---|
| seed | **seed** | 12 or 24 BIP39 words. The only backup. |
| account | **wallet** | A separate branch, called an identity on the screens. Wallets cannot be linked to each other. As many as needed. |
| address | **address** | The keys for one relationship, named by a short **context** string. One relationship never sees another's keys. |
| xpub, watch-only wallet | **watch-only key** | Can make every owner key of a wallet and recognise its signatures. Cannot sign. |
| hot wallet | **everyday branch** | A branch whose private key a computer holds, to sign day to day. Replaceable. |


## 3. The tree

Standard BIP32 on secp256k1, from the BIP39 seed's master key.

```
m / P' / w'                                wallet w
         ├── 0'                            owner branch: its xpub is the watch-only key
         │    └── c0 / c1 / c2 / c3        owner key for context c   (non-hardened)
         ├── 1' / g'                       everyday branch, generation g: its xprv goes to a computer
         │    └── c0' / c1' / c2' / c3'    everyday key for context c (hardened)
         ├── 2'                            owner hash-based keys (section 8)
         │    └── c0' / c1' / c2' / c3'    hash-based owner key for context c (hardened)
         ├── 3'                            passwords only the device makes (PASSWORDS.md)
         └── 4'                            passkeys, on another curve (PASSKEYS.md)
```

- **P'**: a purpose number of our own, so the tree never meets a Bitcoin
  wallet's even on a shared seed.  There is no registry, only BIP-43's
  convention that the purpose equals a BIP number.  **P = 75698983**,
  "KEYS" in ASCII decimal, the same trick as BIP85's 83696968 ("SEED").
  It is final.
- **w'**: wallets from 0 to 2^31-1.  Hardened, so nothing in one wallet says
  anything about another.
- **c0..c3** come from the context name: `h = TH("authority/v0/context",
  context)`, `ci = be32(h[4i..4i+3]) & 0x7fffffff` (hardened where marked).
  `TH` is BIP340's tagged hash.  The name alone gives the path, so a seed
  restores every address whose name is known, with no list.
- Every key signs as an untweaked x-only BIP340 key.
- **With several seeds** (section 6), each seed derives this same tree, and
  an account holds the owner keys of all of them.  The everyday key for a
  context and generation is made from every seed's everyday key there, `k1`
  to `kn`: the integer `TH("authority/v0/everyday-multi", k1 || ... || kn)`
  modulo the curve order (refused if zero), so a thief needs every seed to
  sign in.  The holder's software is given every everyday branch and combines
  them.  With one seed the everyday key is `k1`.

Why the owner branch is non-hardened below `0'` and the everyday branch is
hardened:

- Owner keys must be computable from the watch-only key, which only works for
  non-hardened steps.  The price is BIP32's rule that a non-hardened child's
  private key plus the parent xpub gives away the parent's private key.  So
  no private key on or under `0'` ever leaves the device.  It only returns
  signatures.  (`tests/test_crypto.py` demonstrates the rule.)
- Nobody needs to compute everyday keys from a public key.  Hardened steps
  mean one context's everyday key can go to an agent or another program
  without exposing any other context.

Context names: 1 to 64 characters from `a-z 0-9 . _ : / @ -`.  The device
shows the name before using any key under it, so the name is what gets approved.


## 4. Who holds what

| Holder | Holds | Can | Cannot |
|---|---|---|---|
| Device | one seed or several (behind one PIN) | everything; owner signatures (curve and hash-based); issue everyday branches; replace everyday keys | — |
| Computer that has the seed, with no device | everything, under a password | everything, and so can whoever breaks into it | — |
| Computer | the watch-only key; an everyday branch, if given one | make owner keys for any context; sign as the everyday key | owner signatures; replace keys |
| Anything else | the watch-only key, or one context's everyday key | recognise the owner keys; or act for that one context | sign anywhere else |

Every export is approved on the device.  The everyday export is the one with
real consequences, and the screen says so.


### Without a device

The desktop app can make the 24 words itself and keep the seed on the computer, as a
hot wallet does.  It is the easy way in, and it is weaker by the whole of what a
device is for ([THREATS.md](THREATS.md) sections 1 and 3).

- **Kept sealed.**  ChaCha20-Poly1305, under a key from the password by 1.2 million
  rounds of PBKDF2-HMAC-SHA512, in the store that holds the computer's other
  secrets.  The password is asked for whenever the owner signs.
- **The same keys.**  The words give on a device exactly what they give here.
- **Not everything.**  There are no device-only passwords, and no second computer or
  phone.
- **Moving to a device** gives every account the device's own keys, by the move of
  [PROTOCOL.md](PROTOCOL.md) section 5.  The device's everyday key is taken first,
  and from then on the seed here signs moves and nothing else.  What is still to
  move is written down before anything is sent, so it can stop anywhere and go on
  later.  The seed can be erased once no account needs it.  A place that is gone
  can be left behind, which the app asks about twice.


## 5. An address in use

At sign-up with anything that will check signatures, the computer
registers:

- the **everyday key**, which signs day to day;
- the **owner key pair**, which the other side stores and which alone may
  replace the everyday key later: the curve key, computed from the
  watch-only key, and the hash-based key, which only the device can give
  (once per address, on approval), since hash-based keys have no public
  derivation.

That is the hot/cold split Bitcoin users already run, per relationship: the
computer does the daily work, and the device in the drawer is what the other
side trusts in the end.


## 6. When something is lost

| Lost or stolen | Effect | Recovery |
|---|---|---|
| Watch-only key | Privacy only: whoever has it can link that wallet's owner keys. Nobody can sign. | Same weakness as a leaked Bitcoin xpub. Separate wallets for things that must stay apart. |
| Computer (everyday generation g) | The thief can sign as the everyday key until it is replaced. | The device signs, with each context's owner key, "the everyday key for this context is now the one from generation g+1" (`authority_replace`). |
| Device | Nothing, if the PIN holds. | New device, same seed. |
| Seed (one-seed setup) | Everything. | None, as with a stolen Bitcoin seed. |
| One seed of a 2-of-3 set | Nothing alone. | The other two swap it out; see below. |

The replacement: `TH("authority/v0/replace", len(context) || context ||
be32(g) || new everyday key)`, signed by the owner key.  The device derives
the new everyday key itself, so a host cannot slip in a key of its own.

**In the desktop app** the everyday key is replaced on the Device page.  The
computer keeps the old one only as long as a password in its list was made with
it.  Below it stand the places that take the key itself, each with a button that
gives it the new one, and the number of passwords still to be changed.  Another
computer with the old key gets the new one by its number, which the first shows.

The app also notices when a seed has changed.  The device names each seed by a
mark, the first 8 bytes of a public key that no site uses
(`authority_get_keyset`), and the app compares the marks with those it saw last.
A replaced seed starts the same steps, and the old seed is needed on the device
until they are done.  Marks that fit nothing known mean other words, or a
mistyped passphrase, and the app says so before it makes a password from them.


### Bitcoin's arrangements

Bitcoin has no fix once a lone seed leaks: whoever moves the coins first
keeps them.  What it has instead is a set of arrangements that make one
leaked or lost secret not enough, and people pick the one that suits them.
All of them carry over, and which one is the holder's choice.  The protocol's
general form is a key set of `n` seeds, 1 to 15, with a threshold `m`
(PROTOCOL.md section 2).

| Bitcoin | Here | State |
|---|---|---|
| One seed | 1 of 1 | built |
| One seed plus a BIP39 passphrase | the same, the passphrase part of the seed | built, for each seed of a set too |
| SLIP-39 shares, Seed XOR | backup formats for any one seed; the recognizer cannot tell | planned, device only |
| Multisig, m of n, up to 15 | the key set's threshold | built, with all the seeds on one device |
| Each key on its own device | several devices sign one statement, the computer collecting signatures | planned, needs registration (below) |
| Collaborative custody (a company or a friend holds one key) | one slot held by them | follows from several devices; a choice, never required |
| Timelocked recovery (Liana), decaying multisig, inheritance | recovery keys that count once the account has gone a set time with no owner action | planned, sketched below |
| Vaults (BIP345, proposed, not active) | key changes wait a set time and can be cancelled | planned, sketched below |

Two papers and a third seed held only by the device is also built, though
Bitcoin does not usually do it: the device makes the third seed and never
shows it.  A lost device leaves the two papers, which restore onto a new
device, make a fresh third seed and swap it in everywhere.  Losing the device
and a paper together leaves one seed, and owner actions are over.  Bitcoin
avoids keys without a backup; here the third is replaceable as long as two
papers survive.  The device refuses any set whose written-down seeds could not
reach the threshold without it.

**What a key set does.**  At sign-up the recognizer stores one owner key
pair per seed, curve and hash-based, and the threshold.  Every owner action
carries signatures from that many different slots.  Sign-in is unchanged; it
is the everyday key's job, and the everyday key is made from all the seeds
together (section 3), so a thief needs every seed to sign in.  With 2 of 3, a
stolen seed signs nothing alone, so there is no window in which the thief can
act, and a lost seed costs nothing.  Swapping a seed is an ordinary owner
action ("the keys from this seed are now these"), done at every recognizer
one by one from the computer's list.  One seed stays possible and behaves
like single-key Bitcoin, including the race.

**Several devices.**  Rule 3 of the protocol has the device compose any
statement that names a key from keys it derives.  With keys on other devices,
or handed to another person, it cannot.  Bitcoin's answer is multisig
registration: each device is shown the other keys once, as short
fingerprints, and the person compares them across the screens; from then on
the device signs only for key sets it has registered.  The same here.

**Timelocked recovery.**  An account may add a recovery set: its own keys,
threshold and a delay in days.  Its signatures count only once the
recognizer's own record shows no owner action by the main set for that long,
by the recognizer's own clock (Bitcoin uses block time; each recognizer here
keeps its own).  A "still here" owner statement resets the clock, as moving
coins resets a Bitcoin timelock.  Everyday sign-ins do not reset it, or a
stolen everyday key could hold recovery off forever.

**Delayed key changes.**  An account may ask that swaps wait a set number of
days before they count, with notice to the contact address, and that a
named set can cancel them in that time, as a vault's recovery key can.

What it does not change.  A device that holds several seeds behind one PIN
gives them all up if it is broken open; one seed per device answers that.
Papers kept together are one seed.

Cost.  Each extra signer adds a dual signature, about 9.5 KB of hash-based
signature and the device time to make it, and sign-up makes one hash-based
key per seed.  On the LilyGO T-Display over USB, in the test build that approves by
itself after a short pause on every screen, one run each:

| Set | Sign-up | Owner action |
|---|---|---|
| one seed | 4.7 s | 3.5 s |
| 2 of 2 | 8.3 s | 6.4 s |
| 2 of 3 | 8.8 s | 6.5 s |
| 3 of 5 | 12.5 s | 9.1 s |
| 8 of 15 | 31.0 s | 22.5 s |

**Replacing a seed on the device** works as moving to a new Bitcoin wallet
does: the old one is kept until it is empty.  The new seed takes the slot and
the old one stays beside it, marked old, until its holder removes it on the
device.  An owner action may be signed by the old seed of a slot in place of
the new one, for recognizers that have not had the swap yet, and the screen
says so.  That is what lets a lone seed, or a set where every seed must sign,
be replaced at all: the old seed signs its own swap.  The device knows nothing
of which recognizers have had the swap; the computer's list does.

- A slot holds at most one old seed.  Replacing the same slot again needs the
  old one removed first; other slots are free to change meanwhile.
- The old seed signs owner actions and nothing else.  Sign-ups and everyday
  keys come from the current seeds only.
- Removing it asks for confirmation and says what is at stake: a recognizer
  that still needs it is out of reach for good.
- The old words on paper are worth keeping until then too.  A device lost half
  way is rebuilt by restoring the old set and replacing again, choosing to
  enter the new seed's words.

The worst case, 15 seeds and 15 old ones, fits the T-Display's 16 KB of storage
and has been rewritten there a dozen times in a row.

**Adding seeds.**  A device that began with one seed can get more later, under
Settings.  The seeds it has keep their slots and are not shown again, the new
ones are made or entered as at setup, and the holder chooses how many sign from
then on.  The written-down seeds must still reach the threshold without the
device.  It is refused while a replaced seed is kept, since a recognizer takes
that swap from the old threshold only.

- **Every account has to be moved** (PROTOCOL.md section 5), because each site
  still counts only the first seeds.  Until then those act alone there, exactly
  as before, so a thief with the first seed can still take that account.
- **One approval covers both halves.**  The seeds the account has and the new
  set sign the same statement, and a seed that is in both signs once.
- **The everyday key changes with the move,** since it is made from all the
  seeds.  The computer keeps the old one for the accounts that have not moved.
- **Device-only passwords** made before are still made from the first seeds.  The
  request says how many, and the screen shows it.
- `authority_move` is refused for a seed that is only loaded for the moment, for a
  passphrase that is asked for only this once, and while a replaced seed is kept.  An account that still counts only the first
  seeds has to be moved before one of those is replaced.  The app says so for
  as long as there is one; after a replacement such an account needs a device
  set up with the old words.

**A passphrase for each seed**, as Bitcoin allows for each key of a multisig.
At setup, restore and replacement each seed that has words can have none, one
the device asks for at every unlock and never stores, or one that stays on the
device.  Asking every time protects both the paper and a device broken open;
keeping it protects only the paper.  As in BIP39 any passphrase
gives some valid seed, so a mistyped one is not reported: its keys match
nothing, which the computer notices before anything is signed.  An old seed
keeps the arrangement it had.

Considered and set aside: committing at sign-up to a fingerprint of the next
owner key (pre-rotation, as in KERI).  It leaves the thief a window, and a
public form of the next key cannot include the hash-based key, since
hash-based keys have no public derivation.


## 7. What the device does

| Request | Shows | Returns |
|---|---|---|
| `authority_get_keyset {}` | nothing; it needs an unlocked device and gives no whole key | number of seeds, threshold, which are on the device only, which slots have an old seed, and a mark for each seed and old seed (section 6) |
| `authority_prove {id, nonce}` | nothing; locked or unlocked | a nonce of its own, and the proof that it made the unlock secret with that id (below) |
| `authority_get_watchonly {wallet, slot}` | "Share the watch-only key of identity #w?" | chain code and public key of `m/P'/w'/0'` from that seed |
| `authority_get_everyday {wallet, generation}` | "Give this computer the everyday key...", "It can sign as you until the key is replaced." | chain code and private key of `m/P'/w'/1'/g'`, one for each seed |
| `authority_get_pubkey {wallet, context, slot, old}` | the context, and "old seed" if it is one | that seed's owner key pair |
| `authority_sign {wallet, context, message, ae_host_commitment}` | context, full message on as many pages as needed, ID | commitments, then both signatures |
| `authority_replace {wallet, context, generation, ae_host_commitment}` | context, generation, ID | new everyday key, commitments, then both signatures |
| `authority_signup {wallet, context, generation, challenge, ae_host_commitment}` | "Create an account at" the context, "Everyday key generation #g", the challenge, ID | every seed's owner key pair, the threshold, the key set, the everyday key, commitments, then the signatures |
| `authority_chain {wallet, context, generation, series, length, ae_host_commitment}` | "Register a sign-in chain at" the context, series, length, generation, ID | the anchor it computed, commitments, then both signatures |
| `authority_contact {wallet, context, address, sequence, ae_host_commitment}` | "Set contact address at" the context, the address, "Sequence #n" (or "Remove contact address"), ID | commitments, then both signatures |
| `authority_swap {wallet, context, slot, sequence, ae_host_commitment}` | "Replace seed #i at" the context, "Sequence #n", ID | the new owner key pair, commitments, then both signatures |
| `authority_move {wallet, context, old_key_set, generation, sequence, slots, old_slots, ae_host_commitments}` | "Move to this device the account at" the context, how many seeds and how many are needed if there are several, generation, sequence, which seeds sign for the new keys and which for the old, ID | every seed's owner key pair, the threshold, the key set, the everyday key, commitments, then the signatures |
| `authority_new_passkey {wallet, site, exclude}`, `authority_use_passkey {wallet, site, client_hash, ids}` | the site, and that a passkey is made or signs in there | the id and public key, or the id, authenticator data and signature ([PASSKEYS.md](PASSKEYS.md)) |
| `authority_get_list {part}` | nothing; it needs an unlocked device | the sealed list of sites it carries, 2048 bytes at a time, with the size and SHA-256 of the whole |
| `authority_put_list {was, size, hash, part, data}` | nothing; the same | done, or refused if the list it replaces is no longer the one whose hash is `was`, or if there were too many: 20 at once, then one more every 10 minutes |

With several seeds, each request that signs also takes `signers`, the slots
that sign: exactly as many as the threshold, the first ones if left out.  The
screen says how many of how many sign and which.  `old` lists the signers
whose old seed is to sign, shown as "old"; a sign-up takes none.  Each signer makes both
signatures and has its own anti-exfil exchange, so the request carries a list
of commitments and `authority_signature` a list of entropies.  With one signer
the messages are as in the table.

- Messages: 1 to 512 printable ASCII characters, no space at either end, no
  two together; signed hash `TH("authority/v0/message", len(context) ||
  context || message)`.
- **The device builds the statements that name keys.**  A sign-up statement
  names the account's key set and everyday key, a swap names the new seed's
  owner key pair, a move names a whole new key set and everyday key, and a chain
  statement names an anchor.  `authority_signup`, `authority_swap`,
  `authority_move` and `authority_chain` derive those themselves (the everyday
  key for the generation and context, the owner keys, the chain from the everyday key as docs/PROTOCOL.md section 6 gives it),
  compose the statement the recognizer expects and sign it; `authority_contact`
  composes the contact statement from an address and a number.  The host
  cannot put a key of its own in any of them.  `authority_sign` refuses any
  message that begins with `sign up `, `sign in `, `contact `, `chain `, `swap ` or `move ` (or
  is one of those words), which closes the free-text way round.  The host
  rebuilds each statement from what the device reports and checks it hashes to
  what was signed.
- **Counters stay low.**  The device signs no generation above 1023 (also for
  `authority_get_everyday` and `authority_replace`) and no sequence or series
  above 2^20, so none can be pushed to a ceiling.  It shows each in words
  ("generation #g", "Sequence #n", "Series #s").  A chain is at most 10,000
  steps; on the LilyGO the longest adds about a third of a second to the
  request.
- The device chooses every line break and never breaks next to a space, so
  every space is visible; text it cannot show that way is refused.
- Anti-exfil (this project's own standard, BIP340 part) on every owner signature, so a
  dishonest device cannot leak the seed through nonces.  The hash-based
  signature gets the same protection (section 8).
- An owner signature is an exchange: the request, then
  `authority_signature {ae_host_entropy}`, which returns the BIP340
  signature and the number of parts of the hash-based one, then
  `authority_hash_signature {part}` for each part in order (2 KB each, since
  a reply is at most 3 KB).
- **An exchange belongs to the source that began it.**  The signature
  exchange (`authority_signature`, `authority_hash_signature`) and the holder
  exchange (`authority_holder`, in unlock and in adding a holder) wait for the
  next message from the source that sent the request.  A message from another
  source (the camera while USB has the exchange, say) is answered with an error
  and the exchange goes on: it is not ended, and no PIN attempt is counted.
- **The device proves itself before the PIN.**  It keeps a tag of each holder's
  secret, `tag = TH("authority/v0/holder/tag", secret)`, which the holder can
  make too and neither ever sends.  `authority_prove` returns
  `TH("authority/v0/holder/proof", tag || id || host nonce || device nonce)`.
  The holder's software asks for it before every unlock, and once on every
  connection before it relies on anything the device says.  There is no way
  round it for older firmware, since a look-alike would claim to be old.
- **The secret goes back masked.**  `holder_get {ids, nonce}` is the device's
  question at an unlock.  The answer is `authority_holder {id, nonce, secret}`
  with the secret XORed with `TH("authority/v0/holder/mask", tag || id ||
  device nonce || host nonce)`.  The device takes the mask off and compares the
  tag before it counts a PIN attempt.  A new secret (`holder_store`) goes in the clear, as
  nothing is shared before it.  The software takes one only when it expects one, at a
  setup or when a holder is added, and never in the place of another.
- Adding a holder asks for the PIN again, and counts it as an unlock does: an
  attempt is used before the check and restored if the PIN is right, and the
  last wrong one erases the device.
- `wallet` is optional (default 0).  Malformed input is refused, never
  crashes the device.

### Making a seed

A seed is only as good as the randomness it is made from.  In 2026 a wrong build
setting left Coldcard wallets with a software generator in place of the chip's,
and coins were stolen by guessing the seeds.  So the randomness here is mixed
from several places, and checked at three points.

- **What goes in.**  The chip's noise source, read at every start before
  anything else uses it, then timings, sensor readings and what the computer
  sends, all hashed together (`main/random.c`, Jade's design).  One good source
  is enough, and a bad one cannot spoil the others.
- **Before every new seed** the device reads 4 KB of fresh noise and checks that
  it looks like noise: every bit set about half the time, and hardly a word the
  same as the one before (`main/noise_check.c`).  A source that is stuck or
  repeats is refused, and no seed is made.  The check cannot tell real noise
  from a good imitation, which is what the next one is for.
- **At every build** `tools/check_randomness.py` reads the finished firmware and
  follows the calls from the making of a seed down to the noise register of that
  chip.  A build where they end anywhere else fails, and so does a release with
  a debug setting left on.
- **Dice.**  Whoever wants to depend on none of it can roll a die 50 times for 12
  words or 100 times for 24, under Advanced Setup.  The rolls are mixed into
  the rest and are enough by themselves.


### The serial line

A UART has no checksum of its own.  In testing one request of 130 bytes arrived with
its first byte changed.  The ESP32 collects 128 bytes in hardware, and its driver
emptied that at 120.  When the interrupt came more than 0.7 ms late, the next
bytes were written over the first.  It is emptied at 32 now, and the checksum
stays for whatever else can happen on a line.  A wrong byte in a site's name or
in a key would make a wrong password, so messages carry a checksum both ways
(`main/wire.c`, `host/authority/device.py`).

- **`sum`** is the first entry of a message's map: the text `sum`, then the
  first 4 bytes of the double SHA-256 of the message as it would be without
  that entry.  Bitcoin's own network messages carry the same checksum.  A
  request without one is still taken; one that does not match is rejected as
  unreadable, and the computer sends it again.
- **`repeat {id}`** asks for the reply to that request once more.  The computer
  sends it when something arrives that is not a whole message.  The device keeps
  its last reply for 10 seconds, no longer because it may hold a secret, and
  answers `false` if it has none.  So nothing is ever done twice, and nobody is
  asked twice on the screen.
- **A request that arrives in part** is rejected once nothing more has come for 3
  seconds, and the computer sends it again if the rejected bytes are as many as it sent.
- It guards against accidents, not against somebody on the cable.  Bluetooth and
  the QR codes check what they carry themselves.

### The air-gap QR transport

A third way to carry the same CBOR messages, for a device that has a camera
(T-Display S3 Pro with the camera, and the emulator built with `--camera`):
no cable and no radio.  Choose "Air gap (QR)" on the device's home screen.

- **One UR type, `authority-rpc`.**  Its payload is one CBOR message, byte
  for byte what would go over serial.  Long messages are an animated
  sequence of codes (BC-UR fountain codes, as Jade's PSBTs were).
- **Both directions.**  The computer shows its request to the device's
  camera.  The device runs it through the normal handlers and shows the reply,
  or its own request (`holder_get`, `holder_store`), as an animated code on
  its screen.  When the computer has read the code the person presses the
  device's top-left button and the device is back to scanning.  The top-left
  button on the scan screen leaves the loop.
- **What it will run.**  `get_version_info`, `auth_user`, every `authority_*`
  message (the holder answers, the proof, the add, remove and list holder requests and
  the key and signature requests), and `cancel`.  Anything else is refused,
  every `debug_*` method included, and so are `logout`, `add_entropy` and
  `set_epoch`.  A payload that is not exactly one complete request is not
  passed on at all.
- **No proof first.**  The computer does not ask for `authority_prove` here, which would be two
  more codes to hold up.  The secret is masked as always.
- **Nothing changes on the device.**  Every confirmation screen is as on
  USB and Bluetooth; the PIN is typed on the device; unlock is `auth_user`
  and the holder exchange, with the same rules for wrong secrets (refused
  before they cost an attempt) and wrong PINs.  A keychain unlocked over QR
  works for the QR transport only, and is locked again when the person leaves
  the loop.
- **The whole hash signature in one reply.**  Fetching it in 2 KB parts would
  be five more codes shown and scanned.  When `authority_signature` comes in
  over QR its reply also carries the whole 9,536-byte `hash_signature`
  (next to `signature` and `hash_signature_parts`), about 9.7 KB, shown as
  about a hundred codes.  Over USB and Bluetooth the reply is unchanged.
  The host checks it exactly as it checks the parts.
- **Round trips.**  One is a request code scanned by the device and the
  reply code shown back, with a press of the device's top-left button once
  the computer has read it.

  | Owner action | Round trips | Over USB |
  |---|---|---|
  | Unlock | 2: `auth_user` (reply `holder_get`), then `authority_holder` | 2 messages |
  | Sign-up statement, contact change, chain | 2: the request, then `authority_signature` | 2 + 5 parts |
  | Replace | 2: the request, then `authority_signature` | 2 + 5 parts |
  | Watch-only key, owner keys, everyday key | 1 | 1 |

  The second round trip of a signature has the long reply: about 9.7 KB, in
  about a hundred codes at 134 bytes each.  The emulator, which shows them
  fast, takes about 12 s; on the device's screen at the normal rate
  (about 0.45 s a code) a full pass takes about 45 s, and the computer may
  need more than one pass.
- **The computer's side** is a page in the browser (`host/authority/webcam.py`):
  it shows the request and reads the answer with the webcam, through the
  firmware's own decoder.  It has been tested with the emulator's screen as the
  webcam's picture, and not yet with a real webcam and board.
- **Not covered.**  A half-read request (the computer
  stopped showing it part way) is dropped by leaving the loop and entering it again: the scanner keeps waiting
  for the rest of the message it started.
- **A note on `authority_get_everyday`.**  It returns the everyday private key, which over this transport is shown
  on the device's screen as a code, as over a cable it crosses the cable.


## 8. Quantum

A forged signature only matters once a forger exists.  What a forger must
never get is the owner's power, because the owner key decides which everyday
key counts: forge one owner signature and the address is taken over.  So the
owner signs everything twice from the start, once with BIP340 and once with
a hash-based signature, and a recognizer stores both owner keys at sign-up
and requires both signatures.  Everyday signatures stay curve-only: they are
the fast, convenient part, and they are replaceable.

When the curve is in doubt, each recognizer stops trusting curve signatures
on its own date, by its own decision.  Nothing is sent, nothing re-registered:
the hash-based half of every owner signature it has checked since sign-up
still stands.  The device and the seed do nothing different.

### The signature

Stateless, hash-based, on SHA-256 alone: the structure of SPHINCS+
(Bernstein et al., 2019), with our own parameters and our own tweakable hash,
not NIST's standard version of it.  Stateless means the device remembers
nothing between signatures, so there is no switch message, no pool of
one-time keys, no counter to lose, and a device restored from the seed signs
exactly as before.

| | |
|---|---|
| Key | `m/P'/w'/2'/c0'/c1'/c2'/c3'` (hardened); its 32-byte private key seeds the scheme |
| Hypertree | height 21, 7 layers of 8-leaf trees |
| Few-time layer | 36 trees of 64 leaves |
| One-time chains | w = 8, 46 chains |
| Hash | `SHA256(pk_seed, tag, address, input)`, first 16 bytes (128-bit outputs: about 128 bits against today's computers, 64 against an ideal quantum search, the level of SPHINCS+-128) |
| Public key | 32 bytes |
| Signature | 9,536 bytes |
| Lifetime | parameters chosen for at most 2^20 signatures per key, a million owner actions per address.  Up to there the few-time layer keeps about 130 bits on average.  Nothing counts them or stops at that number |

The parameters minimize what the person waits for: signing plus sending
over a 115,200-baud serial link, the slowest part of the device.  Measured
on the LilyGO T-Display (ESP32 at 240 MHz):

| Step | Time |
|---|---|
| Both signatures, on the device's two cores | 0.79 s |
| Sending the 9,536 bytes | 1.05 s |
| From the host's entropy to the last byte | 1.85 s |

Checking a signature takes about 1,500 hashes, instant on a computer.

**Anti-exfil.**  The scheme has one free value, its 16-byte randomizer, and a
dishonest device could hide seed bits in it.  So the randomizer is fixed by
both sides: with its commitment the device sends `rdev`, derived from its
key, the host's commitment and the message; after the host reveals its
entropy, the randomizer is `TH(rdev || host entropy)`.  Neither side can
steer it, and everything else in the signature follows from the key, the
randomizer and the message, so the host checks every byte before passing the
signature on.

**What it does not cover.**  A stolen seed, as in Bitcoin (section 6).


## 9. Open

- **Locking a board to approved software.**  Boards are open.  Anyone who holds the device
  for a few minutes can put other firmware on it, made to record the PIN and the seed the
  next time it is used.  And whoever has both the device and the computer's secret can
  read the flash chip and try PINs elsewhere ([THREATS.md](THREATS.md) section 2).  The
  chips have an answer to each.  Secure boot runs only firmware signed with a chosen key,
  and flash encryption makes the chip unreadable.  Both write fuses that cannot be undone.
  There are three ways to go.

  | | For | Against |
  |---|---|---|
  | Leave boards open | Anyone can load anything, their own changes included | The device has to be kept as carefully as the seed words |
  | Lock to the project's key | Simple | Nobody can run firmware of their own, and a lost key ends all updates |
  | Lock to the owner's key as well | Takes the project's releases and what the owner has signed | Needs an ESP32-S3, which has room for three keys.  The ESP32 has room for one |

  Proposed is that boards stay open unless the owner chooses otherwise, and that setup
  offers the third way on S3 boards, with a page that says what cannot be undone.  It
  does not make sense on the T-Display and other boards with the older ESP32, whose
  protections have been
  [broken](https://documentation.espressif.com/AR2023-005%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20Using%20EMFI%20EN.html)
  with an electromagnetic pulse.  Espressif has fixed that only in later chips.  The S3's
  encryption may still be open to measuring its power use, which takes a laboratory.
- **Release keys.**  Neither the firmware nor the Android app has one yet, so there are no
  releases.
- **Everyday signing once the curve is cut off.**  After a recognizer's cutoff only owner
  signatures and sign-in chains count for it ([PROTOCOL.md](PROTOCOL.md) section 6).  Whether
  everyday keys need a hash-based form of their own depends on how often they sign.
- **Bluetooth** is off until it is turned on in the device's settings, and every device then
  gives the same name, *Allodial Key*.  Whether it belongs in the firmware at all is open.
- **One seed for this and a Bitcoin wallet.**  The purpose number keeps the two trees apart, so
  nothing in the design depends on the choice.  Separate seeds limit what one loss costs.


## 10. Related work

Each of these was published before and supports a part of the design, which reached them
independently.

- **LNURL-auth (LUD-05)**: per-domain keys at `m/138'/l1/l2/l3/l4`, four
  non-hardened 32-bit indices from a hash of the domain.  The same shape as
  our owner branch.
- **SLIP-0013**: per-URI authentication keys at `m/13'/...`, all hardened,
  from SHA256 of the URI.  Trezor implements it.
- **"Token meets Wallet"** (Hanzlik, Loss, Wagner, IEEE S&P 2023,
  ePrint 2022/084): BIP32-derived FIDO2 keys with global revocation that works
  with existing servers.
- **KERI**: pre-rotation, committing to the digest of the next key.
- **QOP** (a Bitcoin proposal by the same author): a hash-based key beside the Schnorr
  key, so that a quantum forger gets nothing, from the start.
- **SPHINCS+** (Bernstein, Hülsing, Kölbl, Niederhagen, Rijneveld,
  Schwabe, CCS 2019): the stateless hash-based construction our signature
  follows.
