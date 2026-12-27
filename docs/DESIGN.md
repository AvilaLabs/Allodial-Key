# Key tree design

This is how one seed phrase turns into all the keys you use, who holds which of them, and what still
works when you lose one.

It keeps to a few rules. The reasons for them are in [PROJECT.md](PROJECT.md) section 3.

- Keys are BIP32 on secp256k1, from a BIP39 seed.
- Only primitives that Bitcoin uses. That means the answer to quantum computers has to be
  hash-based.
- Every owner signature comes with a second one made with SHA-256 alone, and recognizers require
  both (section 8).
- There's no network. The way of holding keys comes from Bitcoin, but Bitcoin itself isn't used.
- The key tree is for signing. Where something has to be encrypted, that has a branch of its own.
- Nobody can reset a key or issue it again.
- Nobody has to run anything for anyone else. Whoever recognizes a key enforces the rules from their
  own record, the way a full node checks the chain for itself. A shared record is only allowed if
  everyone who uses it can verify it.


## 1. What this is for

The device holds a seed and derives a tree of keys from it. It can hand out the ones further down,
which can do less, and if one of those leaks the ones above it are still safe. Any application could
use the tree. What to use it for isn't part of this document.


## 2. Words

Most of the names are Bitcoin's.

| Bitcoin | Here | Meaning |
|---|---|---|
| seed | **seed** | 12 or 24 BIP39 words. The only backup. |
| account | **wallet** | A separate branch, called an identity on the screens. Wallets can't be linked to each other, and you can have as many as you need. |
| address | **address** | The keys for one relationship, such as your account at a site, named by a short **context** string. No relationship sees another's keys. |
| xpub, watch-only wallet | **watch-only key** | Can make every owner public key of a wallet and recognize its signatures. Can't sign. |
| hot wallet | **everyday branch** | A branch whose private key your computer holds, for signing in day to day. It can be replaced. |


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

- **P'** is a purpose number of our own, so that the tree never uses the same keys as a Bitcoin
  wallet, even on the same seed. There's no registry for these. The only convention is BIP-43's,
  where the purpose is the number of a BIP. **P = 75698983**, which is "KEYS" in ASCII decimal, the
  way BIP85 uses 83696968 for "SEED". It's final.
- **w'** is the wallet, from 0 to 2^31-1. It's hardened, so nothing in one wallet tells you anything
  about another.
- **c0..c3** come from the context name: `h = TH("authority/v0/context", context)`, `ci =
  be32(h[4i..4i+3]) & 0x7fffffff` (hardened where marked). `TH` is BIP340's tagged hash. The path
  only depends on the name, so with the seed you can restore the keys for any site you can name,
  without a list.
- Every key signs as an untweaked x-only BIP340 key.
- **With several seeds** (section 6), each seed derives this same tree, and an account holds the
  owner keys of all of them. The everyday key for a context and generation is made from every seed's
  everyday key there, `k1` to `kn`. It's the integer `TH("authority/v0/everyday-multi", k1 || ... ||
  kn)` modulo the curve order (refused if zero). That way a thief needs all of the seeds to sign in.
  The holder's software is given every everyday branch and combines them. With one seed the everyday
  key is `k1`.

The owner branch is non-hardened below `0'` and the everyday branch is hardened, for these reasons:

- Your computer has to be able to work out owner public keys from the watch-only key, and that's
  only possible with non-hardened steps. The catch is that if someone has the parent xpub and any
  one child private key, they can work out the parent's private key. So no private key on or under
  `0'` ever leaves the device. All it gives out is signatures. (`tests/test_crypto.py` shows how
  this works.)
- Nobody needs to work out everyday keys from a public key, so there it's better to use hardened
  steps. You can then give an agent or another program the everyday key for one context without
  giving away any of the others.

A context name is 1 to 64 characters from `a-z 0-9 . _ : / @ -`. The device shows the name before it
uses any key under it, so the name is what you're approving.


## 4. Who holds what

| Holder | Holds | Can | Cannot |
|---|---|---|---|
| Device | one seed or several (behind one PIN) | everything; owner signatures (curve and hash-based); issue everyday branches; replace everyday keys | — |
| Computer that has the seed, with no device | everything, under a password | everything, and so can whoever breaks into it | — |
| Computer | the watch-only key; an everyday branch, if given one | make owner keys for any context; sign as the everyday key | owner signatures; replace keys |
| Anything else | the watch-only key, or one context's everyday key | recognize the owner keys; or act for that one context | sign anywhere else |

You approve every export on the device. The everyday export is the one to be careful with, since
whoever has that key can sign as you, and the screen says so.


### Without a device

The desktop app can make the 24 words itself and keep the seed on your computer, like a hot wallet
does. That's the easy way to start, and it gives up everything you'd get a device for
([THREATS.md](THREATS.md) section 4).

- **It's kept encrypted** with ChaCha20-Poly1305, under a key made from your password with 1.2
  million rounds of PBKDF2-HMAC-SHA512, in the same store as the computer's other secrets. You have
  to enter the password each time the owner signs.
- **The keys are the same** as a device would make from those words.
- **Some things need a device,** which are device-only passwords, passkeys, and connecting a second
  computer or a phone.
- **When you move to a device,** every account gets the device's own keys, using the move in
  [PROTOCOL.md](PROTOCOL.md) section 5. The app takes the device's everyday key first, and after
  that the seed on the computer only signs moves. It writes down what's left to move before it sends
  anything, so you can stop at any point and go on later. Once no account needs the seed, you can
  erase it. If a site no longer exists you can leave it behind, and the app asks you twice about
  that.


## 5. An address in use

When you sign up somewhere, your computer registers two things:

- the **everyday key**, which signs you in day to day;
- the **owner key pair**, which is the only thing that can replace the everyday key later. The curve
  key in it is worked out from the watch-only key. The hash-based key has no public derivation, so
  it can only come from the device, once per address, after you approve it.

People who hold bitcoins often keep a little in a hot wallet and the rest in cold storage. It's the
same arrangement here, for each account. The computer does the daily work, and the site trusts the
device in your drawer over the computer.


## 6. When something is lost

| Lost or stolen | Effect | Recovery |
|---|---|---|
| Watch-only key | You lose some privacy, because whoever has it can link that wallet's owner keys. They can't sign. | None, the same as with a leaked Bitcoin xpub. Use separate wallets for things that have to stay apart. |
| Computer (everyday generation g) | The thief can sign as the everyday key until it is replaced. | The device signs, with each context's owner key, "the everyday key for this context is now the one from generation g+1" (`authority_replace`). |
| Device | Nothing, if the PIN holds. | New device, same seed. |
| Seed (one-seed setup) | Everything. | None, as with a stolen Bitcoin seed. |
| One seed of a 2-of-3 set | Nothing alone. | The other two swap it out; see below. |

The replacement: `TH("authority/v0/replace", len(context) || context || be32(g) || new everyday
key)`, signed by the owner key. The device derives the new everyday key itself, so malware on the
computer can't put in a key of its own.

**In the desktop app** you replace the everyday key on the Device page. The computer keeps the old
one for as long as there's a password in your list that was made with it. Under the button, the page
lists the sites that take the key itself, each with a button to give it the new one, and says how
many passwords you still have to change. If you have another computer with the old key, it can get
the new one by its number, which the first computer shows.

The app also notices when a seed has changed. The device gives a mark for each seed, which is the
first 8 bytes of a public key that no site uses (`authority_get_keyset`), and the app compares the
marks with the ones it saw last. If a seed was replaced, it starts the same steps, and the old seed
has to stay on the device until they're done. If the marks don't match anything it knows, you've
either loaded other words or mistyped a passphrase, and it says so before making a password from
them.


### Bitcoin's arrangements

If someone gets hold of your only Bitcoin seed there's nothing you can do except move the coins
before they do. So people arrange things so that one leaked or lost secret isn't enough, and there
are several ways of doing that. They all work here too, and you can pick the one that suits you. In
the protocol, all of them come down to a key set of `n` seeds, 1 to 15, with a threshold `m`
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

There's one more that's built, which isn't common in Bitcoin. You write down two seeds, and the
device makes a third one that it never shows. If you lose the device, the two papers restore onto a
new one, which makes a fresh third seed that you swap in everywhere. If you lose the device and one
of the papers, you only have one seed left and can't sign as the owner any more. In Bitcoin you
wouldn't want a key without a backup. Here the third can be replaced as long as you have both
papers. The device refuses any set where the seeds you wrote down couldn't reach the threshold by
themselves.

**What a key set does.** At sign-up the recognizer stores one owner key pair per seed, curve and
hash-based, and the threshold. After that, every owner action has to be signed by that many
different slots. Signing in works as before, with the everyday key, which is made from all the seeds
together (section 3). With 2 of 3, a thief who has one seed can't sign as the owner and can't sign
in, so you have time to replace it, and if you lose one you haven't lost anything. Swapping a seed
is an ordinary owner action that says the keys from this seed are now these. You do it at every
recognizer, one by one, from the computer's list. You can still use a single seed, and then it's a
race with the thief, as it is in Bitcoin.

**Several devices.** By rule 3 of the protocol, the device makes any statement that names a key
itself, from keys it derives. If some of the keys are on other devices, or belong to another person,
it can't do that. Bitcoin's multisig wallets have this problem too, and they solve it by
registering. Each device shows you the other devices' keys once, as short fingerprints, and you
compare them across the screens. After that the device only signs for sets it has registered. We'd
do the same here.

**Timelocked recovery.** An account could have a second set of keys for recovery, with its own
threshold and a delay in days. Its signatures only count if the main set hasn't done anything for
that long. Bitcoin measures this in block time. Here each recognizer goes by its own record and its
own clock. You'd reset the clock with an owner statement that says you're still here, the way moving
coins resets a timelock in Bitcoin. Signing in with the everyday key can't reset it, or someone who
stole that key could put off recovery forever.

**Delayed key changes.** An account could also ask that a swap waits a number of days before it
counts, with a notice to the contact address, and that a certain set can cancel it during that time,
like the recovery key of a vault.

None of this helps if all the seeds are on one device behind one PIN and someone breaks into it,
because then they have all of them. For that you'd need one seed per device. In the same way, if you
keep all your papers in one place, they're as good as one seed.

Each extra signer costs some time. It adds another pair of signatures, and the hash-based one is
about 9.5 KB that the device has to make and send. At sign-up it also has to make a hash-based key
for every seed. These were measured on the LilyGO T-Display over USB, one run each, with the test
build that approves everything by itself after a short pause on every screen:

| Set | Sign-up | Owner action |
|---|---|---|
| one seed | 4.7 s | 3.5 s |
| 2 of 2 | 8.3 s | 6.4 s |
| 2 of 3 | 8.8 s | 6.5 s |
| 3 of 5 | 12.5 s | 9.1 s |
| 8 of 15 | 31.0 s | 22.5 s |

**Replacing a seed on the device** is like moving to a new Bitcoin wallet, where you keep the old
one until it's empty. The new seed takes the slot. The old one stays next to it, marked as old,
until you remove it on the device. For a recognizer that hasn't been told about the swap yet, the
old seed can sign in place of the new one, and the screen says that it does. Without this you
couldn't replace a single seed at all, or one in a set where every seed has to sign, because it
takes the old seed to sign its own swap. The device doesn't know which recognizers have been told.
The computer's list does.

- A slot can only hold one old seed. To replace the same slot again you have to remove the old one
  first. You can change other slots in the meantime.
- The old seed only signs owner actions. Sign-ups and everyday keys come from the current seeds.
- When you remove it, the device asks you to confirm and tells you what's at stake. If a recognizer
  still needs it, you can never act as the owner there again.
- Keep the old words on paper until then too. If you lose the device halfway through, you restore
  the old set on a new one and replace the seed again, entering the new seed's words.

The most it ever has to store is 15 seeds and 15 old ones. That fits in the T-Display's 16 KB of
storage, and we've rewritten it there a dozen times in a row.

**Adding seeds.** If you started with one seed you can add more later, under Settings. The seeds you
have keep their slots and aren't shown again. The new ones are made or entered the same way as at
setup, and you choose how many have to sign from then on. The seeds you've written down still have
to be enough to reach the threshold without the device. You can't add seeds while the device is
keeping a replaced one, because a recognizer only accepts that swap under the old threshold.

- **You have to move every account** (PROTOCOL.md section 5), because each site still only counts
  the first seeds. Until you've moved an account, those can act for it alone, the same as before, so
  a thief who has the first seed can still take it.
- **You approve both halves at once.** The seeds that the account has and the new set sign the same
  statement, and a seed that's in both signs once.
- **The everyday key changes with the move,** since it's made from all the seeds. The computer keeps
  the old one for accounts that haven't moved.
- **Device-only passwords** you made before are still made from the first seeds. The request says
  how many, and the screen shows it.
- `authority_move` is refused for a seed that's only loaded for the moment, for a passphrase that's
  only asked for this once, and while the device keeps a replaced seed. If an account still only
  counts the first seeds, move it before you replace one of those. The app reminds you for as long
  as there is one. If you replace the seed anyway, you'd need a device set up with the old words to
  get that account back.

**A passphrase for each seed** is possible, as it is for each key of a Bitcoin multisig. When you
set up, restore or replace a seed that has words, you can choose to have no passphrase, one that the
device asks for at every unlock and never stores, or one that stays on the device. If it's stored,
it protects you when someone finds the paper. If you enter it each time, it also protects you when
someone breaks into the device. As in BIP39, any passphrase gives some valid seed, so the device
can't tell you if you mistype it. The keys just won't match anything, and the computer notices that
before anything is signed. An old seed keeps the arrangement it had.

We also considered having the account commit to a fingerprint of the next owner key at sign-up
(pre-rotation, as in KERI). It would still leave the thief some time to act. The public form of the
next key also couldn't include the hash-based key, since those have no public derivation.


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

With several seeds, each request that signs also takes `signers`, the slots that sign. There have to
be exactly as many as the threshold, and if you leave it out it's the first ones. The screen says
how many of how many sign and which. `old` lists the signers whose old seed is to sign, shown as
"old"; a sign-up takes none. Each signer makes both signatures and has its own anti-exfil exchange,
so the request carries a list of commitments and `authority_signature` a list of entropies. With one
signer the messages are as in the table.

- Messages: 1 to 512 printable ASCII characters, no space at either end, no two together; signed
  hash `TH("authority/v0/message", len(context) || context || message)`.
- **The device builds the statements that name keys.** A sign-up statement names the account's key
  set and everyday key, a swap names the new seed's owner key pair, a move names a whole new key set
  and everyday key, and a chain statement names an anchor. `authority_signup`, `authority_swap`,
  `authority_move` and `authority_chain` derive those themselves (the everyday key for the
  generation and context, the owner keys, the chain from the everyday key as docs/PROTOCOL.md
  section 6 gives it), compose the statement the recognizer expects and sign it; `authority_contact`
  composes the contact statement from an address and a number. That way malware on the host can't
  get a key of its own into any of them. `authority_sign` refuses any message that begins with `sign
  up `, `sign in `, `contact `, `chain `, `swap ` or `move ` (or is one of those words), because
  otherwise it could ask for the same thing as free text. The host rebuilds each statement from what
  the device reports and checks it hashes to what was signed.
- **Counters stay low.** The device signs no generation above 1023 (also for
  `authority_get_everyday` and `authority_replace`) and no sequence or series above 2^20, so nobody
  can push one so high that there's no next number. It shows each in words ("generation #g",
  "Sequence #n", "Series #s"). A chain is at most 10,000 steps; on the LilyGO the longest adds about
  a third of a second to the request.
- The device chooses every line break and never breaks next to a space, so every space is visible;
  text it cannot show that way is refused.
- Anti-exfil (this project's own standard, BIP340 part) on every owner signature, so a dishonest
  device cannot leak the seed through nonces. The hash-based signature gets the same protection
  (section 8).
- An owner signature is an exchange: the request, then `authority_signature {ae_host_entropy}`,
  which returns the BIP340 signature and the number of parts of the hash-based one, then
  `authority_hash_signature {part}` for each part in order (2 KB each, since a reply is at most 3
  KB).
- **An exchange belongs to the source that began it.** The signature exchange
  (`authority_signature`, `authority_hash_signature`) and the holder exchange (`authority_holder`,
  in unlock and in adding a holder) wait for the next message from the source that sent the request.
  A message from another source (the camera while USB has the exchange, say) is answered with an
  error and the exchange goes on: it is not ended, and no PIN attempt is counted.
- **The device proves itself before the PIN.** It keeps a tag of each holder's secret, `tag =
  TH("authority/v0/holder/tag", secret)`, which the holder can make too and neither ever sends.
  `authority_prove` returns `TH("authority/v0/holder/proof", tag || id || host nonce || device
  nonce)`. The holder's software asks for it before every unlock, and once on every connection
  before it relies on anything the device says. Older firmware doesn't get an exception, because a
  look-alike would just say it's old.
- **The secret goes back masked.** `holder_get {ids, nonce}` is the device's question at an unlock.
  The answer is `authority_holder {id, nonce, secret}` with the secret XORed with
  `TH("authority/v0/holder/mask", tag || id || device nonce || host nonce)`. The device takes the
  mask off and compares the tag before it counts a PIN attempt. A new secret (`holder_store`) goes
  in the clear, as nothing is shared before it. The software takes one only when it expects one, at
  a setup or when a holder is added, and never in the place of another.
- Adding a holder asks for the PIN again, and counts it as an unlock does: an attempt is used before
  the check and restored if the PIN is right, and the last wrong one erases the device.
- `wallet` is optional (default 0). Malformed input is refused, never crashes the device.

### Making a seed

If someone can guess the random numbers a seed was made from, they can make the same seed. That
happened in 2026, when a wrong build setting left Coldcard wallets using a software generator in
place of the chip's, and coins were stolen from seeds that people had guessed. So we mix randomness
from several places and check it at three points.

- **What goes in.** First there's the chip's noise source, which is read at every start before
  anything else uses it. Then come timings, sensor readings and whatever the computer sends, and
  it's all hashed together (`main/random.c`, which is Jade's design). It only takes one good source,
  and a bad one can't spoil the others.
- **Before every new seed** the device reads 4 KB of fresh noise and checks that it looks like
  noise. Each bit should be set about half the time, and hardly any word should be the same as the
  one before (`main/noise_check.c`). If the source is stuck or repeating, it refuses to make a seed.
  A good imitation of noise would pass, which is why there's another check at build time.
- **At every build** `tools/check_randomness.py` reads the finished firmware and follows the calls
  from where a seed is made down to that chip's noise register. If they end up anywhere else, the
  build fails. A release also fails if a debug setting was left on.
- **You can use dice** if you'd rather not depend on any of that. Under Advanced Setup you roll a
  die 50 times for 12 words or 100 times for 24. The rolls are mixed in with the rest and are enough
  by themselves.


### The serial line

If one byte of a site's name got garbled on the way, you'd get a wrong password and have no idea
why. A serial line doesn't check for this, and it does happen. In testing, a request of 130 bytes
arrived with its first byte changed. The ESP32 collects 128 bytes in hardware, and its driver didn't
empty that until there were 120. If the interrupt came more than 0.7 ms late, the next bytes were
written over the first ones. We empty it at 32 now. In case anything else goes wrong on a line,
messages also carry a checksum both ways (`main/wire.c`, `host/authority/device.py`).

- **`sum`** is the first entry of a message's map: the text `sum`, then the first 4 bytes of the
  double SHA-256 of the message as it would be without that entry. Bitcoin's own network messages
  carry the same checksum. A request without one is still taken; one that does not match is rejected
  as unreadable, and the computer sends it again.
- **`repeat {id}`** asks for the reply to that request once more. The computer sends it when
  something arrives that is not a whole message. The device keeps its last reply for 10 seconds, no
  longer because it may hold a secret, and answers `false` if it has none. That way nothing is done
  twice, and you aren't asked twice on the screen.
- **A request that arrives in part** is rejected once nothing more has come for 3 seconds, and the
  computer sends it again if the rejected bytes are as many as it sent.
- This is for accidents. It won't stop somebody who has access to the cable. Bluetooth and the QR
  codes check what they carry themselves.

### The air-gap QR transport

If the device has a camera, it can pass the same CBOR messages as QR codes, without a cable or a
radio. This works for the T-Display S3 Pro with the camera, and for the emulator built with
`--camera`. You choose "Air gap (QR)" on the device's home screen.

- **One UR type, `authority-rpc`.** Its payload is one CBOR message, byte for byte what would go
  over serial. Long messages are an animated sequence of codes (BC-UR fountain codes, as Jade's
  PSBTs were).
- **Both directions.** The computer shows its request to the device's camera. The device runs it
  through the normal handlers and shows the reply, or its own request (`holder_get`,
  `holder_store`), as an animated code on its screen. When the computer has read the code the person
  presses the device's top-left button and the device is back to scanning. The top-left button on
  the scan screen leaves the loop.
- **What it will run.** `get_version_info`, `auth_user`, every `authority_*` message (the holder
  answers, the proof, the add, remove and list holder requests and the key and signature requests),
  and `cancel`. Anything else is refused, every `debug_*` method included, and so are `logout`,
  `add_entropy` and `set_epoch`. A payload that is not exactly one complete request is not passed on
  at all.
- **No proof first.** The computer does not ask for `authority_prove` here, which would be two more
  codes to hold up. The secret is masked as always.
- **Nothing changes on the device.** Every confirmation screen is as on USB and Bluetooth; the PIN
  is typed on the device; unlock is `auth_user` and the holder exchange, with the same rules for
  wrong secrets (refused before they cost an attempt) and wrong PINs. A keychain unlocked over QR
  works for the QR transport only, and is locked again when the person leaves the loop.
- **The whole hash signature in one reply.** Fetching it in 2 KB parts would be five more codes
  shown and scanned. When `authority_signature` comes in over QR its reply also carries the whole
  9,536-byte `hash_signature` (next to `signature` and `hash_signature_parts`), about 9.7 KB, shown
  as about a hundred codes. Over USB and Bluetooth the reply is unchanged. The host checks it
  exactly as it checks the parts.
- **Round trips.** One is a request code scanned by the device and the reply code shown back, with a
  press of the device's top-left button once the computer has read it.

  | Owner action | Round trips | Over USB |
  |---|---|---|
  | Unlock | 2: `auth_user` (reply `holder_get`), then `authority_holder` | 2 messages |
  | Sign-up statement, contact change, chain | 2: the request, then `authority_signature` | 2 + 5 parts |
  | Replace | 2: the request, then `authority_signature` | 2 + 5 parts |
  | Watch-only key, owner keys, everyday key | 1 | 1 |

  The second round trip of a signature has the long reply: about 9.7 KB, in about a hundred codes at
  134 bytes each. The emulator, which shows them fast, takes about 12 s; on the device's screen at
  the normal rate (about 0.45 s a code) a full pass takes about 45 s, and the computer may need more
  than one pass.
- **The computer's side** is a page in the browser (`host/authority/webcam.py`): it shows the
  request and reads the answer with the webcam, through the firmware's own decoder. It has been
  tested with the emulator's screen as the webcam's picture, and not yet with a real webcam and
  board.
- **Not covered.** A half-read request (the computer stopped showing it part way) is dropped by
  leaving the loop and entering it again: the scanner keeps waiting for the rest of the message it
  started.
- **A note on `authority_get_everyday`.** It returns the everyday private key, which over this
  transport is shown on the device's screen as a code, as over a cable it crosses the cable.


## 8. Quantum

If somebody builds a large enough quantum computer, they'll be able to work out a private key from
its public key and forge signatures on the curve. The thing they must not be able to forge is an
owner signature. The owner key decides which everyday key counts, so with one forged owner signature
they'd have the account. If they forge an everyday signature you can still replace that key.

So the owner signs everything twice from the start, once with BIP340 and once with a hash-based
signature. A recognizer stores both owner keys at sign-up and requires both signatures. Everyday
signatures only use the curve, because they have to be fast.

If the curve comes into doubt, each recognizer decides for itself when to stop trusting it. Nobody
has to send anything or register again. The hash-based half was there with every owner signature
since sign-up, and it still holds. The device and the seed don't do anything different.

### The signature

It's a stateless hash-based signature that only uses SHA-256. The structure is that of SPHINCS+
(Bernstein et al., 2019), with our own parameters and our own tweakable hash, so it isn't the
version that NIST standardized. Simpler hash-based signatures have to keep track of which one-time
keys they've used, and if you restore one from a backup it might use a key again, and that lets
someone forge a signature. A stateless one doesn't have to remember anything, so a device you've
restored from the seed signs the same as before.

| | |
|---|---|
| Key | `m/P'/w'/2'/c0'/c1'/c2'/c3'` (hardened); its 32-byte private key seeds the scheme |
| Hypertree | height 21, 7 layers of 8-leaf trees |
| Few-time layer | 36 trees of 64 leaves |
| One-time chains | w = 8, 46 chains |
| Hash | `SHA256(pk_seed, tag, address, input)`, first 16 bytes (128-bit outputs: about 128 bits against today's computers, 64 against an ideal quantum search, the level of SPHINCS+-128) |
| Public key | 32 bytes |
| Signature | 9,536 bytes |
| Lifetime | parameters chosen for at most 2^20 signatures per key, a million owner actions per address. Up to there the few-time layer keeps about 130 bits on average. Nothing counts them or stops at that number |

We chose the parameters to keep the wait as short as possible, counting both the signing and the
sending, since the 115,200-baud serial link is the slowest part of the device. Measured on the
LilyGO T-Display (ESP32 at 240 MHz):

| Step | Time |
|---|---|
| Both signatures, on the device's two cores | 0.79 s |
| Sending the 9,536 bytes | 1.05 s |
| From the host's entropy to the last byte | 1.85 s |

Checking a signature takes about 1,500 hashes, which is no time at all on a computer.

**Anti-exfil.** There's one value in the signature that the signer is free to choose, a 16-byte
randomizer, and dishonest firmware could use it to hide bits of the seed. So both sides choose it
together. With its commitment the device sends `rdev`, which is derived from its key, the host's
commitment and the message. Then the host reveals its entropy, and the randomizer is `TH(rdev ||
host entropy)`. Neither side can steer that. Everything else in the signature follows from the key,
the randomizer and the message, so the host can check every byte before it passes the signature on.

A stolen seed is still a stolen seed, as in Bitcoin (section 6).


## 9. Open

- **Locking a board to approved software.** The boards are open, so anyone who has your device for a
  few minutes can put other firmware on it that records your PIN and seed the next time you use it.
  Someone who has the device and the computer's secret can also read the flash chip and try PINs on
  another machine ([THREATS.md](THREATS.md) section 2). Someone who can write to the chip can put
  back an earlier copy, which resets the count of wrong PINs and can bring back a seed you've
  replaced since. The chips have something against both. Secure boot only runs firmware signed with
  a chosen key, and flash encryption makes the chip unreadable. They both burn fuses that you can't
  change back. There are three things we could do.

  | | For | Against |
  |---|---|---|
  | Leave boards open | Anyone can load anything, their own changes included | The device has to be kept as carefully as the seed words |
  | Lock to the project's key | Simple | Nobody can run firmware of their own, and a lost key ends all updates |
  | Lock to the owner's key as well | Takes the project's releases and what the owner has signed | Needs an ESP32-S3, which has room for three keys. The ESP32 has room for one |

  I'd leave boards open unless the owner chooses otherwise, and have setup offer the third one on S3
  boards, with a page that says what can't be undone. There's no point doing it on the T-Display and
  other boards with the older ESP32. People have
  [broken](https://documentation.espressif.com/AR2023-005%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20Using%20EMFI%20EN.html)
  its protections with an electromagnetic pulse, and Espressif only fixed that in later chips. It
  may still be possible to get past the S3's encryption by measuring its power use, but you'd need a
  laboratory.
- **Release keys.** There isn't one yet for the firmware or for the Android app, so there are no
  releases.
- **Everyday signing once the curve is cut off.** After a recognizer's cutoff only owner signatures
  and sign-in chains count for it ([PROTOCOL.md](PROTOCOL.md) section 6). Whether everyday keys
  should have a hash-based form too depends on how often they'd have to sign.
- **Bluetooth** is off until it is turned on in the device's settings, and every device then gives
  the same name, *Allodial Key*. We might take it out altogether.
- **One seed for this and a Bitcoin wallet.** You can do that, because the purpose number keeps the
  two trees apart. If you use separate seeds, you lose less when one of them is lost or stolen.


## 10. Related work

We arrived at these parts of the design independently and then found that others had published them
first.

- **LNURL-auth (LUD-05)**: per-domain keys at `m/138'/l1/l2/l3/l4`, four non-hardened 32-bit indices
  from a hash of the domain. Our owner branch has the same shape.
- **SLIP-0013**: per-URI authentication keys at `m/13'/...`, all hardened, from SHA256 of the URI.
  Trezor implements it.
- **"Token meets Wallet"** (Hanzlik, Loss, Wagner, IEEE S&P 2023, ePrint 2022/084): BIP32-derived
  FIDO2 keys with global revocation that works with existing servers.
- **KERI**: pre-rotation, committing to the digest of the next key.
- **QOP** (a Bitcoin proposal by the same author): a hash-based key beside the Schnorr key, so that
  a quantum forger gets nothing, from the start.
- **SPHINCS+** (Bernstein, Hülsing, Kölbl, Niederhagen, Rijneveld, Schwabe, CCS 2019): the stateless
  hash-based construction our signature follows.
