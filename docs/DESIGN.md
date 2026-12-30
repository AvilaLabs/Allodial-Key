# Key tree design

This is how all of your keys are made from one seed, who holds which of them, and what still works
when you lose one. The keys are BIP32 on secp256k1, and every owner signature comes with a second
one made only with SHA-256. The reasons for those choices are in [PROJECT.md](PROJECT.md) section 3.


## 1. What this is for

If you had one key for everything, you'd have to keep it on your computer to use it, and whoever got
into the computer would have it all. So we make a tree of keys from the seed. The device keeps the
top of the tree and hands out keys from further down that can do less. If one of those leaks, the
ones above it are still safe.

Any application could use the tree. In this project it's used for accounts.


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
         ├── 4'                            passkeys, on another curve (PASSKEYS.md)
         ├── 5'                            Bluesky accounts (PUBLIC.md)
         └── 6'                            keys of single locked files (LOCKS.md)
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
- **The everyday key has a second half** for hash-based signatures (section 8). Its 32-byte secret is
  `TH("authority/v0/everyday-hash", k1 || c1 || ... || kn || cn)`, where `c1` to `cn` are the chain
  codes beside `k1` to `kn`. Somebody who breaks the curve gets a private key from a public one, but
  the chain code isn't in anything public, so they can't make this half. A site stores both public
  keys and wants both signatures, so in these documents "the everyday key" means the two together.
  The key for encryption comes from the same secret ([PROTOCOL.md](PROTOCOL.md) section 12).

The owner branch isn't hardened below `0'`. Your computer has to be able to work out owner public
keys from the watch-only key, and that's only possible with non-hardened steps. The catch is that
somebody who has the parent xpub and any one child private key can work out the parent's private
key. So no private key on or under `0'` ever leaves the device, only signatures do.
`tests/test_crypto.py` shows how this works.

Nobody needs to work out everyday keys from a public key, so that branch is hardened. You can give
an agent or another program the everyday key for one context without giving away any of the others.

A context name is 1 to 64 characters from `a-z 0-9 . _ : / @ -`. The device shows the name before it
uses any key under it, so the name is what you're approving.


## 4. Who holds what

| Holder | Holds | Can | Cannot |
|---|---|---|---|
| Device | one seed or several (behind one PIN) | everything; owner signatures (curve and hash-based); issue everyday branches; replace everyday keys | — |
| Computer that has the seed, with no device | everything, under a password | everything, and so can whoever breaks into it | — |
| Computer | the watch-only key; an everyday branch, if given one | make owner keys for any context; sign as the everyday key | owner signatures; replace keys |
| Anything else | the watch-only key, or one context's everyday key | recognize the owner keys; or act for that one context | sign anywhere else |

You approve every export on the device. Be careful with the everyday key, since whoever has it can
sign as you. The screen says so.


### Without a device

The desktop app can make the 24 words itself and keep the seed on your computer, like a hot wallet
does. You can start right away like that, but there's nothing to protect the seed from malware
([THREATS.md](THREATS.md) section 4). The keys are the same as a device would make from those words.
You need a device for device-only passwords and for connecting a second computer. Passkeys work without
one ([PASSKEYS.md](PASSKEYS.md) section 6). A phone can get the everyday key from this computer
instead ([PHONE.md](PHONE.md) section 1).

The seed is encrypted with ChaCha20-Poly1305, under a key made from your password with 1.2 million
rounds of PBKDF2-HMAC-SHA512, in the same store as the computer's other secrets. That slows down
somebody who is guessing, but a short or common password will still be found. You enter the password
each time the owner signs.

When you get a device, every account is moved to the device's own keys ([PROTOCOL.md](PROTOCOL.md)
section 5). The app takes the device's everyday key first, and after that the seed on the computer
only signs moves. It writes down what's left to move before it sends anything, so you can stop at
any point and go on later. Once no account needs the seed, you can erase it. If a site no longer
exists you can leave it behind, and the app asks you twice about that.


## 5. An address in use

When you sign up somewhere, your computer registers two key pairs, each with a key on the curve and
one for hash-based signatures. The everyday key signs you in day to day. The owner key is the only
thing that can replace the everyday key later.

The curve key of the owner pair can be worked out from the watch-only key. The hash-based one has no
public derivation, so it can only come from the device, once per address, after you approve it.

It's like keeping a little bitcoin in a hot wallet and the rest in cold storage. You use the
computer every day, and if it disagrees with the device in your drawer, the site believes the
device.


## 6. When something is lost

| Lost or stolen | Effect | Recovery |
|---|---|---|
| Watch-only key | You lose some privacy, because whoever has it can link that wallet's owner keys. They can't sign. | None, the same as with a leaked Bitcoin xpub. Use separate wallets for things that have to stay apart. |
| Computer (everyday generation g) | The thief can sign as the everyday key until it is replaced. | The device signs, with each context's owner key, "the everyday key for this context is now the one from generation g+1" (`authority_replace`). |
| Device | Nothing, if the PIN holds. | New device, same seed. |
| Seed (one-seed setup) | Everything. | None, as with a stolen Bitcoin seed. |
| One seed of a 2-of-3 set | Nothing alone. | The other two swap it out; see below. |

![The device gives a new computer a new everyday key and tells the site to refuse the old one.](drawings/replace.svg)

The replacement: `TH("authority/v0/replace", len(context) || context || be32(g) || new everyday
key)`, with both halves of the new key, 64 bytes, signed by the owner key. The device derives the
new everyday key itself, so malware on the computer can't put in a key of its own.

In the desktop app you do this on the Device page. The page lists the sites that take the key
itself, each with a button to give it the new one, and says how many passwords you still have to
change. The computer keeps the old key for as long as there's a password in your list that was made
with it. If you have another computer with the old key, it can get the new one by its number, which
the first computer shows.

The app also notices when a seed has changed. The device gives a mark for each seed, which is the
first 8 bytes of a public key that no site uses (`authority_get_keyset`), and the app compares the
marks with the ones it saw last. If a seed was replaced, it starts the same steps, and the old seed
has to stay on the device until they're done. If the marks don't match anything it knows, you've
either loaded other words or mistyped a passphrase, and it says so before making a password from
them.

**Where a seed comes from.** A seed that was on a computer once is not as good as one that never was, and
they look the same. So the device remembers of each seed whether it was made there or typed in as words, and
whether all its words were typed back from the paper later. It says so on the page that gives the everyday
key, next to the seed's mark, and tells the computer too. An app can then ask before you move your files to
a seed that was typed in, since the device can't know if those words were on a phone or a computer before.

This helps against a mistake and nothing else. A hacked computer can tell you what it likes about it, so the
device's own screen is the one to believe, and even that can't know whether you typed the words in
somewhere else afterwards. That's why nothing is ever refused because of it.

It's stored apart from the seeds, under the same key, and each value stands beside a hash of the seed it
belongs to. Older firmware doesn't know about it. It unlocks as before, with all of your seeds, and if you replace
one there the value doesn't fit the new one. If it's missing, damaged or doesn't fit, the device
says that the origin isn't known. A seed from before this was stored says that too. A passphrase you
enter at every unlock makes no difference to it, so the device doesn't give away whether you've entered
the usual one.


### Bitcoin's arrangements

If someone gets hold of your only Bitcoin seed, all you can do is move the coins before they do. So
people arrange things so that one leaked or lost secret isn't enough. The same arrangements work
here. In the protocol they're all a key set of `n` seeds, 1 to 15, with a threshold `m` (PROTOCOL.md
section 2).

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

**A set of seeds.** Say you have 2 of 3. When you sign up, the site stores an owner key pair for
each of the three seeds, curve and hash-based, and the number two. From then on, every owner action
has to be signed by two of them. A thief who finds one seed can't sign as the owner. They can't sign
in either, because the everyday key is made from all three (section 3). You use the other two to
swap the stolen seed for a new one, at every site, one by one, from the computer's list. If you've
lost a seed you do the same.

This only helps if the seeds are kept apart. If they're all on one device behind one PIN, somebody
who breaks into the device has all of them. If the papers are all in one drawer, that's no better
than one seed.

**A seed without a paper.** You can write down two seeds and have the device make a third one that
it never shows. If you lose the device, you restore the two papers onto a new one, which makes a
fresh third seed, and you swap that in everywhere. In Bitcoin you wouldn't want a key without a
backup, but here the third can be replaced as long as you have both papers. If you lose the device
and one of the papers, you only have one seed left and can't sign as the owner any more. The device
refuses any set where the seeds you wrote down couldn't reach the threshold by themselves.

**Several devices.** This isn't built. The device makes any statement that names a key itself, from
keys it derives, so it couldn't make one that names a key on somebody else's device. Bitcoin's
multisig wallets have the same problem, and they solve it by registering. Each device shows you the
other devices' keys once, as short fingerprints, and you compare them across the screens. After that
the device only signs for sets it has registered. We'd do the same here.

**Timelocked recovery.** This isn't built either. An account could have a second set of keys for
recovery, which only count if the main set hasn't done anything for a certain number of days. Each
site would go by its own record and its own clock. You'd reset the clock with an owner statement
that says you're still here, the way moving coins resets a timelock in Bitcoin. Signing in with the
everyday key can't reset it, or someone who stole that key could put off recovery forever.

**Delayed key changes.** An account could also ask that a swap waits a number of days before it
counts, with a notice to the contact address, and that a certain set can cancel it during that time,
like the recovery key of a vault. This isn't built.

**How long it takes.** Each extra signer adds another pair of signatures, and the hash-based one is
about 17 KB that the device has to make and send. At sign-up it also has to make a hash-based key
for every seed. We haven't measured this on the board yet (section 8).

**Replacing a seed on the device.** When you move to a new Bitcoin wallet, you keep the old one
until it's empty. Here the new seed takes the slot, and the old one stays next to it, marked as old,
until you remove it. A site that hasn't been told about the swap yet still wants the old seed's
signature, so the old one can sign there in place of the new one, and the screen says that it does.
Without this you couldn't replace a single seed at all, because it takes the old seed to sign its
own swap.

The old seed only signs owner actions. Sign-ups and everyday keys come from the current seeds. A
slot can only hold one old seed, so to replace the same slot again you have to remove the old one
first. You can change other slots in the meantime.

The device doesn't know which sites have been told. The computer's list does. When you remove the
old seed, the device asks you to confirm, because if a site still needs it, you can never act as the
owner there again. Keep the old words on paper until then too. If you lose the device halfway
through, you restore the old set on a new one and replace the seed again, entering the new seed's
words.

The most it ever has to store is 15 seeds and 15 old ones. That fits in the T-Display's 16 KB of
storage, and we've rewritten it there a dozen times in a row.

**Adding seeds.** If you started with one seed you can add more later, under Settings. The new ones
are made or entered the same way as at setup, and you choose how many have to sign from then on. The
seeds you have keep their slots and aren't shown again. The ones you've written down still have to
be enough to reach the threshold without the device.

Each site still only counts the first seeds, so you have to move every account (PROTOCOL.md section
5). Until you've moved an account, a thief who has the first seed can still take it. You approve a
move once. The seeds that the account has and the new set sign the same statement, and a seed that's
in both signs once. The everyday key changes with the move, since it's made from all the seeds, and
the computer keeps the old one for accounts that haven't moved. Device-only passwords you made
before are still made from the first seeds. The request says how many, and the screen shows it.

You can't add seeds while the device is keeping a replaced one, because a recognizer only accepts
that swap under the old threshold. `authority_move` is also refused for a seed that's only loaded
for the moment, for a passphrase that's only asked for this once, and while the device keeps a
replaced seed.

If an account still only counts the first seeds, move it before you replace one of those. The app
reminds you for as long as there is one. If you replace the seed anyway, you'd need a device set up
with the old words to get that account back.

**A passphrase for each seed.** When you set up, restore or replace a seed that has words, you can
give it a passphrase. The device can store it, or ask for it at every unlock and never store it. If
it's stored, it protects you when someone finds the paper. If you enter it each time, it also
protects you when someone breaks into the device. As in BIP39, any passphrase gives some valid seed,
so the device can't tell you if you mistype it. The keys just won't match anything, and the computer
notices that before anything is signed. An old seed keeps the arrangement it had.

We also considered having the account commit to a fingerprint of the next owner key at sign-up
(pre-rotation, as in KERI). It would still leave the thief some time to act, and the fingerprint
would have to come from the device, because the hash-based key has no public derivation.


## 7. What the device does

![A site asks the computer, the computer asks the device, and only the signature goes back.](drawings/approve.svg)

| Request | Shows | Returns |
|---|---|---|
| `authority_get_keyset {}` | nothing; it needs an unlocked device and gives no whole key | number of seeds, threshold, which are on the device only, which slots have an old seed, for each seed and old seed a mark and where it comes from (section 6), and which seeds' words were typed back under "Check paper" since the device was unlocked |
| `authority_prove {id, nonce}` | nothing; locked or unlocked | a nonce of its own, and the proof that it made the unlock secret with that id (below) |
| `authority_get_watchonly {wallet, slot}` | "Share the watch-only key of identity #w?" | chain code and public key of `m/P'/w'/0'` from that seed, and for a wallet with contacts the public half of the hash-based key `m/P'/w'/7'` that signs for all of them ([PROTOCOL.md](PROTOCOL.md) section 15) |
| `authority_get_everyday {wallet, generation}` | "Give this computer the everyday key...", each seed's mark and where it comes from, "It can sign as you until the key is replaced." | chain code and private key of `m/P'/w'/1'/g'`, one for each seed |
| `authority_get_pubkey {wallet, context, slot, old}` | the context, and "old seed" if it is one | that seed's owner key pair |
| `authority_sign {wallet, context, message, ae_host_commitment}` | context, full message on as many pages as needed, ID | commitments, then both signatures |
| `authority_replace {wallet, context, generation, ae_host_commitment}` | context, generation, ID | both halves of the new everyday key, commitments, then both signatures |
| `authority_signup {wallet, context, generation, challenge, ae_host_commitment}` | "Create an account at" the context, "Everyday key generation #g", the challenge, ID | every seed's owner key pair, the threshold, the key set, the everyday key, commitments, then the signatures |
| `authority_replace_many {names, wallets, signers, old, ae_host_commitments}`, or with `move` and `old_slots` | the number of the new key for each app, a page of its own if that is far above the last one, "Tell 128 people to trust the new keys?" and the names if you want to see them | one hash-based signature for each app and signer, then a curve signature for each contact and signer (PROTOCOL.md section 15) |
| `authority_contact {wallet, context, address, sequence, ae_host_commitment}` | "Set contact address at" the context, the address, "Sequence #n" (or "Remove contact address"), ID | commitments, then both signatures |
| `authority_ways {wallet, context, none, sequence, ae_host_commitment}` | "Allow no other way in at" the context and "If you lose your seed words, this account is gone. The site can't give it back.", or "Allow other ways in again at" the context, then "Sequence #n", ID | commitments, then both signatures |
| `authority_swap {wallet, context, slot, sequence, ae_host_commitment}` | "Replace seed #i at" the context, "Sequence #n", ID | the new owner key pair, commitments, then both signatures |
| `authority_move {wallet, context, old_key_set, generation, sequence, slots, old_slots, ae_host_commitments}` | "Move to this device the account at" the context, how many seeds and how many are needed if there are several, generation, sequence, which seeds sign for the new keys and which for the old, ID | every seed's owner key pair, the threshold, the key set, the everyday key, commitments, then the signatures |
| `authority_get_password {wallet, site, number, old, seeds}` | the site, the number unless it's 0, and if it's one from before a seed was replaced or others were added | the key that the password is written from ([PASSWORDS.md](PASSWORDS.md)) |
| `authority_new_passkey {wallet, site, exclude}`, `authority_use_passkey {wallet, site, client_hash, ids}` | the site, and that a passkey is made or signs in there | the id and public key, or the id, authenticator data and signature ([PASSKEYS.md](PASSKEYS.md)) |
| `authority_get_lock {wallet, name, id, label, seeds, old}` | the program and the label of the file, and that the computer can then open it | the key of that one file ([LOCKS.md](LOCKS.md)) |
| `authority_get_plc_key {wallet, did, from}`, `authority_sign_plc {wallet, did, from, to, ae_host_commitment}` | the account's number, and that its key is given out; or every difference between the two records | the public key and its older ones in `from`, or a commitment, the public key and the hash, then the signature ([PUBLIC.md](PUBLIC.md)) |
| `authority_list_holders {}` | nothing; it needs an unlocked device | the ids of the computers and phones that can unlock it |
| `authority_add_holder {}` | that a computer is added, and then it asks for the PIN | `holder_store`, the id and the secret for the new one (below) |
| `authority_remove_holder {id}` | "Remove computer?" and the start of its id | done, or refused if it's the last one |
| `authority_get_list {part}` | nothing; it needs an unlocked device | the sealed list of sites it carries, 2048 bytes at a time, with the size and SHA-256 of the whole |
| `authority_put_list {was, size, hash, part, data}` | nothing; the same | done, or refused if the list it replaces is no longer the one whose hash is `was`, or if there were too many: 20 at once, then one more every 10 minutes |

With several seeds, each request that signs also takes `signers`, the slots that sign. There have to
be exactly as many as the threshold, and if you leave it out it's the first ones. The screen says
how many of how many sign and which. `old` lists the signers whose old seed is to sign, shown as
"old"; a sign-up takes none. In requests that give out a key, such as `authority_get_pubkey` and
`authority_get_password`, `old` is only true or false, since one seed or all of them are meant. Each
signer makes both signatures and has its own anti-exfil exchange, so the request carries a list of
commitments, `ae_host_commitments`, and `authority_signature` a list of entropies,
`ae_host_entropies`. The parts of the hash-based signatures are then fetched one signer after the
other, with `authority_hash_signature {part, signer}`. `signer` is the place in that list, from 0.
With one signer the messages are as in the table, or have the form with lists if the computer sends
a list of one.

- Messages: 1 to 512 printable ASCII characters, no space at either end, no two together; signed
  hash `TH("authority/v0/message", len(context) || context || message)`.
- **The device builds the statements that name keys.** A sign-up statement names the account's key
  set and everyday key, a swap names the new seed's owner key pair, a move names a whole new key set
  and everyday key. `authority_signup`, `authority_swap` and `authority_move` derive those
  themselves (both halves of the everyday key for the generation and context, and the owner keys),
  compose the statement the recognizer expects and sign it; `authority_contact`
  composes the contact statement from an address and a number, and `authority_ways` the one on other
  ways in. That way malware on the host can't
  get a key of its own into any of them. `authority_sign` refuses any message that begins with `sign
  up `, `sign in `, `contact `, `other ways in `, `chain `, `swap ` or `move ` (or is one of those words), because
  otherwise it could ask for the same thing as free text. The host rebuilds each statement from what
  the device reports and checks it hashes to what was signed.
- **Counters stay low.** The device signs no generation above 1023 (also for
  `authority_get_everyday`, `authority_replace` and `authority_replace_many`) and no sequence above 2^20, so nobody
  can push one so high that there's no next number. The app and the phone apply the same limits to
  numbers they read from lists and files. It shows each in words ("generation #g", "Sequence #n").
- The device chooses every line break and never breaks next to a space, so every space is visible;
  text it cannot show that way is refused.
- Anti-exfil (this project's own standard, BIP340 part) on every owner signature, so a dishonest
  device cannot leak the seed through nonces. The steps are below. The hash-based signature gets the
  same protection (section 8).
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
  in the clear, as nothing is shared before it, and the device records its tag only after the holder
  has said that it stored the secret. The software takes one only when it expects one, at a setup or
  when a holder is added, and never in the place of another.
- **A new secret never goes by Bluetooth.** What protects a Bluetooth connection is a key exchange on
  the P-256 curve. Somebody who records the traffic today and can break that curve one day would have
  the secret, and with it everything that is sealed with it (next point). So the device refuses to
  set a PIN or add a holder over Bluetooth and says to connect the cable, and the software says the
  same before it asks. A device with a camera can also do it by QR code. After that, everything works
  over Bluetooth.
- **Answers that carry a secret come sealed.** These are the answers of `authority_get_everyday`,
  `authority_get_password`, `authority_get_lock` and `authority_get_watchonly`. The last one isn't
  a secret that signs anything, but with it somebody could recognize you at every site, and together
  with the private key of one context it gives those of all the others in that branch. The request
  takes two more fields, `holder`, which is one of the holder's ids, and `nonce`, 32 random bytes. The
  answer is then `{nonce, sealed}` with a nonce of the device's own, and `sealed` is the usual answer
  in ChaCha20-Poly1305 with

      key = TH("authority/v0/holder/answer", tag || id || device nonce || host nonce)

  a nonce of zeros for the cipher, and the name of the request as additional data. The device takes a
  new random nonce for every answer and stores nothing about it, so no key is used twice, also after
  the power was cut. A changed answer doesn't open, and neither does one that belongs to another
  request. The software asks for this whenever the device has proved itself, over the cable as well. By
  QR code there is no proof (it would be two more codes to hold up), so there the answers are only
  sealed in the session that unlocked the device. Over Bluetooth the device refuses to answer these
  four in any other way.
- **What crosses Bluetooth without that seal.** The requests themselves, with the names of the sites
  and the texts you approve, public keys and signatures, the ids of the holders, the marks of the seeds
  and where they come from, the proof and the masked secret of an unlock, and the list of sites, which
  is sealed already. Nobody can sign, open or unlock anything with these, but whoever breaks the
  connection can see at which sites you used the device. The PIN is entered on the device and crosses
  nothing.
- Adding a holder asks for the PIN again, and counts it as an unlock does: an attempt is used before
  the check and restored if the PIN is right, and the last wrong one erases the device.
- `wallet` is optional (default 0). Malformed input is refused. The exception is a text with a zero
  byte in it, which restarts the device. Jade does that on purpose.

### The random number in a signature

Every signature on the curve has a secret number in it, the nonce. If the device could choose it
freely, dishonest software could choose it so that somebody who knows the trick reads a bit of the
seed out of each signature. So the computer adds a random number of its own, in four steps. `d` is
the owner's private key for the context, negated if its public key has an odd y. `pk` is that public
key, `m` the hash that is signed, `G` the generator and `n` the order of the curve.

1. The computer chooses 32 random bytes `rho` and sends only the commitment to them.

       hc = TH("s2c/schnorr/data", rho)

2. The device makes its own nonce from the key, the hash and that commitment, and sends the point
   `R0 = k0 * G`, compressed. From then on it can't change `k0` any more.

       t0 = d XOR TH("BIP0340/aux", hc)
       k0 = TH("s2c/schnorr/nonce", t0 || pk || m || hc) mod n

3. The computer checks that `R0` is a point and sends `rho`. The device checks it against `hc` and
   signs as BIP340 says, with this nonce.

       k = k0 + TH("s2c/schnorr/point", R0 || rho)

4. The computer checks the signature, and that its nonce point has the x of `R0 + (k - k0) * G`. It
   knows `R0` and `rho`, so it can work out that point itself.

The device had to commit itself before it knew `rho`, so it can't steer the result. If something
goes wrong halfway, the computer rejects the signature and nothing of it goes to the site. The
device could still break off on purpose until it likes what comes out, which gives away a little
each time. If your device often fails while it signs, don't trust it.

The site gets an ordinary BIP340 signature and needn't know about any of this. For Bluesky accounts
the device signs with ECDSA. There steps 1, 3 and 4 are the same with the tags `s2c/ecdsa/data` and
`s2c/ecdsa/point`, and the device makes its own nonce in another way ([PUBLIC.md](PUBLIC.md) section
3). The code is `host/authority/secp.py` for the computer and `main/authority.c` for the device.


### Making a seed

If someone can guess the random numbers a seed was made from, they can make the same seed. That
happened in 2026. A wrong build setting left Coldcard wallets using a software generator in place of
the chip's, and coins were stolen from seeds that people had guessed.

So we don't depend on one source. The device reads the chip's noise source at every start, before
anything else uses it, then adds timings, sensor readings and whatever the computer sends, and
hashes it all together (`main/random.c`, which is Jade's design). It only takes one good source, and
a bad one can't spoil the others.

Before every new seed the device reads 4 KB of fresh noise and checks that it looks like noise. Each
bit should be set about half the time, and hardly any word should be the same as the one before
(`main/noise_check.c`). If the source is stuck or repeating, it refuses to make a seed. A software
generator would pass this too, so at every build, `tools/check_randomness.py` reads the finished
firmware and follows the calls from where a seed is made down to that chip's noise register. If they
end up anywhere else, the build fails. A release also fails if a debug setting was left on.

You can use dice if you'd rather not depend on any of that. Under Advanced Setup you roll a die 50
times for 12 words or 100 times for 24. The rolls are mixed in with the rest and are enough by
themselves.

After you've written the words down, you pick a few of them out of a list. That shows that you've read them,
not that the paper is right. So the device offers to have you type them all back from the paper, and if
they're not the same it shows them again. You can also do that later, under Options, Device, Check paper.
It compares them with the seed it has and only tells you if they're the same. If you find out then that the
paper is wrong, replace the seed while the device still has it, because it never shows the words again.


### The serial line

If one byte of a site's name got garbled on the way, you'd get a wrong password and have no idea
why. A serial line doesn't check for this. In testing, a request of 130 bytes arrived with its first
byte changed. The ESP32 collects 128 bytes in hardware, and its driver didn't empty that until there
were 120. If the interrupt came more than 0.7 ms late, the next bytes were written over the first
ones. We empty it at 32 now, and messages also carry a checksum both ways (`main/wire.c`,
`host/authority/device.py`).

- **`sum`** is the first entry of a message's map: the text `sum`, then the first 4 bytes of the
  double SHA-256 of the message as it would be without that entry. Bitcoin's own network messages
  carry the same checksum. A request without one is still taken; one that does not match is rejected
  as unreadable, and the computer sends it again. After something damaged the computer takes only a
  reply that carries the checksum, because a piece of the damaged one can look like a whole reply
  without it.
- **`repeat {id}`** asks for the reply to that request once more. The computer sends it when
  something arrives that is not a whole message. The device keeps its last reply for 10 seconds, no
  longer because it may hold a secret, and answers `false` if it has none. What it says about bytes
  that it couldn't read is kept apart from that reply, so a `repeat` that arrives damaged can be sent
  again. That way nothing is done twice, and you aren't asked twice on the screen. `false` doesn't
  say that nothing was done. The request may still wait for you, or its reply may be too old. So a
  program must not send the request again by itself because of it.
- **`cancel`** ends an exchange that waits for the computer's next message. The device doesn't answer
  it when nothing waits, or while it's being unlocked. In a signature, where it expects
  `authority_signature`, it answers with the same error as to any other message out of turn.
- **A request that arrives in part** is rejected once nothing more has come for 2 seconds, or 3 on
  the first two Jade models, and the computer sends it again if the rejected bytes are as many as it
  sent.

This is for accidents. It won't stop somebody who has access to the cable. Bluetooth and the QR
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
- **The whole hash signature in one reply.** Fetching it in 2 KB parts would be nine more codes
  shown and scanned. When `authority_signature` comes in over QR its reply also carries the whole
  17,088-byte `hash_signature` (next to `signature` and `hash_signature_parts`), about 17.3 KB,
  shown as about 170 codes, of which the computer needs at least 130. Over USB and Bluetooth the
  reply is unchanged. The host checks it exactly as it checks the parts.
- **Round trips.** One is a request code scanned by the device and the reply code shown back, with a
  press of the device's top-left button once the computer has read it.

  | Owner action | Round trips | Over USB |
  |---|---|---|
  | Unlock | 2: `auth_user` (reply `holder_get`), then `authority_holder` | 2 messages |
  | Sign-up statement, contact change | 2: the request, then `authority_signature` | 2 + 9 parts |
  | Replace | 2: the request, then `authority_signature` | 2 + 9 parts |
  | Watch-only key, owner keys, everyday key | 1 | 1 |

  The second round trip of a signature has the long reply: about 17.3 KB, in about 170 codes at 134
  bytes each. At the normal rate of about 0.45 s a code, a full pass would take about 80 s on the
  device's screen, and the computer may need more than one pass. That's worked out and not measured.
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
its public key and forge signatures on the curve. With your everyday key they could sign in as you.
With your owner key they'd have the account, because the owner decides which everyday key counts.

So both keys sign everything twice from the start, once with BIP340 and once with a hash-based
signature. A recognizer stores both halves of each key at sign-up and always wants both signatures.
If the curve is broken one day, you don't have to do anything, and neither does the site. You sign in
as before, and whoever broke the curve is missing the other signature. If somebody finds a fault in
the hash-based one, they're missing the one on the curve.

A sign-in takes a little longer on a computer because of it, and carries 34 kB instead of a few
hundred bytes. [PROTOCOL.md](PROTOCOL.md) section 6 says what a site has to look out for. All of this
is about signatures. What it means for things that are encrypted is at the end of this section.

### The signature

It's SLH-DSA with the parameter set SHA2-128f, which NIST standardized in
[FIPS 205](https://doi.org/10.6028/NIST.FIPS.205). It was called SPHINCS+ before that, and it only
uses SHA-256. An earlier version of this project had a signature with the same structure and our own
parameters. That one was smaller and faster, but we'd have been asking you to trust numbers that
nobody else has studied. The standard has been reviewed by many people for years, and a site can
check these signatures with software it already has, OpenSSL 3.5 for example.

Simpler hash-based signatures have to keep track of which one-time keys they've used. If you
restored one from a backup, it might use a key again, and that lets someone forge a signature. This
kind is stateless, which means that it doesn't have to remember anything. A device you've restored
from the seed can go on signing safely, and several computers and phones can sign in with the same
everyday key without telling each other.

| | |
|---|---|
| Key | the owner's from `m/P'/w'/2'/c0'/c1'/c2'/c3'` (hardened), whose 32-byte private key gives the three seeds of the standard, and the everyday one from the secret in section 3 |
| What's signed | the pure form with an empty context, over the 32-byte hash of the statement |
| Public key | 32 bytes |
| Signature | 17,088 bytes |

NIST puts this set in its security category 1, and says that a key may sign up to 2^64 messages.
Section 11 of the standard explains what that means. We chose the fast set of the two with this key
size, because the small one's signature is less than half as long but takes far more hashes to make,
and the device would keep you waiting.

Making a signature takes a little over 100,000 hashes and checking one about 6,200. It's made twice,
as described below, so the device makes a little over 200,000 hashes on its two cores. We haven't
measured on the board how long that takes, or how long it takes to send.

**Memory.** The T-Display has little memory, and what's free is in pieces. So the device never
needs a signature in one piece. It's kept in 14 pieces of at most 1,248 bytes. The device takes the
memory for all of them after you've approved and before it sends anything, and for its answers as
well. If it can't get it, it says so and signs nothing. Only a device with a camera ever puts the
whole signature together, when it answers by QR code, and that's part of what it takes first.
The one-time secrets that signing leaves behind in memory are wiped before the signature is handed on.

**Made twice.** Memory can flip a bit, and someone who has the device can make it do that, by
lowering its voltage for a moment for example. That's dangerous while a signature of this kind is
made. It's built from trees in 22 layers, and in each layer a one-time key signs the root of the tree
below. The same one-time keys come up again in other signatures, which does no harm as long as they
sign the same root each time. If a tree comes out wrong, its root is wrong too, and the one-time key
above has now signed two different roots. Someone who has both signatures may be able to put a tree of
their own under that key, and then sign what they like.

The usual advice is to check a signature before you send it, and we do, but that isn't enough. We
tried it by flipping one bit of one leaf while a signature was made. When it was the leaf that signs,
the check refused the signature. When it was the one beside it, the check accepted it. A signature
carries the nodes beside its own way up the tree, so that anyone can work out the root. The wrong node
goes along with the others, the root that's worked out from it is the wrong root that was signed, and
everything fits. That happened in the few-time trees and in every layer but the top one, whose root is
held against the public key. Of the eight leaves in a tree of a layer, only one is on the way up, so
the check would miss most of these faults.

So the signer makes the signature a second time with the same randomizer. Everything in it is
determined, so both have to be the same, and nothing is sent unless they are. If something is wrong,
the signature is wiped, nothing of it is written down, and you read that it didn't come out right and
that you can try again. When several seeds sign, each of their signatures has been made and checked
once before the device sends anything. The second time comes when the computer asks for that signature,
because there's only room for one. If it fails then, the computer already has the curve signatures. It
throws them away, and nobody would accept them without the other half. The software signer does the
same.

This doesn't help against someone who can cause the same fault in both runs, or make the device skip
the comparison. We don't claim to stop that.

**Where we differ from the standard.** A program that checks a signature can't tell, and doesn't
need to know. There are two things. The standard makes a new key from random bytes, and ours comes
from your seed, or you couldn't restore it from your words. And the standard's signer makes the
randomizer by itself, while the device makes it together with the computer, as described next.
Because of that we say that these are SLH-DSA signatures that any standard program can check. We
don't say that the device follows the standard in everything. When Allodial Key signs without a
device, it makes the randomizer exactly as the standard says.

**Anti-exfil.** There's one value in the signature that the signer is free to choose, the 16-byte
randomizer, and dishonest firmware could use it to hide bits of the seed. So the device and the
computer choose it together. With its commitment the device sends `rdev`, which is derived from its
key, the host's commitment and the message. Then the host reveals its entropy, and the randomizer is
a tagged hash of `rdev` and that entropy ([PROTOCOL.md](PROTOCOL.md) section 11). Neither side can
steer that. Everything else in the signature follows from the key, the randomizer and the message,
so the host can check every byte before it passes the signature on.

### What stays closed, and what doesn't

A signature only has to hold while somebody checks it. Encryption is different, because a file that
somebody copies today can be opened in thirty years. So it matters what each key is made from.

These don't depend on the curve. They're made from your seed or your everyday secret with hashes, and
nothing about them can be worked out from a public key.

- The keys that sites and programs get for encryption ([PROTOCOL.md](PROTOCOL.md) section 12), and
  so the files that Allodial Drive encrypts with them.
- Passwords, and the list of sites with the passwords in it.
- The key of a locked file ([LOCKS.md](LOCKS.md)).

Three things do depend on it. Somebody who keeps a copy now and can break the curve later could read
them.

1. **Whatever is sealed to a public key.** That's how you write to somebody you share no secret with,
   so mail in the inbox is sealed like that ([INBOX.md](INBOX.md)). To change it you'd need a key
   exchange that a quantum computer can't break. There are some, but none of them uses only hashes, and
   we don't take one that Bitcoin doesn't use.
2. **Answers that go through the browser.** An answer with an encryption key, the key of a locked file or
   the list of sites is sealed to a public key that the one who asks made for this one time. It's
   behind the `#` of an address, so it doesn't leave your computer. But the browser can write that
   address into its history. We tried it with Brave, and the answer was in the history file each time,
   although the page had taken it out of the address at once. The page and the app can't prevent that.
   Anyone who gets a copy of your browser profile has the sealed answer too, and some browsers copy
   the history to their maker's servers if you turn on syncing. If you clear the history after you've
   connected a program, it isn't there any more.
3. **The Bluetooth connection.** Its pairing uses the P-256 curve. The answers with a secret in them
   are sealed a second time without any curve (section 7), so what's left to read is at which sites you
   used the device and what you approved.


## 9. Open

**Locking a board to approved software.** The boards are open. Anyone who has your device for a few
minutes can put other firmware on it that records your PIN and seed the next time you use it.
Someone who has the device and the computer's secret can read the flash chip and try PINs on another
machine ([THREATS.md](THREATS.md) section 2). If they can write to the chip, they can put back an
earlier copy, which resets the count of wrong PINs and can bring back a seed you've replaced since.

The chips have two protections. Secure boot only runs firmware signed with a chosen key, and flash
encryption makes the chip unreadable. They both burn fuses that you can't change back. There are
three things we could do.

| | For | Against |
|---|---|---|
| Leave boards open | Anyone can load anything, their own changes included | The device has to be kept as carefully as the seed words |
| Lock to the project's key | Simple | Nobody can run firmware of their own, and a lost key ends all updates |
| Lock to the owner's key as well | Takes the project's releases and what the owner has signed | Needs an ESP32-S3, which has room for three keys. The ESP32 has room for one |

I'd leave boards open unless the owner chooses otherwise, and have setup offer the third one on S3
boards, with a page that says what can't be undone. There's no point doing it on the T-Display and
other boards with the older ESP32. People have
[broken](https://documentation.espressif.com/AR2023-005%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20Using%20EMFI%20EN.html)
its protections with an electromagnetic pulse, and Espressif only fixed that in later chips. It may
still be possible to get past the S3's encryption by measuring its power use, but you'd need a
laboratory.

**Release keys.** There isn't one yet for the firmware or for the Android app, so there are no
releases.

**How far the number of the everyday key may jump.** The device shows the number and stops at 1023, but
it signs any below that ([THREATS.md](THREATS.md) section 4). It could remember the highest number it
gave out and refuse one that's far above it. That takes a change of the firmware, and a device
restored from its words wouldn't remember.

**Programs that sign in all the time.** The hash-based key is made for about a million signatures, and
nothing counts them. A person never gets there. A program that signs in every second does in twelve
days. It should keep its session and sign in again only when that ends.

**Bluetooth.** It's off until it is turned on in the device's settings, and every device then gives
the same name, *Allodial Key*. Secrets cross it only under a seal of our own (section 7). We might
still take it out altogether.

**One seed for this and a Bitcoin wallet.** You can do that, because the purpose number keeps the
two trees apart. If you use separate seeds, you lose less when one of them is lost or stolen.

**An old laptop as the device.** One that never goes online again could do the same job with its
webcam and screen, but the software for that isn't written. You'd want to take out the Wi-Fi card,
the drive, the microphone and the speakers, and start it from a read-only stick. If the Wi-Fi is
soldered on, as it is in some laptops, it's no use for this.


## 10. Related work

We arrived at these parts of the design independently and then found that others had published them
first.

- **LNURL-auth (LUD-05)**: per-domain keys at `m/138'/l1/l2/l3/l4`, where the four numbers come from
  an HMAC of the domain, keyed with a private key of the wallet. Our owner branch has the same shape,
  but its numbers come from a plain hash of the name, so that a watch-only key is enough to find the
  key of a site.
- **SLIP-0013**: per-URI authentication keys at `m/13'/...`, all hardened, from SHA256 of the URI.
  Trezor implements it.
- **"Token meets Wallet"** (Hanzlik, Loss, Wagner, IEEE S&P 2023, ePrint 2022/084): BIP32-derived
  FIDO2 keys with global revocation that works with existing servers.
- **KERI**: pre-rotation, committing to the digest of the next key.
- **QOP** (a Bitcoin proposal by the same author): a hash-based key beside the Schnorr key, so that
  a quantum forger gets nothing, from the start.
- **SPHINCS+** (Bernstein, Hülsing, Kölbl, Niederhagen, Rijneveld, Schwabe, CCS 2019): the stateless
  hash-based signature that became SLH-DSA, which we use.
