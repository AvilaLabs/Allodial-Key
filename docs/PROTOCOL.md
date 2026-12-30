# Recognizer protocol, version 0

This is what a site has to do so that people can sign up, sign in and manage their account with
keys. It doesn't have to be a site. It could be a program, or a person checking a signature, so in
this document whoever does the checking is called the **recognizer**, and the person with the keys
is the **holder**.

When somebody signs up, the recognizer stores their public keys. There are two kinds. The everyday
key is on the holder's computer and signs them in. The owner keys are on their device, and only they
can change the account. For almost every action the holder signs a short text, and the recognizer
checks the signature against the keys it stored.

How the keys and signatures are made is in [DESIGN.md](DESIGN.md). If you write your own version
from that page and this one, you'll get the same keys from the same seed words.
[examples.json](examples.json) has seeds with the keys, statements and signatures they have to give,
so you can check yours against it. We test both the firmware and the code in `host/` that way.

Version 0 is for testing. It can still change, until something real depends on it.


## 1. Rules

1. **The recognizer checks everything itself,** from its own record. It doesn't ask anyone else, and
   the record only has public data in it (section 7).
2. **Owner actions need both owner signatures,** BIP340 and hash-based, over the same hash, from as
   many of the account's seeds as its threshold (section 2). Everyday actions need one everyday
   signature, until the recognizer's curve cutoff (section 6).
3. **Every owner action is a statement that a person can read.** The device shows the exact text
   before it signs, and the recognizer writes the same text itself and checks the signature against
   it. A person can't tell one key from another by looking, so if a statement names a key (sign-up,
   a swap, a move) or something derived from one (a chain's anchor), the device makes it from keys
   it derives itself. Otherwise malware on the holder's computer could put its own key in. For the
   same reason, the device won't sign free text that begins like one of these statements (section
   2). The one exception is the replacement, which isn't text. The device shows its fields instead
   (DESIGN.md section 7).
4. **Nothing can be used twice.** Sign-up and everyday sign-in answer a fresh challenge, a
   hash-chain sign-in uses up a value, and everything else carries a number that has to grow. If an
   owner statement was signed but never delivered, it stays good until a later one with a higher
   number is accepted, so a computer that kept one back can still use it. Statements name the
   context and the number. They don't name the account.
5. **Numbers only grow a little at a time** (sections 3 and 5). Without that, someone who gets to
   sign once could use the highest number there is, and every owner action after that would be
   refused for good.


## 2. Names and values

- **Context:** the recognizer's own name, by the context rules (1 to 64 characters, `a-z 0-9 . _ : /
  @ -`). For a website it's the domain. This is what the person approves on the device, so the
  holder's software must check that it matches where it's connecting before it asks the device for
  anything.
- **Seeds and slots.** A holder has from 1 to 15 seeds, as Bitcoin multisig does (DESIGN.md section
  6). The account holds one owner key pair per seed, in slots numbered from 1: the curve key and the
  hash-based key. Its **threshold** `m`, from 1 to the number of slots `n`, is how many different
  slots must sign each owner action. Only a move changes it (section 5). The recognizer can't tell
  how the seeds are backed up or which devices hold them.
- **Key set:** `TH("authority/v0/keyset", m || n || curve_1 || hash_1 || ...
  || curve_n || hash_n)`, `m` and `n` one byte each. It changes when a seed
  is swapped (section 5).
- **Account:** identified by the key set it was created with, which never changes afterwards. The
  recognizer doesn't learn which wallet this is or what other contexts the holder has.
- **Challenge:** 16 random bytes from the recognizer, single use, valid for five minutes. It has to
  stay single use when the recognizer's clock is set back.
- **Statement:** a message by the message rules (printable ASCII, 1 to 512 characters, no space at
  either end, no two together), signed as `TH("authority/v0/message", len(context) || context ||
  statement)`.
- **Statements the protocol defines** begin with `sign up `, `sign in `, `contact `, `chain `, `swap
  ` or `move `. The device signs a statement only through its own request for it (sections 3 and 5),
  and refuses any other message that begins with one of these (or is exactly one of these words).
- **Proof by the everyday key:** whoever brings a new everyday key to a recognizer has to have it. In
  a sign-up, a replacement and a move, the owner keys sign a hash `h`, which is that of the statement
  or of the replacement. The new everyday key then signs (BIP340)

  `TH("authority/v0/everyday-proof", account || h)`

  where `account` is the 32 bytes of the account's name, which at sign-up is the key set.
- Hex is lowercase. Numbers are decimal, without leading zeros.


## 3. Sign-up

1. The recognizer sends its context and a challenge.
2. The holder's computer gives the device the context, the generation and the challenge
   (`authority_signup`). The device derives, for that context, the owner key pair from each seed it
   holds, and the everyday key for that generation, and composes the statement

   `sign up keys <key set> everyday <everyday key> generation <g> challenge <challenge>`

   It shows "Create an account at <context>", the wallet if not the first, the threshold and number
   of seeds ("2 of 3"), "Everyday key generation #g" and the challenge. After the holder approves,
   it signs the statement with the owner keys of as many slots as the threshold, and returns the key
   pairs, the everyday key and the signatures.

   The computer rebuilds the key set and the statement from the keys the device reports. It checks
   that this is what the device signed, and that the everyday key is the one it holds. Then it adds
   the proof by the everyday key (section 2). The device has nothing to do with that one.
3. The recognizer checks the challenge, that the generation is below 1024, that there are 1 to 15
   key pairs and a threshold from 1 to their number, that every curve key and the everyday key is
   the x of a point on the curve, that no two slots have the same curve key or the same hash-based
   key, that no account exists for this key set, the signatures and the proof. It stores the key
   pairs, the everyday key and its generation, under the key set as the account.

The key set names every hash-based key so that the curve signatures cover them. If it didn't,
someone relaying the sign-up could keep the curve signatures and attach hash keys of their own, and
they'd own the account once the curve is cut off.

The signatures also cover the everyday key. So until the account changes, anyone who reads the
record can check it without trusting whoever kept it. After that they can't, because the recognizer
checks a replacement, a swap or a move when it arrives and doesn't keep its signatures. The sign-up
statement then still names the first everyday key. Once a swap or a move has put in other owner keys,
the pairs that the first key set was made of are gone too.

The owner signatures only say which everyday key the holder wants, and anyone can name a key they
saw somewhere. Without the proof, a stranger who saw your public everyday key for a site could sign
up with it before you do. Your own sign-up would then be refused, since no two accounts may have the
same one, and a sign-in that only names the everyday key would take you into the stranger's account.
The account is in the proof because a replacement doesn't name it. If it weren't, the proof from
your replacement would fit a stranger's as well.

Accounts from before the proof was asked for stay as they are. An app that doesn't send it yet is
told that it needs an update.


## 4. Sign-in

1. The recognizer sends a challenge.
2. The holder's computer signs, with the everyday key, the statement

   `sign in challenge <challenge>`

   and sends it with the account.
3. The recognizer checks the challenge and the everyday signature against the stored everyday key.

The device isn't needed for this.


## 5. Managing the account

Everything here except finding the account is an owner action. Each one needs the device and is
signed by as many slots as the account requires (section 2). The computer says which slots sign, and
the device has the seeds for them.

### Replace the everyday key

The holder does this when a computer or phone is lost. The device signs the replacement (DESIGN.md
section 6) for generation `g` and the new everyday key.

The recognizer accepts only `g` greater than the stored generation and at most 64 more. The old
everyday key stops working at once. **A site must end the sessions it started with the old key.** A
session records the everyday generation it was begun with, and is ended once the record's generation
is greater (the reference site, `web.py`, does this on each request).

The new everyday key adds its proof (section 2), and so it does in a move. The computer that sends
the request may be another one than the one that has the key. So the proof is made where the key is,
and kept with the owner signatures until they are sent.

### Set the contact address

`contact <address> sequence <n>`

sets where the recognizer may send notices (an email address, say), and `contact none sequence <n>`
removes it. It's accepted only if `n` is greater than the stored sequence and at most 1024 more. It
takes an owner signature because otherwise someone who stole the everyday key could have the notices
sent to them.

The device composes it from the address and the number (`authority_contact`) and shows "Set contact
address at <context> to <address>" (or "Remove contact address") and "Sequence #n".

### Register a hash chain

`chain generation <g> series <s> anchor <anchor> length <n>`

registers another way to sign in, in case the curve is broken (section 6). It's accepted only if `g`
is the current generation and `s` is greater than the stored series (0 if none) and at most 1024
more.

The device derives the chain from the everyday key it holds, computes the anchor and composes the
statement (`authority_chain`), showing "Register a sign-in chain at <context>", the series, the
length and the generation.

### Swap a seed

`swap slot <i> curve <curve key> hash <hash-based key> sequence <n>`

puts the owner key pair of a new seed into slot `i`. The holder does this when a seed was stolen or
lost. It's signed by as many current slots as the threshold, which may include slot `i` itself, and
accepted only if `n` is greater than the stored swap sequence and at most 1024 more. A key already
in another slot is refused. The old key pair stops counting at once, and the account keeps its name.

The device derives the new pair from the seed it now holds in slot `i` and composes the statement
(`authority_swap`), showing "Replace seed #i at <context>" and "Sequence #n". If it keeps the old
seed until every recognizer has the swap (DESIGN.md section 6), it can sign the swap with that, so a
lone seed can be replaced as well, and so can one in a set where every seed must sign.

The holder swaps the seed at every recognizer, one by one, and the computer keeps the list. They can
stop halfway, because until a recognizer has the swap, the other slots can still sign there if they
meet the threshold.

The everyday key comes from all the account's seeds together (DESIGN.md section 3), so a generation
made after a seed is replaced is a different key. The computer keeps the everyday branches it
already has, so sign-in goes on working at recognizers not yet swapped. After a swap, replace the
everyday key there too, before registering a new chain. The app and the command line do that right
after each swap. Until it's done, the account has an everyday key that your seeds don't make any
more, and a new computer can't be certain that the account is yours (see below). While a seed is
lost, no new everyday generation can be made until it is replaced.

The new seed doesn't sign the swap. So anyone can swap your public keys into an account of their own.
It costs you nothing at your account, but it shows up when you look for yours.

An account could be given to someone else with a swap for each seed, but the statement would then
name a key that another person's device derived, and rule 3 doesn't allow that. The devices would
have to be registered with each other first (DESIGN.md section 6).

### Move to other keys

`move keys <old key set> to <key set> everyday <everyday key> generation <g> sequence <n>`

gives the account a whole new key set, with any number of seeds and any threshold, and its everyday
key, in one step. The holder does this to go from a seed on a computer to a device, or from one seed
to a set.

A key set is that of section 2, over the pairs and the threshold of an account. The recognizer puts
in the one the account has now as the old one. So if someone kept back a move that was signed, it's
no use to them once the account has other keys, even if it carries enough signatures for those.

The statement is signed twice. `sigs` are the owner signatures of the keys the account has, as for a
swap. `new_sigs` are those of the new set, from as many of its slots as its own threshold. That
shows that somebody has the new keys. An account moved to keys that nobody has would be lost for
good.

`g` follows the rule of a replacement and `n` that of a swap, with the same counter. The old keys
and the old everyday key stop working at once, the sessions and the chain end, and the account keeps
its name.

The device composes the statement from the keys it holds, as at sign-up, so it can only be asked to
sign for its own. If the old seed is on a computer, it signs its half there. Someone who has copied
that seed can make the same move to keys of their own, and the first one to arrive counts. A move
between two devices isn't defined yet, for the same reason as with a swap.

### Find the account

An account keeps the name it was created with through every swap, but a device that was restored
from the words can only derive its current keys. So a new computer asks with one curve key (`find`),
and the recognizer returns every account holding that key in a slot now, with its public record: the
key pairs, the threshold, the everyday key and the counters. The contact address is left out. The
request isn't signed, since someone who knows an owner key could already recognize it.

Anyone can put somebody else's public keys in an account of their own, and there are two ways. At
sign-up only as many slots sign as the threshold, so the others can hold keys whose owners know
nothing of it. And a swap isn't signed by the new keys, so if one signature is enough, all the slots
can become yours one after the other. A stranger gets nothing of yours that way. But if you took such
an account for your own, they'd still sign in there with their everyday key and see what you do in it,
and the contact address would be theirs.

So the holder's software takes an account by itself only if every slot holds a key it can derive from
a current or an old seed, and one of these two is true as well.

- The account's name is the key set of the pairs and the threshold it has now. The name commits to
  every key pair, their order, their number and the threshold. The recognizer works it out itself at
  sign-up, and as many of those keys as the threshold have to sign. So an account with that name was
  made with your keys, and nobody else can make one. This holds until the first swap or move, after
  which the name says nothing about the keys that are there.
- Its everyday key is the one your seeds give for that generation. Nobody else can register that one,
  because it has to sign too (section 3). If the computer doesn't have that generation, the device
  asks you to give it. It's asked for three at most, since a stranger decides which one their account
  has.

If one account fits, it's taken, and the others are left out. If none does, you see them with the
reason for each and have to pick one yourself. It can still be yours. That's so if a seed was replaced
and the account has had no new everyday key since, or if a seed was lost and the recognizer hasn't
heard of the new one. Your owner keys work there in both cases. The account's everyday key is then
replaced before anything else is done with it, which shuts out whoever had it. Set the contact address
again as well.

### Limits

The device itself signs no generation above 1023 and no sequence or series above 2^20, and no chain
longer than 10,000; the reference recognizer bounds the length the same way. It also takes no
generation above 1023, at sign-up, in a replacement or in a move. Since the generation always grows,
the list of earlier everyday keys in a record can't get longer than that.

The app goes up by one each time, so you'd have to replace the everyday key about a thousand times to
get there. Only the owner keys can sign a replacement, so somebody who stole the everyday key can't
push the number up. A program that has taken over your computer can ask for a high one, but the
device shows the number, and a recognizer takes at most 64 more at a time. So look at it before you
approve. At an account that has reached 1023 you can still sign in, set the contact address and swap a
seed, but the everyday key can't be replaced any more, and the account can't be moved. If that key is
stolen, ask the site to close the account and make a new one with another seed.


## 6. The curve cutoff and hash-chain sign-in

If the curve is broken some day, a recognizer can stop trusting signatures that only use it. Each
one decides that for itself by setting a **cutoff date**. From then on it refuses everyday
signatures. Owner actions work as before, because they have the hash-based signature as well. To
sign in, the holder uses a hash chain. Somebody who hasn't registered one can still do that then,
because it's an owner action.

Once the recognizer has seen a time past the cutoff, that holds for good, even if its clock is set
back or it's started again with a later date. Otherwise, whoever can move the clock could bring back
the signatures it no longer trusts. The reference writes it into its file beside the accounts, as
`curve_ended`. If your clock was wrong and jumped past the cutoff, nothing undoes that by itself.
Stop the recognizer, put the clock right, take the entry `curve_ended` out of the file, and start it
again.

**Hash-chain sign-in** (Lamport, 1981) uses SHA-256 alone. BIP32 gives every key a second secret
beside it, the chain code. The holder's computer takes the chain codes `c_1` to `c_n` that come with
each seed's everyday key for the context, and derives

    x_0 = TH("authority/v0/chain/seed", c_1 || ... || c_n || be32(s))
    x_i = TH("authority/v0/chain", be32(i) || x_(i-1))      for i = 1 .. n

It can't start from the private key, because somebody who breaks the curve can work that out from the
everyday key the site has. Nothing public tells them the chain code. (In `x_n` the `n` is the length
of the chain, not the number of seeds.)

The computer registers the anchor `x_n` with an owner statement (section 5), which the device composes from
the same derivation, so the anchor belongs to the everyday key it holds. The recognizer stores
the anchor as the current value, at position `n`. To sign in, the computer sends the value one
position lower; the recognizer hashes it back up, compares with the current value, and on a match
stores the new value and position. It tries up to 16 positions, so that a sign-in lost on the way,
which the computer counts as used, does not end the series. The record only has values that were
already used, so someone who copies it can't sign in with them, and neither can someone who saw a
sign-in go by. When the chain is running out, the owner registers a new series.

The position is in each step's hash so the same value cannot serve at two positions. A chain belongs
to one everyday generation; replacing the everyday key ends it.

If someone intercepts a chain value before it arrives, they can use it themselves, as they could
with a password, so the connection has to protect it. An everyday signature over a fresh challenge
doesn't have that weakness. That's why the chain is only used after a cutoff. It can be registered
and tested before then.


## 7. What the recognizer stores

Per account:

| Field | Public? |
|---|---|
| account (the first key set) | yes |
| per slot: owner key, hash-based owner key | yes: public keys, some of them maybe somebody else's (section 5) |
| swap sequence | yes |
| everyday key, generation, everyday keys before it | yes |
| contact address, sequence | the address is the holder's choice to share |
| chain: generation, series, current value, position | yes: used values only |
| the sign-up statement and its signatures | yes: proves the record as it was at sign-up (section 3) |

Someone who steals all of it still can't sign anything or log in anywhere.


## 8. Transport

Version 0 runs over HTTP with JSON bodies, hex for bytes, under `/authority/v0/`:

| Request | Body | Reply |
|---|---|---|
| `GET info` | | `{context, challenge, cutoff}` |
| `POST signup` | `{keys, threshold, everyday, generation, challenge, sigs, everyday_sig}` | `{ok, account}` |
| `POST signin` | `{everyday, challenge, sig}` or `{account, challenge, sig}` | `{ok, account, generation}` |
| `POST replace` | `{account, generation, everyday, sigs, everyday_sig}` | `{ok}` |
| `POST contact` | `{account, address, sequence, sigs}` | `{ok}` |
| `POST chain` | `{account, generation, series, anchor, length, sigs}` | `{ok}` |
| `POST swap` | `{account, slot, curve, hash, sequence, sigs}` | `{ok}` |
| `POST move` | `{account, keys, threshold, everyday, generation, sequence, sigs, new_sigs, everyday_sig}` | `{ok}` |
| `POST signin-chain` | `{account, value}` | `{ok, position}` |
| `POST find` | `{curve}` | `{ok, accounts}` |

`keys` is a list of 1 to 15 `{curve, hash}`, in slot order. `sigs` is a list of `{slot, sig,
hash_sig}`, one per signing slot, slots counted from 1. `everyday_sig` is the proof by the everyday
key in the same request (section 2), 64 bytes. Sign-in names the account by its everyday
key, or by its id if the holder's program knows that. You need every owner key to work out the id,
so a computer or a phone that wasn't there when the account was made would need the device for it.
For this to work, no two accounts at a recognizer may hold the same everyday key. A `signup`,
`replace` or `move` that brings a key some account has, or had before, is refused. If replaced keys
were free to take, somebody who stole one could open an account with it, and a phone that hadn't
heard of the change would sign in there. It also means that the same seeds make one account
at a site, not one for each threshold. Other
carriers (the passkey standard with secp256k1, for instance) can carry the same statements later.

**What a body may be.** It's one JSON value as in RFC 8259, in UTF-8, and at most 1 MiB. A recognizer
refuses it if a field is in an object twice, also when one of them is written with escapes. Python
and JavaScript would take the last one and other programs the first, so two of them could read the
same request differently. It also refuses `NaN` and the like, a byte order mark, half of a surrogate
pair, more than 16 levels, more than 1,000 values or more than 64 fields in an object. Every number
in the protocol is a whole one from 0 up, written with digits only. So `-0`, `1.0` and `1e3` aren't
numbers here, and a field that needs one refuses them. Fields that the protocol doesn't know are
ignored.

**The order.** In a sign-up and a sign-in the challenge is checked before anything else, and that
uses it up, whatever is wrong with the rest. Then come the other fields, the account and the
signatures. So nobody gets as far as a look into the database, or at a hash-based signature, without
a fresh challenge. If a sign-in is refused, the app has to ask for a new one.

**What an app can rely on.** If it worked, the status is 200 and the body says `"ok": true`. If it
was refused, the status is 400 or higher and the body is `{ok: false, error}` with a short reason
for a person. Which number it is and how the reason is worded can differ from site to site and
change at any time, so an app must not decide anything by them. The reference answers 404 to a
request it doesn't know and 400 to everything else. Another site may answer 409 if somebody else was
faster, or 503 if it's busy. If the body isn't such JSON, because a proxy answered in the place of
the site, say, the app only knows that it got no answer. The request may still have been carried
out. After an owner action `find` tells.

If you build on the reference in `host/authority/recognizer.py`, there are two things it doesn't
deal with. Anyone can create as many accounts as they like, and it writes its whole file at each
change. If your site is open to the public, you'll have to limit sign-ups and keep the accounts in a
database.

It doesn't keep a list of the challenges it gave out. If it did, someone could ask for a huge number
of them and push out everyone else's. Its challenge is the time, a random part and a seal made with
a key of its own, and it only remembers the ones that came back. It remembers them for five minutes
longer than they're valid. If its clock is set back by more than that, it makes a new key, and every
challenge from before ends.


## 9. In a browser

When you sign in to a site with Google, the site sends your browser to Google and Google sends it
back with an answer. This works the same way, except that the browser is sent to an app on your own
computer. It doesn't need an extension or any help from the browser's maker.

1. The site's page links to `http://127.0.0.1:47110/authorize` with the context, a fresh challenge,
   the action (`signin`, `signup` or `contact`, with its address and sequence) and a return URL,
   which is exactly

   `https://<context>/authority/v0/return/<action>`

   (`http` only when the context is a loopback host, `127.0.0.1` or `localhost`), with no query and
   no fragment. The site ties that challenge to a short-lived cookie in this browser.
2. The local app shows, in words, what is asked ("shop.example wants you to sign in") with Approve
   and Deny. The link alone never signs.
3. On Approve the app signs for exactly that request and answers with a form that posts the body to
   the return URL. It posts nowhere else: the return URL must be exactly the one above for the
   context and the action, over https except on the computer itself, so a signed answer never goes
   to another site, or to another path of the site (where a page might store or show what it's
   sent). A page on evil.example can only get signatures for evil.example, and those aren't good
   anywhere else. A site serves the same address (`/authority/v0/return/signin`, `.../signup`,
   `.../contact`).
4. The site stores the posted body under a single-use token and redirects to its own page, which
   acts only if the challenge was tied to this browser's cookie. Without that, somebody could push
   their own signed answer into your browser and have you signed in to their account without
   noticing.

A site that holds sessions should set its cookies so that no other origin can plant them: over
https, with the `__Host-` prefix and `Secure; Path=/` and no `Domain` (the reference site, `web.py`,
does so for its session and pre-sign-in cookies). Over a loopback `http` address, for local demos
only, the plain names are used and `Secure` is left off, because a browser does not accept `__Host-`
cookies there.

An app that has a window asks you there instead, and the page in the browser only waits and then
carries the answer (`host/desktop/approvals.py`). Both show the same two digits, so you can tell
that the question is about the page you're looking at and not one that somebody else started. If you
close the page, the question goes away.

The local app must refuse to be driven by other sites: it signs only on a POST from its own approval
page carrying a single-use nonce that page was given, checks the Host header (DNS rebinding) and the
Origin and Sec-Fetch-Site headers, and forbids framing. The context is the site's host as the
browser sees it, and a site serves over https.

**Replacing a key.** A site also answers `GET info`, `POST replace`, `POST swap` and `POST move` of
section 8 directly, so that the holder's program can give it a new key with no browser. Each carries
the owner's signatures and needs nothing else. There is no challenge in them and they do not run
out, so you can sign them in one go and send them later, through any network. If you send them all
at once, sites that compare notes can link your accounts by the time and the address. If the answer
to one is lost, `find` tells you whether the site took it.

**With the extension.** The browser extension of [PASSWORDS.md](PASSWORDS.md) section 6 does the
same without the local port, and without the app being open. After a click on its button it reads
the link in the page, asks in its own window, and gives the link to its helper together with the
address that the browser has for the page. The helper signs only if the context and the return
address are those of that address, exactly. The extension then posts the answer from that page. So a
page can only ask for its own site, and no other program can take the place of the app. You still
approve everything on the device except an everyday sign-in.

The site has to show the link on a page. If it redirects to it straight away, there's nothing for
the extension to read.

**On a phone.** The Android app of [PHONE.md](PHONE.md) can sign in. Signing up and contact changes
take the device and a computer. Beside the first link the page has a second,
`allodialkey://authorize`, with the same query. The app checks it by the rules above, asks, and
opens the return address in a browser with the body in it, as `?body=` and the JSON. The site
answers this `GET` like the `POST`, by storing the body and redirecting at once to an address
without it, with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. It should keep the
query out of its logs. The browser may still keep the address in its history. Until the challenge is
used or too old, the body is worth something to whoever began that sign-in. After that it still
tells whoever reads it the public everyday key you have at that site, if the app named the account by
it. They can recognize you there by it, but they can't sign in or sign up with it.

A malicious app on the phone could open that link itself, with a challenge it got from the site. If
it received the signed answer, it would be in the holder's account, and Android has no reliable way
of telling us who opened a link. So the answer only goes to a browser, and the browser's name is on
the button you press. If an app pretends to be a browser, it's in the list under the name it gives
itself, with the name of its package below.

This doesn't work from a private tab, because the answer opens in an ordinary one, and that isn't
the one the site gave the challenge to.

**After the curve cutoff** (section 6) there is no way to sign in through a browser yet. The site
refuses the everyday signature that `signin` brings, and nothing in this section carries a value of
a hash chain. This is open.

**Large answers.** Each owner signature is about 19 kB of the body. A site has to take a form of
512 kB for `signup` and `contact`, or people with four seeds to sign with, or more, can't use them.

**Tor Browser.** You can't reach the local port from Tor Browser, because it sends even requests for
your own computer through Tor, where they fail. The extension does work there (we tried it with 16.0.4
on Linux, over the Tor network). An onion address needs https like any other.

**The fixed local port.** The app listens on a fixed port, `127.0.0.1:47110`, because the site has
to know where to send the browser. If you share the computer with someone, they could run a program
that takes that port before your app does, or while your app isn't running, and then their program
gets the sign-in links. It would see the context, the challenge and the action, and it could show
you an Approve page of its own for something you didn't ask for. It can't sign anything, because it
doesn't have the keys, and a signed answer is only ever posted to the site's own return address.
But it could answer a request for an encryption key with a key of its own, and section 12 says how to
notice that.

So on a shared computer, start the app yourself, in your own session, before you use a site that
needs it. A different port, or a socket that only you can reach, would be better. Version 0 doesn't
have that. You can start the app with `--port`, but sites don't look for it there, so that is only for
tests and for a second copy. That one has to have a folder of its own.


## 10. What the protocol does not promise

Keys cost nothing to make, like Bitcoin addresses, and nothing here limits how many someone can
have. So a site shouldn't count keys as people, for example when it counts votes or reviews. How
much it trusts a new account is up to the site.


## 11. The hash-based signature, byte by byte

It only uses SHA-256. Under each key there's a very large number of small keys that are each only
good for a few signatures, and the public key is the top of a tree over all of them. The message
decides which ones a signature uses. With enough signatures the same small keys would get used too
often, so a key must not make more than 2^20 of them, about a million.

`TH(tag, x)` is the tagged hash of BIP340, `SHA256(SHA256(tag) || SHA256(tag) || x)`. `[:16]` is the
first 16 bytes. Every value in the trees is 16 bytes long, and all numbers are written big-endian.

### Sizes

| | |
|---|---|
| public key | 32 bytes: `pk_seed` (16), `root` (16) |
| message | 32 bytes, the hash of the statement (section 2) |
| signature | 9,536 bytes |

| Bytes of the signature | What |
|---|---|
| 0 to 15 | the randomizer `R` |
| 16 to 4,047 | 36 openings, one from each of 36 small trees, 112 bytes each |
| 4,048 to 9,535 | 7 layers, 784 bytes each, the lowest first |

An opening is a secret (16 bytes) and the 6 neighbors on the way up its tree (96 bytes), the lowest
first. A layer is 46 chain values (736 bytes) and the 3 neighbors on the way up that layer's tree
(48 bytes), the lowest first.

### The one hash

Everything in the trees is hashed with the same function:

`T(address, x) = SHA256(pk_seed || "authority/v0/hashsig" || 28 zero bytes || address || x)[:16]`

The part before the address is 64 bytes, one whole block, and the same for all of a key's hashes.
The address says where in the structure the value is, so that a hash from one place can't be used in
another. It is 22 bytes:

| Field | Bytes |
|---|---|
| layer, 0 to 6 | 1 |
| tree within the layer | 8 |
| kind | 1 |
| key pair within the tree, 0 to 7 | 4 |
| chain, or height | 4 |
| step, or index | 4 |

| Kind | Used for |
|---|---|
| 0 | a step of a chain |
| 1 | the 46 ends of the chains together |
| 2 | a node of a layer's tree |
| 3 | a node of a small tree |
| 4 | the 36 tops of the small trees together |
| 5 | making the start of a chain |
| 6 | making a secret of a small tree |

Fields that are not named below are 0.

### What the message selects

`d = TH("authority/v0/hashsig/msg", R || public key || message)`, 32 bytes.

- The first 27 bytes, as 216 bits, are 36 numbers of 6 bits, the first one in the highest bits.
  Number `t` says which of the 64 secrets of small tree `t` is opened.
- The next 3 bytes are one number `v`. `leaf` is its lowest 3 bits, and `tree` the 18 bits above
  those. The 3 highest bits, and the last 2 bytes of `d`, are not used.

### Checking a signature

1. **Refuse** any signature that is not 9,536 bytes long, and any public key that is not 32.
2. **The small trees.** All addresses here have layer 0, `tree`, and key pair `leaf`. For each `t`
   from 0 to 35, with `c` its number from the message, let `i = 64 t + c`. Start with `T(kind 3,
   height 0, index i; secret)`. Then for `h` from 1 to 6, join the value with the next neighbor, the
   value on the left if bit `h - 1` of `i` is 0 and on the right if it is 1, and hash the 32 bytes
   with `T(kind 3, height h, index i >> h)`. This gives the top of tree `t`.
3. **Join the 36 tops** in order and hash them with `T(kind 4)`, at the same layer 0, `tree` and key
   pair `leaf`. The result is the value `m` that the lowest layer signs.
4. **Each layer,** from 0 to 6, with its number, `tree` and `leaf` in the addresses:
   1. Write `m` as 43 digits of 3 bits, the first from the highest bits, after adding one 0 bit at
      the end to make 129.  Add up `7 - digit` over the 43, and write the sum as 3 more digits, the
      highest first.  That makes 46 digits.
   2. For each chain `c` from 0 to 45, start with its value in the signature and, for `s` from its
      digit to 6, hash it with `T(kind 0, key pair leaf, chain c, step s)`.  A digit of 7 needs no
      hash.
   3. Join the 46 ends in order and hash them with `T(kind 1, key pair leaf)`.
   4. Go up the layer's tree. For `h` from 1 to 3, join the value with the next neighbor, on the
      left if bit `h - 1` of `leaf` is 0 and on the right if it is 1, and hash with `T(kind 2, key
      pair 0, height h, index leaf >> h)`.
   5. The result is the new `m`. The new `leaf` is the lowest 3 bits of `tree`, and the new `tree`
      is `tree >> 3`.
5. **Accept** if the last `m` equals `root`.

### Making a key and a signature

The key starts from 32 secret bytes, whose place in the seed's tree is in [DESIGN.md](DESIGN.md).

- `sk_seed = TH("authority/v0/hashsig/sk", secret)[:16]`
- `sk_prf = TH("authority/v0/hashsig/prf", secret)[:16]`
- `pk_seed = TH("authority/v0/hashsig/pkseed", secret)[:16]`
- Secret `i` of the small trees under `tree` and `leaf`, with `i = 64 t + c` as in step 2, from 0 to
  2,303, is `T(kind 6, layer 0, tree, key pair leaf, index i; sk_seed)`.
- Chain `c` of a one-time key starts at `T(kind 5, layer, tree, key pair, chain c; sk_seed)`, and
  its value for a digit is that many steps further on, from step 0.
- `root` is the top of the one tree in layer 6. Its 8 leaves are the one-time keys 0 to 7 there,
  each made as in step 4.3 from the full 7 steps of its chains.

With those, a signature is made by filling in what the check above reads. Once you've chosen `R`
there's nothing left to choose, so another computer with the same key, message and `R` makes the
same 9,536 bytes.

The device and the computer choose `R` together, so that neither can steer it. The computer first
sends a commitment to 32 random bytes of its own. The device answers with `rdev =
TH("authority/v0/hashsig/rdev", sk_prf || commitment || message)[:16]`, the computer then sends its
random bytes, and `R = TH("authority/v0/hashsig/r", rdev || random bytes)[:16]`. A program that
signs by itself can use 16 random bytes. You don't need to know how `R` was made to check a
signature.


## 12. A key for encryption

A signature shows a site who you are, but a site that encrypts your files before it stores them
needs a key as well. Any site can ask the app for one, and so can a program on your computer. Each
gets a key of its own, and you're asked first.

    key_g = TH("authority/v0/encryption-key", k_g)

`k_g` is your everyday key of generation `g` for the name that asks. It never leaves the app, and you
can't work it out from `key_g`. So whoever gets the encryption key can't sign in with it, and it says
nothing about the key that another name gets.

1. The one who asks makes a key pair for this one time, and links to the app with the public key as
   66 hex digits.

   `http://127.0.0.1:47110/authorize?action=key&context=<name>&to=<public key>&return=<address>`

   For a site the name is its context, and the address is exactly
   `https://<context>/authority/v0/return/key`. That's the rule of section 9, so a page can only get
   the key of its own site. A program is called `program:` and then up to 40 small letters, digits
   and hyphens, with a letter or digit at both ends. No site can have a name like that. Its address
   is `http://127.0.0.1:<port>/`, or the same with `localhost`, with a port from 1024.
2. The app asks you. If you say yes, it makes a key pair `e`, `E` of its own and seals the answer.

       shared = SHA256(ser(e * to))
       seal   = TH("authority/v0/key-answer", shared || to || E || name)
       answer = E || ChaCha20-Poly1305(seal, nonce 0, be32(g) || key_g || ...)

   `ser` writes a point in 33 bytes. The nonce can be zero because each `seal` is used once.
3. The browser goes back to the address with `#allodial-key=<answer>` behind it, in hex. A browser
   doesn't send that part to any server, and only the one who asked can open it. The page there takes
   it out of the address right away. A site must never redirect from that address, because the browser
   would take the answer along, and somebody else may have put their own public key in the link.

   If you said no, it's `#allodial-key=denied`. Anybody could send you to the address with that, so the
   one who asked should only stop waiting and let you ask again.

The answer is a row of pairs, a generation in four bytes and its key in 32. The first is the one to
encrypt with. The others are for opening what was encrypted before, and the newest generation comes
first. Keep that order wherever you handle such a list, and never take a key of an earlier
generation for newer than one of a later. Whoever stole an everyday key can make every key of its
generation. If one of those counted as the newest, replacing the everyday key wouldn't shut them
out. If you have several seeds, there are also the keys made from only the first of them, because
that's what your key was before you added the others. And there are the keys this name got from this
computer before. The desktop app writes down each key it gives, because after you replace a seed
nothing else could make the old one. An answer has 300 keys at most, since it has to fit in an
address. If there are more, the ones that were asked for go in first and then the newest.

Several keys can have the same generation. That happens when you add a seed, or when two computers
take the same number before they hear of each other. So the one who asks should store a short hash of
the key beside whatever it encrypts, or try every key of that generation. To see if there's a new
key it has to compare the keys, not the numbers.

After you replace the everyday key, the one who asks has to encrypt everything again with the new
key. If it doesn't get an earlier key that it needs, it asks again with `&earlier=` and up to eight
generations with commas between them. The ones that aren't on your computer come from your device, and
you approve each one there. If you replaced a seed since then, the device gives another key for that
generation, and only a computer that gave the old one before still has it.

The one who asks isn't told when you replace the everyday key. If it keeps its key, it should ask
again now and then, because until it does, it goes on with a key that somebody may have stolen.

**Check the answer before you use it.** The answer doesn't say who made it. Somebody who shares your
computer could take the port of the app first (section 9), and then they see the public key and can
answer with a key of their own. If the one who asked encrypted with that, they could read it. So if
it has a key already, that key has to be somewhere in the new answer. If it has no key but there are
files, one of the keys has to open them. If neither is so, it must not encrypt anything with the
answer before you've said that the key really is yours. The first key of all can't be checked like
this. On a computer you share, start the app yourself before you ask for one.

**What it doesn't stop.** A signature is good for one sign-in, but this key works until you replace
the everyday key, and it always opens what was encrypted with it before. Whoever steals your everyday
key can make it too. If a site's own page is changed to steal the key, it gets it, because the page
is what asks.

A program can't prove its name to the app. Any program on your computer can say that it's another
one, and the app tells you so when it asks. It can't pass for a site that way, but approve it only if
you just started it yourself.

The browser extension doesn't do this. The app has to be open.

## 13. Showing the list of sites

The program `program:allodial-suite` can show your list of sites and send you to the app for one of
them. It never gets a password or anything that makes one. No site can ask for this, and no other
program can.

A program can't prove its name, but this one has to prove that it got the encryption key of that name
(section 12), which you approved then. With `key_g` the newest of those keys, it makes

    ask    = TH("authority/v0/sites-ask", key_g)
    proof  = HMAC-SHA256(ask, everything between the "?" and "&proof=")

and links to the app.

`http://127.0.0.1:47110/authorize?action=sites&context=program:allodial-suite&to=<public key>&return=<address>&list=<lists>&time=<seconds>&random=<32 hex digits>&proof=<64 hex digits>`

`to` and `return` are those of section 12, with a new key pair each time. `time` is the time in
seconds since 1970. `proof` comes last. The page with the link has to use the same host name as the
link, `127.0.0.1` or `localhost`.

`list` has the copies of the list that the program keeps, in base64url without padding and with commas
between them, or nothing. Each has the form in which the device carries the list ([PASSWORDS.md](PASSWORDS.md) section 3),
of up to 44,000 bytes, and together they have up to 60,000 characters. The app merges them into its own list as it
does with the device's.

**When a request counts.** The proof has to be right, the time within two minutes of the app's clock,
and the app must not have answered the request before. It writes down the ones it answered, so setting
the clock back doesn't bring one back. If any of that is wrong, nothing happens in the app, and the
browser shows the same page whatever the reason was. So whoever asks without the proof doesn't learn
if there's a list or if you ever said yes. After you replace the everyday key, or add a seed, the
program has to ask for its new encryption key first.

The app asks you the first time. After that it answers without a question until you replace the
everyday key or take the yes back on the Passwords page, under Backup.

**The answer** comes back like the one in section 12, behind `#allodial-key=`, in base64url without
padding, or as `denied`. It's sealed the same way too, with the tag `authority/v0/sites-answer` in the
place of `authority/v0/key-answer` and this inside.

    00 || be32(length) || the list || JSON

The list is sealed for the app, and the program only keeps it and sends it along the next time. The
JSON is what it can show.

| Field | What it says |
|---|---|
| `entries` | for each entry `id`, `site`, `login`, `kind` (`everyday` or `device`), `changed` in seconds since 1970, `changing` if you're in the middle of changing it, `old` if it was made with a key or a seed that was replaced, and `passkey` |
| `waiting` | how many sites still have to be moved from an old app |
| `unread` | how many of the lists that came along couldn't be read here, because this computer doesn't have the key with that number, or the list is from a newer version of the app. They may be fine, so the program should keep them |
| `damaged` | how many are damaged, or sealed with another key than the one of that number here. That can also be the list of another seed |
| `unpacked` | `too long` if the list would have more than 44,000 bytes. The length in front is zero then. The entries are all there and the app has kept everything, but the copy that the program has isn't the newest any more, and it should say so |
| `gone` | true if the entry it asked for isn't in the list |

**One entry.** With `&do=` in front of the proof the program sends you to the app to do something. `get`, `change`,
`other` (the password doesn't work), `rename` and `remove` take `&entry=<id>`. The app opens the
Passwords page with that entry. It doesn't do anything until you press a button there, and it shows no
password by itself. When you choose to go back, the program gets the list as it is then.

`add` can take `&about=`, with the site and the login that you typed in the program. The browser keeps
addresses in its history, so they're sealed.

    about = nonce || ChaCha20-Poly1305(TH("authority/v0/sites-about", key_g), nonce, {"site": .., "login": ..})

It's in base64url without padding. The nonce is 12 random bytes, and spaces after the JSON fill it up
to steps of 32 bytes. [examples.json](examples.json) has requests and answers under `sites_requests`.

**What it doesn't stop.** Whoever has the encryption key of `program:allodial-suite` can ask for the
list too, and so can a program that you gave that key to because it used the name. It learns where you have
accounts and under which names, but no password. Once you've said yes to the list, it gets it without
a question. If you gave the key to a program you don't trust, replace the everyday key. Whoever has
your everyday key can make all of this, and most of your passwords as well.

The program can ask for the key of a single locked file in the same way. That one comes from the seed
and takes your approval every time ([LOCKS.md](LOCKS.md)).


## 14. Two apps on the phone

On Android there's no browser between the programs. Allodial Drive (`org.avilalabs.allodialsuite`) and
Messages (`org.avilalabs.allodialmessages`) start the action `org.avilalabs.allodialkey.ASK` in the
app `org.avilalabs.allodialkey` and wait for its result. They should name the app and check its
certificate first, because another app could offer the same action.

Android says who called. The app answers if that is one of these two names and the installed app is
signed with exactly the certificates that this app is signed with. If Android doesn't name the caller,
it gets nothing. This is checked again right before the answer goes out.

The request has the number `version`, which is 1, and the text `action`. The answer is the byte string `answer`, and it
starts with the byte 01. If you say no, or if anything is wrong, there's a canceled result with nothing
in it.

After the 01 comes what was asked for. In front of it there are always the marks of the seeds, so that the
app can tell if they've changed, and behind each mark one byte for where that seed comes from.

    n (1 byte) || n times (mark (8 bytes) || origin (1 byte)) || the rest

| `origin` | Meaning |
|---|---|
| 0 | not known, for example because the device's firmware is older or had the seed before it kept track |
| 1 | the seed was on a phone or computer. The app says this if it has no device, or if you typed the words into it before |
| 2 | the words were typed into the device. They may have been on a phone or computer before |
| 3 | the device made the seed |
| 16 more | all its words were typed back into the device later, so there's a paper that is right |

The device gives these for its seeds in `authority_get_keyset`, as the bytes `origins` and `old_origins`, one for
each mark in the same order (DESIGN.md section 6). A value that an app doesn't know counts as "not known". The byte helps against a mistake, such as moving your files
to a seed that was on a computer before. It's no proof, since a hacked phone can put in any value.

**Drive** sends the action `key`, `to`, a new public key of 33 bytes, and in `earlier` the numbers of up to 8 earlier
keys that it needs. It gets the keys of `program:allodial-suite` from section 12, the same ones that a
computer gives to that name. The part after the 01 is sealed for `to`.

    e       = a new secret key, E = its public key
    shared  = SHA-256(compressed point e * to)
    key     = TH("authority/v0/key-answer-1", shared || to || E || "program:allodial-suite")
    answer  = 01 || E || ChaCha20-Poly1305(key, nonce of zeros, n || marks and origins || pairs)

The pairs are those of section 12, a number of 4 bytes and a key of 32 bytes each. The first one is the
key to encrypt with. The tag isn't the one of section 12, so neither answer can be taken for the other.
If an earlier key isn't on the phone, the app gets it from the device, or from the words of the seed if
there's no device.

examples.json has two of these answers under `phone_answers`.

For the key of one locked file ([LOCKS.md](LOCKS.md)) Drive sends the action `lock`, `to`, `id` (16
bytes), the text `label`, and if needed the number `seeds` and `old` as true. The answer is 01 and then
the same as on a computer. It takes the device on the cable.

**Messages** sends the action `device` and `request`, a CBOR map with `method` and `params`. It needs a
device on the cable, and the device asks you each time as usual. The app takes the request apart and
makes a new one for the device from the parts it understood. It refuses what it can't read, and every
request, parameter and wallet that isn't in this table.

| `method` | `params` | Result, in CBOR after the marks and origins |
|---|---|---|
| `authority_get_watchonly` | `wallet` 67726584, and `slot` if there are several seeds | `chain_code`, `pubkey` |
| `authority_get_everyday` | `wallet` 67726584 or 83696576, `generation` | `branches`, a list with the chain code and private key of each seed |
| `authority_sign` | `wallet` 67726584, `context`, `message`, `entropies`, and `signers` and `old` if there are several seeds | `signatures` |
| `authority_replace` | `wallet` 67726584, `context`, `generation`, `entropies`, and `signers` and `old` if there are several seeds | `everyday_pubkey`, `signatures` |

Wallet 67726584 has the conversations and 83696576 the key that opens old messages. Nobody else has a
public key from the second one, so nothing is ever signed with it. Your accounts at sites are in wallet
0, and no app can reach that one this way.

The last two are signatures of your owner key, for one contact. The `context` has to be
`chat/<name>/<random>`, or `chat/<random>` if the name has no letters or digits that fit. The name has
up to 30 small letters and digits, with single hyphens inside it, and the random part has 8 signs out of
`abcdefghjkmnpqrstuvwxyz023456789`. The only text that can be signed is this one, with up to 200 signs
of plain ASCII between the quotes and a code of 12 signs.

    Prove that it is you. About: "the new account number". Code 5AAQ-E3WQ-9RLB

The app shows you the contact, what it's about and the code, or that the contact's phone will trust this
phone from then on, with the number of the new key. The device then shows the same.

A signature is an exchange (DESIGN.md section 8), and only the app has the cable, so it does the steps in
between. Messages sends `entropies`, a new random number of 32 bytes for each seed that signs, and may
name those seeds in `signers` and `old`. The app sends the device the commitments to these numbers, waits
for the device's own, and only then sends the numbers. The result has the owner's public key (32 bytes),
the device's commitment (33 bytes) and the signature (64 bytes) for each number, in the same order.

The app checks each signature before it gives it to Messages. It has to be over what you were shown, and
your random number has to be in it. The app can't know if the public key is the right one for that
contact, because the device only says that it is. So Messages has to compare it with the one it
works out from the watch-only key, and should check the signature once more.

The app takes a random number for one request only, and remembers that after a restart. The same request
may come again with the same number, and that's how Messages has to ask if the cable came out halfway.
With new numbers each time, dishonest software on the device could break off until it likes the result,
and hide something in that. So Messages should keep the numbers until it has the answer. The number of a
new everyday key has to be higher than the last one signed for that contact on this phone.

The device also makes a hash-based signature each time, but the app doesn't fetch it. Messages doesn't
use it, and dishonest software could hide something in a part that nobody checks. If Messages needs it
one day, the app has to check it as well.
