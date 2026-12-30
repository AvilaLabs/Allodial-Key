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
   many of the account's seeds as its threshold (section 2). A sign-in needs both signatures of the
   everyday key in the same way. One of the two is never enough, whatever the record looks like
   (section 6).
3. **Every owner action is a statement that a person can read.** The device shows the exact text
   before it signs, and the recognizer writes the same text itself and checks the signature against
   it. A person can't tell one key from another by looking, so if a statement names a key (sign-up,
   a swap, a move), the device makes it from keys it derives itself. Otherwise malware on the
   holder's computer could put its own key in. For the same reason, the device won't sign free text
   that begins like one of these statements (section 2). The one exception is the replacement, which
   isn't text. The device shows its fields instead (DESIGN.md section 7).
4. **Nothing can be used twice.** Sign-up and sign-in answer a fresh challenge, and everything else
   carries a number that has to grow. If an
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
- **Everyday key:** two public keys of 32 bytes, one on the curve and one for hash-based signatures,
  both made from the everyday branches of the account's seeds (DESIGN.md section 3). In this document
  "the everyday key" is always both. The statements, the bodies and the record name them one after the
  other, as `everyday` and `everyday_hash`.
- **Challenge:** 16 random bytes from the recognizer, single use, valid for five minutes. It has to
  stay single use when the recognizer's clock is set back.
- **Statement:** a message by the message rules (printable ASCII, 1 to 512 characters, no space at
  either end, no two together), signed as `TH("authority/v0/message", len(context) || context ||
  statement)`.
- **Statements the protocol defines** begin with `sign up `, `sign in `, `contact `, `other ways in `,
  `swap ` or `move `. `chain ` is kept for the protocol too, though nothing uses it now. The device signs a
  statement only through its own request for it (sections 3 and 5), and refuses any other message
  that begins with one of these (or is exactly one of these words).
- **Proof by the everyday key:** whoever brings a new everyday key to a recognizer has to have it. In
  a sign-up, a replacement and a move, the owner keys sign a hash `h`, which is that of the statement
  or of the replacement. The new everyday key then signs, with both of its halves,

  `TH("authority/v0/everyday-proof", account || h)`

  where `account` is the 32 bytes of the account's name, which at sign-up is the key set.
- Hex is lowercase. Numbers are decimal, without leading zeros.


## 3. Sign-up

1. The recognizer sends its context and a challenge.
2. The holder's computer gives the device the context, the generation and the challenge
   (`authority_signup`). The device derives, for that context, the owner key pair from each seed it
   holds, and the everyday key for that generation, and composes the statement

   `sign up keys <key set> everyday <curve key> hash <hash-based key> generation <g> challenge
   <challenge>`

   It shows "Create an account at <context>", the wallet if not the first, the threshold and number
   of seeds ("2 of 3"), "Everyday key generation #g" and the challenge. After the holder approves,
   it signs the statement with the owner keys of as many slots as the threshold, and returns the key
   pairs, the everyday key and the signatures.

   The computer rebuilds the key set and the statement from the keys the device reports. It checks
   that this is what the device signed, and that the everyday key is the one it holds. Then it adds
   the proof by the everyday key (section 2). The device has nothing to do with that one.
3. The recognizer checks the challenge, that the generation is below 1024, that there are 1 to 15
   key pairs and a threshold from 1 to their number, that every curve key, that of the everyday key
   too, is the x of a point on the curve, that no two slots have the same curve key or the same
   hash-based key, that no account exists for this key set, the signatures and the proof. It stores
   the key pairs, the everyday key and its generation, under the key set as the account.

The key set names every hash-based key so that the curve signatures cover them, and the statement
names the one of the everyday key. If they didn't, someone relaying the sign-up could keep the curve
signatures and attach hash keys of their own, and once the curve is broken the account would be
theirs.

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

An app that still sends only half of an everyday key, or no proof, is told that it needs an update.


## 4. Sign-in

1. The recognizer sends a challenge.
2. The holder's computer signs, with both halves of the everyday key, the statement

   `sign in challenge <challenge>`

   and sends it with the account.
3. The recognizer checks the challenge, and both signatures against the two keys it stored. If one is
   missing or wrong, the sign-in is refused.

The device isn't needed for this.


## 5. Managing the account

Everything here except finding the account is an owner action. Each one needs the device and is
signed by as many slots as the account requires (section 2). The computer says which slots sign, and
the device has the seeds for them.

### Replace the everyday key

The holder does this when a computer or phone is lost. The device signs the replacement (DESIGN.md
section 6) for generation `g` and both halves of the new everyday key.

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

### Allow no other way in

    other ways in none sequence <n>
    other ways in allowed sequence <n>

The first tells the site that only your keys open this account from now on. The second takes that
back. They have a counter of their own, and one is accepted only if `n` is greater than the stored
one and at most 1024 more. An account that never had this statement allows other ways, and so does
every new one. A replacement, a swap and a move leave the setting as it is.

The device composes it (`authority_ways`). For the first one it shows "Allow no other way in at
<context>" and "If you lose your seed words, this account is gone. The site can't give it back.", and
for the second "Allow other ways in again at <context>". Both show "Sequence #n". The everyday key
can't sign either of them.

From the moment it accepts `none`, a site

- takes no password, no code by email or phone, no passkey and no sign-in through another company
  for this account,
- ends every session that was begun in one of those ways,
- resets nothing, also if somebody asks its support or shows papers,
- still sends notices to the contact address, but never a link that lets anybody in.

It sends a notice at each change of this setting, `none` as well as `allowed`.

**Nobody can force a site to keep to that.** It runs its own computers and can let in whomever it
likes. What you have is a statement you signed and the site accepted, and nothing more.

A site that does this gives a number `ways` in `info`. It's how many days an added key is on trial
(section 9), and it's at least 30. If there's no such number, or a smaller one, the app says that
this site doesn't offer it and asks the device for nothing.

Before you turn it on, the app has you show that you have your words. With a device you type them on
it, under "Check paper", and with a seed on the computer you type them into the app. The app
remembers that for the rest of the day, for that seed only and only in memory, so it's gone when you
close the app.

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
everyday key there too. The app and the command line do that right
after each swap. Until it's done, the account has an everyday key that your seeds don't make any
more, and a new computer can't be certain that the account is yours (see below). While a seed is
lost, no new everyday generation can be made until it is replaced.

The new seed doesn't sign the swap. So anyone can swap your public keys into an account of their own.
It costs you nothing at your account, but it shows up when you look for yours.

An account could be given to someone else with a swap for each seed, but the statement would then
name a key that another person's device derived, and rule 3 doesn't allow that. The devices would
have to be registered with each other first (DESIGN.md section 6).

### Move to other keys

`move keys <old key set> to <key set> everyday <curve key> hash <hash-based key> generation <g>
sequence <n>`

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
and the old everyday key stop working at once, the sessions end, and the account keeps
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

**A site that isn't in your list.** If this computer doesn't know an account at a site, it signs in
there with the newest everyday key. The site may still have an earlier one, for example because you
signed up on another computer and then replaced your key on this one. It then refuses the sign-in,
and the app never hears of it, since that answer goes to the browser. Meanwhile whoever stole the
old key can go on using it there.

So if you've replaced a key before and the site isn't in the list, the app adds to its question:
"This site isn't in your list. It may still have your old key." Beside it there's a button, "Look".
The app sends nothing by itself. You can also just sign in.

If you press the button, the app sends `find` with your owner key for that site, and once more with
the one from before if a seed was replaced. The site learns an owner key that was made for its name
only, which it has already if you have an account there.

| The answer | What the app does |
|---|---|
| An account that is certainly yours, with an earlier everyday key | Offers to replace it, with the newest number that the app has. You approve it on the device |
| One that is certainly yours, with the newest key | Puts it in the list |
| One that may be somebody else's | Says so and changes nothing |
| None | Says that this site doesn't know your key |
| A number higher than any this computer knows | Says so and offers nothing |
| No answer within five seconds, or something else | Says that the site didn't answer. It doesn't go on as if there were no account |

A site can lie in all of this. The most it gets is a replacement for its own name, with the key it
would have been given anyway. The number never comes from the site.

**The site sees where you are.** The app asks the site itself and not through your browser, so the
site sees the address of this computer beside your owner key. That matters if your browser goes
through Tor or a VPN of its own. The app can't tell which browser a link came from, so it says this
next to the button. The same is true for every replacement, swap and move that the app sends by
itself (section 9). If you've set the app to go through Tor, all of these go through it, and if Tor
isn't running, nothing is sent. Without that setting the app never asks for a name that ends in
`.onion`. It would have to ask an ordinary name server for it, and then others would learn which
hidden service you use.

The phone app has no permission to use the internet, so it can't look and has no such button. Use the
desktop app for that.

### Limits

The device itself signs no generation above 1023 and no sequence above 2^20. A recognizer also takes
no generation above 1023, at sign-up, in a replacement or in a move. Since the generation always grows,
the list of earlier everyday keys in a record can't get longer than that.

The app goes up by one each time, so you'd have to replace the everyday key about a thousand times to
get there. Only the owner keys can sign a replacement, so somebody who stole the everyday key can't
push the number up. A program that has taken over your computer can ask for a high one, but the
device shows the number, and a recognizer takes at most 64 more at a time. So look at it before you
approve. At an account that has reached 1023 you can still sign in, set the contact address and swap a
seed, but the everyday key can't be replaced any more, and the account can't be moved. If that key is
stolen, ask the site to close the account and make a new one with another seed.


## 6. If the curve is broken

A quantum computer that's large enough could work out a private key from a public one on the curve.
Then a curve signature would no longer show anything. That's why every key here has a second half that
only depends on SHA-256, and why both have to sign each time, from the first day.

So when that day comes, there's nothing to switch over. Whoever can forge the curve signature still
lacks the hash-based one, at your sign-ins as well as at your owner actions, and your accounts stay
yours without you doing anything. It also works the other way round. If somebody found a mistake in
the hash-based signatures, they'd still need the one on the curve.

That only holds if a recognizer never takes one half alone. It mustn't treat a missing signature as
one it doesn't have to check, and it mustn't take in a record that has only the curve key. The
reference refuses to start with a file that has accounts like that, says so, and leaves the file as it
is.

Both signatures have to be over the same hash, and both have to fit the keys in the same record. Two
halves that come from different sign-ins or different accounts are worth nothing together.

You can sign in as often as you like. The hash-based signature that's used here doesn't count what
it has signed, so the same key can be on your computer and on your phone, and restoring an old backup
does no harm. Section 11 has it byte by byte, and DESIGN.md section 8 says why this one was chosen.

It costs some room. A sign-in is about 34 kB in hex, where the curve signature alone would be 128
characters.


## 7. What the recognizer stores

Per account:

| Field | Public? |
|---|---|
| account (the first key set) | yes |
| per slot: owner key, hash-based owner key | yes: public keys, some of them maybe somebody else's (section 5) |
| swap sequence | yes |
| everyday key (both halves), generation, everyday keys before it | yes |
| contact address, sequence | the address is the holder's choice to share |
| other ways in: `none` or `allowed`, sequence | yes |
| when the key was added, if the account had another way in before | yes |
| the sign-up statement and its signatures | yes: proves the record as it was at sign-up (section 3) |

The sign-up statement's signatures take about 34 kB for each seed that signed, written as text. If
anyone can sign up at your site, limit how many accounts can be made in a day.

Someone who steals all of it still can't sign anything or log in anywhere.


## 8. Transport

Version 0 runs over HTTP with JSON bodies, hex for bytes, under `/authority/v0/`:

| Request | Body | Reply |
|---|---|---|
| `GET info` | | `{context, challenge, ways}`, `ways` only if the site offers it (section 5) |
| `POST signup` | `{keys, threshold, everyday, everyday_hash, generation, challenge, sigs, everyday_sig, everyday_hash_sig}` | `{ok, account}` |
| `POST signin` | `{everyday, challenge, sig, hash_sig}` or `{account, challenge, sig, hash_sig}` | `{ok, account, generation}` |
| `POST replace` | `{account, generation, everyday, everyday_hash, sigs, everyday_sig, everyday_hash_sig}` | `{ok}` |
| `POST contact` | `{account, address, sequence, sigs}` | `{ok}` |
| `POST ways` | `{account, ways, sequence, sigs}` | `{ok}` |
| `POST swap` | `{account, slot, curve, hash, sequence, sigs}` | `{ok}` |
| `POST move` | `{account, keys, threshold, everyday, everyday_hash, generation, sequence, sigs, new_sigs, everyday_sig, everyday_hash_sig}` | `{ok}` |
| `POST find` | `{curve}` | `{ok, accounts}` |

`keys` is a list of 1 to 15 `{curve, hash}`, in slot order. `sigs` is a list of `{slot, sig,
hash_sig}`, one per signing slot, slots counted from 1. A `sig` has 64 bytes and a `hash_sig` 17,088.
`everyday_sig` and `everyday_hash_sig` are the proof by the everyday key in the same request
(section 2). Sign-in names the account by the curve half of its everyday key, or by its id if the
holder's program knows that. You need every owner key to work out the id, so a computer or a phone
that wasn't there when the account was made would need the device for it. For this to work, no two
accounts at a recognizer may hold the same everyday key. A `signup`, `replace` or `move` that brings
a key some account has, or had before, is refused. If replaced keys were free to take, somebody who
stole one could open an account with it, and a phone that hadn't heard of the change would sign in
there. It also means that the same seeds make one account at a site, not one for each threshold.
Other carriers (the passkey standard with secp256k1, for instance) can carry the same statements
later.

`ways` in the body is the text `none` or `allowed`. `find` gives `ways` and `ways_sequence` for each
account, and `ways_from`, the time in seconds since 1970 from which `none` is accepted, as long as
that time hasn't come. The app shows it as a date.

**What a body may be.** It's one JSON value as in RFC 8259, in UTF-8, and at most 1,200 KiB. That's
room for a move with 15 seeds on both sides that all have to sign. A recognizer refuses it if a
field is in an object twice, also when one of them is written with escapes. Python and JavaScript
would take the last one and other programs the first, so two of them could read the same request
differently. It also refuses `NaN` and the like, a byte order mark, half of a surrogate pair, more
than 16 levels, more than 1,000 values or more than 64 fields in an object. Every number in the
protocol is a whole one from 0 up, written with digits only. So `-0`, `1.0` and `1e3` aren't numbers
here, and a field that needs one refuses them. Fields that the protocol doesn't know are ignored.

**The order.** In a sign-up and a sign-in the challenge is checked before anything else, and that
uses it up, whatever is wrong with the rest. Then come the other fields, the account and the
signatures. So nobody gets as far as a look into the database, or at a hash-based signature, without
a fresh challenge. If a sign-in is refused, the app has to ask for a new one.

If you refuse a body before you've read it, take in what still comes and throw it away, for a second or
two and up to a few megabytes. If you just close the connection, whoever is still sending sees it break
off and may never get to read the reason.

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

**Adding the key to an account that's there already.** You have an account with a password, say, and
want to use your key for it.

1. You're signed in and choose to add your key. The site asks for the old proof again right then,
   the password and the second step if there is one. If it signs people in with codes by email, it
   sends a new one. Being signed in isn't enough.
2. It makes the challenge for a `signup`, good for five minutes, and ties it to the cookie of this
   browser, to this account and to that proof.
3. The app signs up as in section 3. Nothing is different for it or for the device.
4. The site checks everything as at a sign-up. It stores the keys with the account that's there, and
   only if that account has none yet. From then on only the owner keys change them.

Somebody who took over your session but doesn't have your password can't do step 1. Somebody who has
your password can, just as they could change the password today. So the key is on trial for 30 days.
A site can make that longer but not shorter.

- The site sends a notice at once, to the address the account had before. During the trial it goes
  on sending notices there, also if the new key sets another contact address.
- Whoever gives the old proof can take the key off again. The site ends the sessions that were begun
  with it and sends a notice.
- The site refuses `other ways in none` until the trial is over. Otherwise a thief who has your
  password could shut you out for good within a minute.

After the trial the old proof can't take the key off any more. So if a thief adds a key and nobody
reads the notices for 30 days, they can keep the account.

This also means that anyone who knows your password can take your own key off during that time. **If
somebody may know your password, change it before you add the key.** The app says so on that page,
and shows the date from which you can allow no other way in.

An account that began with the key has no trial. It can have `none` on the first day.

**With the extension.** The browser extension of [PASSWORDS.md](PASSWORDS.md) section 6 does the
same without the local port, and without the app being open. After a click on its button it reads
the link in the page, asks in its own window, and gives the link to its helper together with the
address that the browser has for the page. The helper signs only if the context and the return
address are those of that address, exactly. The extension then posts the answer from that page. So a
page can only ask for its own site, and no other program can take the place of the app. You still
approve everything on the device except an everyday sign-in.

The site has to show the link on a page. If it redirects to it straight away, there's nothing for
the extension to read.

**On a phone.** The Android app of [PHONE.md](PHONE.md) can sign in and make accounts. Contact changes
take a computer. Beside the first link the page has a second, `allodialkey://authorize`, with the same
query. The app checks it by the rules above, asks, and opens the return address in a browser with the
answer behind it, as `#body=` and the JSON, percent-encoded.

A browser sends the part behind `#` to no server. So no server on the way can cut it off for being too
long or write it into a log. The site answers a `GET` of the return address with a small page. The
script on that page takes the answer out of the address before it does anything else, and then posts
it to the same address as the form of step 3. From there on it's the same as with a computer.

That page handles a signed answer, so keep it as plain as you can.

- The script is in a file of its own, and nothing comes from another site. The reference sends
  `Content-Security-Policy: default-src 'none'; script-src 'self'; form-action 'self'; frame-ancestors
  'none'; base-uri 'none'`.
- It has `Referrer-Policy: same-origin`. With `no-referrer` the browser would name `null` as the origin
  of the form, and you couldn't check anymore that it came from your own page.
- If scripts are turned off, a sentence says that the page needs them.

**The browser's history keeps the answer.** Chrome writes down the whole address before the script
gets to run, and no page can take that back. So somebody who can look through the history finds the
answer there. They can't do anything with it as long as the site keeps to three things. A challenge is
good once, it's good for five minutes, and it's only good in the browser session that asked for it, by
the cookie of step 1. That also has to be true for an answer that never reached the site. What the
history still tells is your public everyday key at that site. Somebody could recognize you there by
it, but they can't sign in with it.

A malicious app on the phone could open that link itself, with a challenge it got from the site. If
it received the signed answer, it would be in the holder's account, and Android has no reliable way
of telling us who opened a link. So the answer only goes to a browser, and the browser's name is on
the button you press. If an app pretends to be a browser, it's in the list under the name it gives
itself, with the name of its package below.

This doesn't work from a private tab, because the answer opens in an ordinary one, and that isn't
the one the site gave the challenge to.

**Large answers.** Each pair of signatures is about 34 kB of the body, one for each seed that signs and
one for the everyday key. So a site has to take a form of 64 KiB for `signin`, and one of 640 KiB for
`signup` and `contact`, or people whose sets need several signatures can't use them. Anyone can send
you one, so put a limit on how much waits for its browser in step 4, all of them together. The
reference stops at 64 MiB and drops the largest first. The phone's app opens no address that is longer
than 200,000 characters. That's enough for four seeds that sign, and if it ever isn't, the app says so
and you do it on a computer.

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


## 11. The hash-based signature

It's SLH-DSA-SHA2-128f from [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), in the pure form with
an empty context. It only uses SHA-256. If you have a library for SLH-DSA, you can check one without
any settings. OpenSSL can from version 3.5 on.

| | |
|---|---|
| object identifier | 2.16.840.1.101.3.4.3.21, `id-slh-dsa-sha2-128f` |
| public key | 32 bytes, as in the standard: `PK.seed` (16), `PK.root` (16) |
| message | the 32-byte hash of the statement (section 2) |
| signature | 17,088 bytes, as in the standard |

A library puts two zero bytes in front of the message by itself. They say that it's the pure form
and that the context is empty. If yours only has the standard's internal functions, you add them, so
what it checks is `00 00` and then the 32 bytes. The message is a tagged hash already, which names
this project and the site. That's why there is no context here as well.

**Refuse** any signature that isn't 17,088 bytes long, and any public key that isn't 32. A signature
with any context isn't one of these, and neither is one in the pre-hash form.

### Making a key and a signature

`TH(tag, x)` is the tagged hash of BIP340, `SHA256(SHA256(tag) || SHA256(tag) || x)`. `[:16]` is the
first 16 bytes. The key starts from 32 secret bytes, whose place in the seed's tree is in
[DESIGN.md](DESIGN.md). They give the three values that the standard makes a key from:

- `SK.seed = TH("authority/v0/slh-dsa/sk-seed", secret)[:16]`
- `SK.prf = TH("authority/v0/slh-dsa/sk-prf", secret)[:16]`
- `PK.seed = TH("authority/v0/slh-dsa/pk-seed", secret)[:16]`

From there on it's the standard's `slh_keygen_internal` and `slh_sign_internal`. The one other thing
to know is the randomizer `R`, the first 16 bytes of the signature.

**A program that signs by itself** makes `R` as the standard says, with 16 fresh random bytes as
`opt_rand`.

**The device and the computer** choose `R` together, so that neither can steer it. The computer
first sends a commitment to 32 random bytes of its own. The device answers with

    rdev = TH("authority/v0/slh-dsa/device-part", SK.prf || commitment || message)[:16]

Then the computer sends its random bytes, and

    R = TH("authority/v0/slh-dsa/randomizer", rdev || random bytes)[:16]

`message` is the 32 bytes without the two zero bytes. Once `R` is chosen there's nothing left to
choose, so another computer with the same key, message and `R` makes the same 17,088 bytes. You
don't need to know how `R` was made to check a signature.

**If you write a program that signs**, make each signature twice, check it, and send nothing unless
both are the same. If a bit flips while one is made, the signature may still pass the check and give
away part of a key that signs again later. [DESIGN.md](DESIGN.md) section 8 has the details.

There is an example of a key and a signature in [examples.json](examples.json). Its `randomizer` is
the 16 bytes of `opt_rand`, all zero there so that the signature repeats.


## 12. A key for encryption

A signature shows a site who you are, but a site that encrypts your files before it stores them
needs a key as well. Any site can ask the app for one, and so can a program on your computer. Each
gets a key of its own, and you're asked first.

    key_g = TH("authority/v0/encryption-key-2", secret_g)

`secret_g` is your everyday secret of generation `g` for the name that asks
([DESIGN.md](DESIGN.md) section 3). It never leaves the app, and you can't work it out from `key_g`.
So whoever gets the encryption key can't sign in with it, and it says nothing about the key that
another name gets. Somebody who breaks the curve can't make it either. But they could open the
answer below if they have a copy, because that is sealed on the curve.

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
   it out of the address right away, but the browser may still keep it in its history
   ([DESIGN.md](DESIGN.md) section 8). A site must never redirect from that address, because the browser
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
request, parameter and wallet that isn't in this table. Drive can send the same action for payments and the
files you share. It gets the rows that say so.

| `method` | `params` | Result, in CBOR after the marks and origins |
|---|---|---|
| `authority_get_watchonly`, for both apps | `wallet` 67726584, 806589 or 70737669, and `slot` if there are several seeds | `chain_code`, `pubkey`, `hash_owner` (section 15) |
| `authority_replace_many`, for both apps | below | below |
| `authority_get_everyday`, for Drive | `wallet` 806589 or 70737669, `generation` | `branches`, a list with the chain code and private key of each seed |
| `authority_get_everyday` | `wallet` 67726584 or 83696576, `generation` | `branches`, a list with the chain code and private key of each seed |
| `authority_sign` | `wallet` 67726584, `context`, `message`, `entropies`, and `signers` and `old` if there are several seeds | `signatures` |
| `authority_replace` | `wallet` 67726584, `context`, `generation`, `entropies`, and `signers` and `old` if there are several seeds | `everyday_pubkey`, `everyday_hash`, `signatures` |

Wallet 67726584 has the conversations and 83696576 the key that opens old messages. Nobody else has a
public key from the second one, so nothing is ever signed with it. 806589 is for payments and 70737669 for
shared files. An app gets the everyday keys of its own wallets only. Your accounts at sites are in wallet
0, and no app can reach that one this way.

`authority_sign` and `authority_replace` give signatures of your owner key, for one contact. The `context` has to be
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

With these two requests the device also makes a hash-based signature each time, but the app doesn't
fetch it. Messages doesn't use it, and dishonest software could hide something in a part that nobody
checks.

`authority_replace_many` tells many contacts of new keys with one approval, for all three wallets at
once (section 15). Its `params` are

    names     [[name, wallets], ..] as in section 15.  Each name is <name>/<random> or <random>, as above
    wallets   [{wallet, generation, keys, last}, ..].  keys: [chain_code, pubkey, hash_owner] of each seed that signs,
              in the order of signers.  last can be left out
    random    32 bytes
    signers   the seeds that sign, also if there's only one
    old       as in the others, if there are any

and the result has

    keys      the new everyday key (64 bytes) of each row
    tops      for each wallet and signer [the device's part (16 bytes), hash-based signature]
    rows      for each row and signer [the device's commitment (33 bytes), curve signature]

For a move the request has `move`, which is true, `threshold` for the new seeds, and `had`, a list with what
each row's contact has, `[threshold, [[curve owner key, owner_hash], ..]]`. There's a `sequence` for each
wallet, `keys` has all seeds of the device and then those of `old_slots`, and there are no `signers`. If
there aren't enough of the old seeds on the device, the app asks you for their words. It looks if the
contacts have that seed, signs with it, and forgets it when the page closes. The result then also has

    typed_tops  for each wallet and typed seed [chain_code, pubkey, hash_owner, hash-based signature]
    typed_rows  for each row and typed seed the curve signature

The rows are in the order of section 15. The app checks every signature here, the hash-based ones too,
against the `keys` that came with the request. The app that asked puts the rows for the contacts
together and checks them once more. It hands the ones for the other wallets to the app they belong to,
which compares the everyday keys in them with its own.

All random numbers come from the one in `random`, so the request stays small, and the app that asked can
work them out to check that they're in the signatures. The number for signature `i` is

    TH("authority/v0/many-random", random || i (4 bytes))

With `k` signers, the hash-based signature of signer `s` has the number `s`, in each wallet, and the
curve signature of signer `s` for row `r` has `(r + 1) * k + s`. Rows, signers and wallets all count
from 0. The same rule as above holds for `random`, so the same request can come again if the cable came
out. You get everything or nothing. A request whose answer would be longer than 500,000 bytes is
refused, because Android doesn't pass on much more. Then the app has to ask for one wallet at a time or
for fewer people.


## 15. Telling your contacts of new keys

A site has one account for you, and `replace` and `move` change it (section 5). In the apps for people
it's the other way round. Every contact keeps what they have of you, and when you replace a lost key you
have to tell all of them. This section says what a contact keeps and what you send them. The reference
is `authority/contacts.py`, with examples in [examples.json](examples.json) under `contacts` and `contacts_moved`.

There are three wallets with contacts, and each has names of its own. The name of a contact is made
by the app and has something random in it.

| App | Wallet | Names begin with |
|---|---|---|
| Messages | 67726584 | `chat/` |
| Pay | 806589 | `pay/` |
| Drive, for files you share | 70737669 | `file/` |

**What a contact keeps.** On the first day they get, for each of your seeds, the curve owner key for
their name, and a hash that hides a hash-based key. They also get how many of the seeds have to sign.

    hash_owner = public half of the hash-based key at m/75698983'/wallet'/7'
    blind      = TH("authority/v0/owner-hash-blind", chain code of the watch-only key || name)
    owner_hash = TH("authority/v0/owner-hash", blind || hash_owner)

There's one hash-based key for the whole wallet, because an app can't make a new one for each contact
without the device. The blind is there so that two contacts who compare what they have can't tell from
it that they know the same person. They can once you've sent both of them a row, because that has
`hash_owner` in it.

**A new everyday key.** A contact gets one row, with a curve signature for them alone and a hash-based
one that's the same for all contacts. That one is over the top of a tree that has every contact's change
in it, so the device makes one of these for each seed and not one for each contact.

    change = the hash that `replace` signs for this name (section 5)
    leaf   = TH("authority/v0/rows-leaf", change)
    node   = TH("authority/v0/rows-node", smaller child || larger child)
    signed = TH("authority/v0/rows", wallet (4 bytes) || top of the tree)

    row 2  2 || generation || new everyday key (64) || height (1) || way up (32 each)
             || seeds (1) || for each: hash_owner (32) || blind (32) || curve signature (64)
             || hash-based signature (17,088)

A generation takes one byte below 128 and otherwise two, the lower 7 bits first with the highest bit
set. A tree has up to 256 leaves. A leaf that's left over on its level goes up as it is.

The one who reads a row takes the wallet, the name, the owners and their number from what they kept, and
never from the row. The generation has to be higher than the last one, or the change has to win by the
rule for equal numbers below. Each seed's `owner_hash` has to
be in the list, and that entry says which curve key must have signed. The seeds can stand in any order,
none of them twice. There have to be enough of them, both signatures of each have to be right, and
nothing may stand behind the last. One wrong signature makes the whole row worthless, however many good
ones there are.

**Other seeds.** If you move to other seeds, the old ones and the new ones sign the sentence that `move`
has for a site (section 5), over `message_hash` with the name of the contact. In place of the two key
sets it has the hash of the list the contact has and the one of the new list.

    list   = TH("authority/v0/owner-list", threshold (1) || n (1) || n times: curve owner key || owner_hash)

    row 3  3 || sequence || generation || new everyday key (64) || threshold || n || n times (64)
             || for the old seeds and then for the new ones: height || way up || seeds
             || for each what a row 2 has

The hash of that message takes the place of `change` in the tree. At least as many of the old seeds sign
as the old list asks for, and all of the new ones do. The sequence has to be higher than the last one
this contact took. The generation doesn't, or somebody with your old words could set it to 1,023 and you
could never move. If one of the old seeds stays, take a generation above every one it has signed. A
replacement doesn't name the list, so an old one would count again if all of its seeds are still there
and its number is higher. A tree of changes can hold both kinds, since nobody can read one as the other.

**A move can't be proved to be yours.** Somebody who has your old words can make one too, to seeds of
their own, and nothing in a signature says which of the two is you. So an app must never take a row 3
without a word. It has to say that you have new keys, that somebody with your old words could have done
it, and that it's better to ask you some other way first. Until the person agrees, it keeps the old
list and sends nothing to the new key. If you still have your words and only lost a phone, replace the
everyday key and don't move.

After that yes the old list is gone, and another move away from it can't be read any more. So somebody
with several phones is asked on one of them, and the app carries the answer to the others. If each phone
asked by itself, two different answers could leave them with different keys for you.

**Two changes with the same number.** The higher number counts. If the numbers are equal, the one whose
`change` is the smaller hash counts, and that's also so against a key the contact has taken already. So
all phones of a contact come to the same key, whichever row arrives first. For a move this is about the
ones that wait for an answer. Only somebody with enough of your seeds can make use of it, and they could
take a higher number as well.

An app never signs a second change with a number it has used. If you start again from your words and it
doesn't know the number, it asks your contacts for the last curve signature of yours that they keep, with
the generation and the key it was for. It checks each one with your own owner key for that name, so
nobody can make up a number, and goes one above the highest. That signature is also the `last` that the
device wants to see. Somebody who doesn't answer may have seen a higher one. So afterwards the app
compares the key that each contact has with the new one, and if one of them has another key, it goes one
number up and tells everybody again.

**A row with many signers.** Each signer takes 17,216 bytes, and a record of these apps holds 40 KB. So
a row with more than two signers is sent as several rows 2 or 3 for the same change, each with some of
the signers. Every one of them can be read by itself, they can come in any order, and one can come again.
For a move each has one of the old signers and one of the new, and an old signer stands in more than one
of them if there are more new ones. Two signers always fit, with 15 seeds and 256 names too (35,980
bytes).

Whoever reads such a row checks it like any other. Nothing in it may be wrong, and at least one of its
signers has to be a seed in the list they have. Otherwise nothing of it is noted. If the signers aren't
enough yet, they note this and throw the row away:

- For each seed in the list and each of the two kinds of row, the number and the `change` of the one that
  counts among those this seed has signed, by the rule for equal numbers.
- For a move, which of the new seeds have signed a `change` that is noted for one of the old ones.

What was noted counts together with the signers of the next row for the same `change`. The row that makes
it enough has the whole change in it, so no signature and no key has to be kept. With 15 seeds the
notes take a little over 1 KB, whatever somebody sends. The same change may come under different tops, if
you asked twice with other contacts beside this one. It's still the same change.

Once a contact has something new of yours, notes that can't win against it go. After a move all notes of
moves go too, and those of seeds that aren't in the new list.

**What somebody can do who isn't you.** Whoever has only your everyday key can send rows in your name,
but they can only repeat what your seeds signed. Whoever has one of your three seeds can sign a row with
the highest number. That takes the note of this seed and no other. If your change needs that seed too,
it counts as soon as this row comes after the others, so send your rows again until the contact has the
new key. One stolen seed can't stop it for good. Two phones of a contact can be apart until then.

**What it costs to read a row.** A hash-based signature takes about 6,200 hashes to check, so an app looks
at everything else first: the numbers, whether the row says anything that isn't noted yet, and all of the
curve signatures. A row that comes again costs no check. Somebody can still sign new ones without end
with a seed of their own, or send a good curve signature with a bad hash-based one. So an app also has
to limit how many it checks for one contact in an hour.

### Asking the device

One approval covers everybody. `authority_replace_many` takes 1 to 128 names in ascending order, each
without its first part and with a number for the wallets it's in (1 for Messages, 2 for Pay, 4 for
Drive, added up). For each wallet it takes the new generation, and for a move the sequence. The device
puts `chat/`, `pay/` or `file/` in front of a name itself, so nothing here can ever be signed for a
site.

The screen shows the number of the new key for each app, which seeds sign, and then "Tell 128 people to
trust the new keys?". You can look through the names there, but you don't have to. A name that's
wrong only gives a signature that nobody can use, and the key in it is always one of your device's own.

**A generation that's too high would lock you out**, because it can only grow. So the request may carry
an earlier curve signature from one of your rows as `last`, and the device checks it with its own key.
Without one it counts from 0. Up to 8 above that, it goes on as usual. From 9 to 100 above, a page of
its own comes first, says which numbers it can't see were in use, and has "No" selected. More than 100
above is refused. If you really are further ahead, ask for a single name 100 higher first, and use that
signature as the next `last`.

After your yes the device first gives the public half of each new everyday key. If the computer has the
branches from an approval of their own, it compares them, and an app that has the branches of one wallet
only leaves the others to the apps they belong to. Then come the hash-based signatures, one for each
wallet and seed, and then the curve signatures, 30 at a time. Both kinds have the exchange of
DESIGN.md section 8. The computer works out every row and the tree itself and checks each signature
against that.

    authority_replace_many {names: [[name, wallets], ..], wallets: [{wallet, generation, last}, ..], signers, old,
                            ae_host_commitments}               -> {next: 0}
    authority_many_keys {from}                                 -> {next, keys: [everyday key (64), ..]}
    authority_many_tops {}                                     -> {tops: [[[device part, hash_owner], ..], ..]}
    authority_signature {ae_host_entropies}                    -> {hash_signatures, hash_signature_parts}
    authority_hash_signature {signer, part}                    -> that part, signer after signer and wallet after wallet
    authority_many_rows {from, ae_host_commitments}            -> {next, signer_commitments}
    authority_signature {ae_host_entropies}                    -> {next, signatures}

The rows are the names of the first wallet and then those of the next. The second message repeats until
all keys are there, and the last two until all rows are signed. If it breaks off after the hash-based
signatures, every row whose curve signatures have arrived is complete, and you ask again for the rest
only.

For a move the request has `move` and a `sequence` for each wallet. All seeds of the device sign, and in
`old_slots` you name those whose old seed is still there and signs too. Seeds that the device doesn't
have sign on the computer, where you type in their words. The device doesn't know what your contacts
have, and the screen says so. The computer sends the hash of each contact's list as `lists` with the
messages that ask for the keys.
