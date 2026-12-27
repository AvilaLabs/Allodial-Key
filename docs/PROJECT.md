# The project

This explains why Allodial Key exists, the rules it's built by, what's done and what isn't settled
yet. The keys and signatures themselves are in [DESIGN.md](DESIGN.md).


## 1. The idea

Holding bitcoins has forced people to work out how an ordinary person can keep a secret that a lot
of thieves would like to have. The answer that has held up is a seed. You generate it yourself on a
small device that doesn't trust the computer it's plugged into, you write it down as words, and
every key you'll need can be made from it again.

There's nothing in that which only works for money. A key that can own a coin can just as well own
an account, and the account at a site is worth more to some people than the coins they have. This
project takes the same arrangement and uses it to prove that you're the owner of something, whatever
that is.

A site or a program that knows your public key can check your signature by itself. It doesn't have
to ask a company whether you're you, so there's no company that can say you aren't.


## 2. The problem it answers

Email does three jobs for an online account. You sign up with the address, the site writes to you
there, and when you forget your password it sends the link there.

The last one is the trouble. Whoever can read your mail can take over every account that was signed
up with it, no matter how good the passwords are. They don't need to break anything. A stolen phone
number or a talkative support desk gets them into the mailbox, and many accounts are lost that way.

With a key, the site has nothing to reset. It holds your public key, and the only thing that changes
the account is a signature from the private one. If you lose the device you type your words into a
new one. An address can still be on file so the site can write to you, but it's only a setting. If
somebody takes the mailbox, all they get is the mail.

What a key can't do is make a site keep you as a customer. Any site can close your account. It can't
give the account to someone else and have them pass as you anywhere, and since there's no company
underneath all of your accounts, nobody can close all of them at once.


### Beside the others

Most of the parts have been done before. As far as we know, nobody has put them together like this.

**YubiKey** has good hardware, but the firmware is closed and can't be updated. When the EUCLEAK
flaw was found in 2024, the only fix was to buy a newer key. If you lose yours, the site falls back
on email.

**Passkeys** are easy to use. The ones that sync live in your Apple or Google account or in a
password manager, so if you lose everything, you're back to recovering that account first.

**Trezor** can act as a FIDO2 key, is open source, and restores from the seed. You need the device
for every sign-in though, and the site still has its email recovery.

**SQRL** came closest. It made an identity for each site from one secret and had a rescue code to
replace it. It was software only, and very few sites added it.

**LNURL-auth, BitID, Nostr and SeedKey** come from the Bitcoin world. LNURL-auth is mostly found in
hot wallets. If a BitID key leaks there's no way to replace it, and Nostr hasn't settled on one.
SeedKey is a browser extension.

What's different here is that the owner's key never leaves a device like a Bitcoin hardware wallet,
while the everyday sign-ins don't need the device.


## 3. Principles

- **Only the cryptography Bitcoin uses.** That's secp256k1 with BIP32 and BIP340, SHA-256,
  HMAC-SHA512, ChaCha20-Poly1305 and BIP39 seeds. Bitcoin has had a very large reward sitting in the
  open since 2009 for anyone who can break it, and I don't know of a better test. NIST's P-256 curve
  isn't on the list. Its constants came from seeds that nobody ever explained.
- **There are three exceptions, and nothing else depends on them.** Passkeys use P-256 because sites
  take little else, so they have their own branch ([PASSKEYS.md](PASSKEYS.md) section 1). Mail
  servers sign with RSA, so the inbox has to check RSA ([INBOX.md](INBOX.md) section 4). Bluetooth
  pairing and HTTPS use what their own standards say, which includes P-256.
- **Nobody can reset a key.** If someone could do it for you, they could do it to you. To guard
  against losing one, you use what Bitcoin users do, such as a passphrase or several seeds.
- **Nobody runs anything for anyone else.** Whoever checks a signature, be it a site, a program or a
  person, does it from their own record. Bitcoin needs everyone to agree on one history because a
  coin can only be spent once. An account at a site is between you and that site, so there's nothing
  to agree on, and no chain, token or registry is needed.
- **Sites keep no secrets.** All they store is public keys, so stealing the database doesn't let
  anyone sign in.
- **Owner signatures don't depend on the curve alone.** Each one comes with a second signature made
  only with SHA-256, and sites check both ([DESIGN.md](DESIGN.md) section 8).
- **No company's server is needed to unlock the device.** Your own computer does that part (section
  5).
- **Sites that don't support it come second.** Working with them is useful, but it's kept apart so
  that it can't weaken the rest (section 6).


## 4. What exists

| Part | State |
|---|---|
| Keys, owner signatures, sets of seeds, replacing a key | Built. Tested on a LilyGO T-Display and on the emulator |
| USB and Bluetooth | Built. Tested on the T-Display |
| QR codes with no cable or radio | Built. Tested on the emulator only |
| The protocol for sites, with a reference site and a browser flow | Built ([PROTOCOL.md](PROTOCOL.md)) |
| A seed on the computer until there's a device, and the move to one | Built. New, and only tested against the reference site |
| Desktop app | Built. Used on Linux. Tested automatically on macOS and Windows |
| Passwords from the seed, with a browser extension that also signs in with the key | Built ([PASSWORDS.md](PASSWORDS.md)) |
| Passkeys on the device, with a second browser extension | Built. New, and only tested against a site made for the test ([PASSKEYS.md](PASSKEYS.md)) |
| Android app | Built, no release yet ([PHONE.md](PHONE.md)) |
| Email inbox | Experimental ([INBOX.md](INBOX.md)) |

Nobody outside the project has reviewed any of it, so don't put a seed that matters on a board yet.
What's still missing is in [DESIGN.md](DESIGN.md) section 9 and [THREATS.md](THREATS.md).


## 5. Unlocking the device

The device keeps the seed in its flash memory, and these cheap boards have nothing to stop someone
from reading the flash. A PIN by itself wouldn't help much, since a computer can try every six-digit
PIN in about half an hour. So the seed is locked with the PIN together with a long random secret,
and that secret is kept somewhere else.

Jade had the same problem and keeps the secret on a server run by the company. Here it's kept on
your own computer or phone. If the device is stolen, the thief doesn't have the secret. If the
computer is stolen, the thief has a secret that's no use without the device. If both are stolen, the
PIN is all that's left, so a longer one is worth having.

If you lose the computer, you restore the device from your words.

The device makes the secret when you set the PIN. It's 32 random bytes, and the device gives them to
the computer and waits to hear that they were saved before it writes down a tag to recognize them
by. When you unlock, the device first has to prove to the computer that it knows the tag. A fake
device can't, so you find out before you've typed your PIN into it. Then the computer sends the
secret, masked. If it's the wrong one the device refuses it without using up a PIN attempt, and if
it's right, the secret and your PIN together open the seed.

Up to four computers and phones can unlock one device. The seed is encrypted once with a random key,
and there's a copy of that key for each of them, locked with the PIN and their own secret. They all
share one count of wrong PINs. To add one, you need the device unlocked and the PIN typed in again.
If you lose a phone you can remove it, and it's no use against the device any more. The last one
can't be removed. If you change the PIN, only the computer you're using stays connected, because the
device can't lock the other copies again without their secrets. It warns you about that first.


## 6. Sites that do not know the key

It would take a long time for many sites to support this, if they ever do, so there are three ways
to use the seed with sites as they are. They're not as strong as the real thing, and nothing else
depends on them.

**The inbox** ([INBOX.md](INBOX.md)). If sites are going to reset accounts by email, then the
mailbox had better belong to the key. This is a small server program that you run on your own
domain. It encrypts your mail to your key as it arrives, it has no password, and anything that
matters needs the device. The weak point is the domain, since whoever takes that gets the next
message.

**Passwords from the seed** ([PASSWORDS.md](PASSWORDS.md)). Each site gets a password made from your
everyday key, or made on the device if it's an important one. There's no vault to lose, and your
words bring them all back. You can still be tricked into typing one into the wrong site.

**Passkeys** ([PASSKEYS.md](PASSKEYS.md)). If the site takes one, the device can make it and sign in
with it. You can't be tricked into giving that away, and it isn't tied to an account with a big
company. The site's email recovery is still there though.


## 7. Why a site would add it

It won't do anything about bots. A key costs nothing to make, the same as a Bitcoin address, so one
person can have as many as they like.

What it does is take away some things that cost sites money now. If the database gets stolen there
are no password hashes in it to crack, and nothing in it lets anyone sign in. There are no passwords
to reuse or phish, because the software checks the site's name before it signs. Someone who gets
into a customer's mailbox can't use it to take the account. There are no forgotten passwords to deal
with, and nobody has to staff a desk to decide whether a caller is who they say they are.

There's also no identity company in between that sees who your customers are and could drop you, and
you don't have to collect an email address if you don't want one.


## 8. Open questions

- **A hash-based everyday key.** Everyday keys only use the curve. If a site stops trusting it, you
  can sign in with a hash chain instead ([PROTOCOL.md](PROTOCOL.md) section 6). We'll have to see in
  use whether that's enough.
- **Shared records.** What you've done at a site is only known to that site. A shared record would
  be allowed if everyone could verify it for themselves, but at that point we'd be close to building
  a chain, and there'd have to be a good reason for it.
- **Fake accounts.** How much a site trusts a new account is up to the site. It shouldn't count keys
  as people. Checking an email address doesn't do much either, as it cost bots less than a cent per
  account (Thomas et al., USENIX Security 2013). Defenses based on who knows whom failed on real
  networks (Alvisi et al., IEEE S&P 2013). It can work if trust is measured from one person's point
  of view (Cheng and Friedman 2005) and the links a faker would need cost something real. I don't
  know what such a link would be.
- **Giving an account to someone else,** and **signing in from a computer you've borrowed.**
