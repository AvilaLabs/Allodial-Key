# The project

This is about why Allodial Key exists and how the main decisions were made. The keys and signatures
themselves are in [DESIGN.md](DESIGN.md).


## 1. The idea

Say you have some bitcoins. No bank keeps track of whose they are. They belong to whoever has the
key, so people had to work out how to keep a key where thieves can't get it and still not lose it
themselves. What they settled on is a seed. You make it on a small device that doesn't trust the
computer it's plugged into, and you write it down as words. Every key you'll need comes from the
seed, and if the device breaks you can make them all again from the words.

Your accounts online don't work like that. The site decides who the owner is, and it goes by your
email address, which is run by some other company. But a key doesn't have to be for money. It can
show that an account is yours in the same way it shows that a coin is yours. The site keeps your
public key and checks your signature with it, and it doesn't have to ask anybody else who you are.

So this project takes the way Bitcoin users keep a seed and uses it for your identity, in the place
where the email address is now.


## 2. The problem it answers

You use an email address for three things. You sign up with it, the site writes to you there, and if
you forget your password the site sends a link there.

It's the link that causes the trouble. Somebody who gets into your mailbox can ask every site for a
new password, and it doesn't matter how good the old ones were. They can often get into the mailbox
with a stolen phone number, or by talking to the right person at a support desk.

With a key there isn't anything for the site to reset. The account only changes when the owner's key
signs for it. If you lose the device, you type your words into a new one. You can still give the
site an address so that it can write to you, but somebody who gets into that mailbox only gets to
read the mail.

A site can still close your account if it wants to. What's different is that there's no single
company underneath all of your accounts that could close every one of them.


### Beside the others

A YubiKey has good hardware, but the firmware is closed and can't be updated. When a flaw called
EUCLEAK was found in 2024, the only fix was to buy a newer key. If you lose yours, the site goes
back to email.

Passkeys are easy to use. The ones that sync are kept in your Apple or Google account or in a
password manager, so if you lose everything you have to get that account back first.

A Trezor can be used as a security key. It's open source and restores from the seed, except that for
passkeys you have to save a list as well. You need the device every time you sign in, and the site
still resets accounts by email.

SQRL came closest to this. It made an identity for each site from one secret, and had a rescue code
for replacing it. It was only software, and very few sites added it.

Some others come from the Bitcoin world. LNURL-auth is mostly found in hot wallets and SeedKey is a
browser extension. If a BitID key leaks there's no way to replace it, and Nostr hasn't settled on
one.

What we wanted was to have the owner's key stay on a device, as it does with a Bitcoin hardware
wallet, and still not need the device for signing in every day. As far as we know, nobody has put
those together before.


## 3. Principles

We only use the cryptography that Bitcoin uses. That's secp256k1 with BIP32 and BIP340, SHA-256,
HMAC-SHA512, ChaCha20-Poly1305 and BIP39 seeds. There's been a very large reward sitting in the open
since 2009 for anyone who can break it, and I don't know of a better test. NIST's P-256 curve isn't
on the list, because its constants came from seeds that nobody ever explained.

There are three places where we have to use something else. Sites take little besides P-256 for
passkeys, so passkeys have a branch of their own ([PASSKEYS.md](PASSKEYS.md) section 1). Mail
servers sign with RSA, so the inbox has to check RSA ([INBOX.md](INBOX.md) section 4). Bluetooth
pairing and HTTPS use what their standards say, which includes P-256. Nothing else depends on any of
these.

A quantum computer might break the curve one day. Every owner signature comes with a second one
that's made only with SHA-256, by a method NIST has standardized, and sites check both
([DESIGN.md](DESIGN.md) section 8).

Nobody can reset a key for you. If someone could, then somebody else could talk them into doing it.
If you're worried about depending on one seed, you can use several, as Bitcoin users do.

There's no chain, token or registry, and nobody has to run a server for anyone else. Bitcoin needs
everyone to agree on one history because a coin can only be spent once. An account is between you
and one site, so that site's own record is enough.


## 4. What exists

| Part | State |
|---|---|
| Keys, owner signatures, sets of seeds, replacing a key | Built. Tested on a LilyGO T-Display and on the emulator |
| USB and Bluetooth | Built. Tested on the T-Display |
| QR codes with no cable or radio | Built. Tested on the emulator only |
| The protocol for sites, with a reference site and a browser flow | Built ([PROTOCOL.md](PROTOCOL.md)) |
| A key for sites and programs that encrypt what they keep for you | Built. New. Allodial Suite is the first program that asks for it ([PROTOCOL.md](PROTOCOL.md) sections 12 and 13) |
| A seed on the computer until there's a device, and the move to one | Built. New, and only tested against the reference site |
| Desktop app | Built. Used on Linux. Tested automatically on macOS and Windows |
| Passwords from the seed, with a browser extension that also signs in with the key | Built ([PASSWORDS.md](PASSWORDS.md)) |
| Passkeys from the device or from a seed on the computer, with a second browser extension, and from the device on a phone | Built. New, and only tested against a site made for the test ([PASSKEYS.md](PASSKEYS.md)) |
| The device as the top key of a Bluesky account | Built. New, and only tested with made-up accounts ([PUBLIC.md](PUBLIC.md)) |
| A key for one locked file, from the seed | Built. New, and only tested on the emulator ([LOCKS.md](LOCKS.md)) |
| Android app | Built, no release yet. It also works without a device, and gives Allodial Drive and Messages what they need from the key. New, and only tried with the emulator ([PHONE.md](PHONE.md)) |
| Email inbox | Experimental ([INBOX.md](INBOX.md)) |

Nobody outside the project has reviewed any of it, so don't put a seed that matters on a board yet.
What's still missing is in [DESIGN.md](DESIGN.md) section 9.


## 5. Unlocking the device

The seed is in the device's flash memory, and on these cheap boards somebody who knows how can read
that. A PIN doesn't help much by itself, because a computer can try every six-digit PIN in about
half an hour. So the seed is encrypted with the PIN and a long random secret together, and the
secret is kept somewhere else.

Jade has the same problem, and it keeps the secret on a server run by the company. We keep it on
your own computer or phone. If the device is stolen the thief doesn't have the secret, and if the
computer is stolen the thief doesn't have the device. If they get both, only the PIN is left, so
it's worth having a longer one. If you lose the computer, you restore the device from your words.

When you unlock the device, the computer gives it the secret. Before it does, the device has to
prove that it was the one that made the secret. A fake can't do that, so it doesn't get the secret,
and you find out before you've typed your PIN into it.

You can connect up to four computers and phones to one device, each with a secret of its own. The
seed is encrypted once with a random key, and the device keeps a copy of that key for each of them,
locked with the PIN and their secret. They all share one count of wrong PINs. To add one, the device
has to be unlocked and you enter the PIN again. If you lose a phone, you remove it and its secret is
no use any more. The device doesn't let you remove the last one. If you change the PIN, only the
computer you're using stays connected, because the device would need the secrets of the others to
encrypt the seed for them again. It tells you that first.


## 6. Sites that do not know the key

It will be a long time before many sites support this, if they ever do. Until then you can use the
same seed with sites as they are now.

The app can make a password for each site from the seed ([PASSWORDS.md](PASSWORDS.md)). There's no
vault to lose, because your words bring all of them back. If the site takes passkeys, the device can
make one of those ([PASSKEYS.md](PASSKEYS.md)). That's better, since you can be tricked into typing
a password into the wrong site and you can't do that with a passkey.

Either way the site will still reset the account by email. For that there's an inbox that only your
key can open ([INBOX.md](INBOX.md)). You run it on a small server with your own domain, and it
encrypts your mail to your key as it arrives. Somebody who takes over the domain gets the next
message, so this isn't as good as a site that takes the key.

All of this is kept apart from the main keys, so that a problem here can't reach them.


## 7. Why a site would add it

Suppose you run a site and somebody copies your database. If it has password hashes in it, they can
work on those for as long as they like. If it has public keys, there's nothing to work on, because
nobody can sign in with a public key.

It takes some other work off your hands too. People can't reuse a password or type it into a fake
site if they don't have one. Somebody who gets into a customer's mailbox can't use it to take the
account. You don't need a support desk that has to decide whether a caller is who they say they are.
You also don't have to collect email addresses if you don't want them, and there's no sign-in
company in between that sees who your customers are and could drop you.

It won't do anything about bots. A key costs nothing to make, the same as a Bitcoin address, so one
person can have as many as they like.


## 8. Open questions

Mail in the inbox is still sealed with the curve alone, and so are a few other things
([DESIGN.md](DESIGN.md) section 8 lists them). Sealing something to a public key without the curve
takes cryptography that Bitcoin doesn't use, and we leave that alone for now.

There's no way yet to give an account to someone else, or to sign in from a computer you've
borrowed.

I don't have an answer for fake accounts. A site shouldn't count keys as people, but checking an
email address doesn't do much either. It cost bots less than a cent per account (Thomas et al.,
USENIX Security 2013). Defenses that look at who knows whom failed on real networks (Alvisi et al.,
IEEE S&P 2013). It can work if trust is measured from one person's point of view (Cheng and Friedman
2005) and the links a faker would need cost something real, but I don't know what such a link would
be.

What you've done at one site isn't known at any other. A shared record would be possible if everyone
could verify it for themselves, but at that point we'd be close to building a chain, and there would
have to be a good reason for it.
