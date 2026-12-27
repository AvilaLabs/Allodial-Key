# Passkeys

A lot of sites accept passkeys, and most of them will never support [the protocol](PROTOCOL.md). The
signing device, which is the board that holds your seed, can make passkeys for those and sign in
with them. Like [the passwords](PASSWORDS.md), this is kept apart from the main keys.

A passkey can't be phished, and there's nothing for the site to leak. It's still the site that
decides who gets back in after losing one, and most sites do that by email.

The code is in `main/authority_passkey.c`, `host/authority/passkeys.py` and `host/browser/`.


## 1. The curve

Nearly every site wants signatures on NIST's P-256, and nothing else in this project uses it
([PROJECT.md](PROJECT.md) section 3). To keep it away from the rest, passkeys have a branch of their
own. The keys on it come out of hardened steps and a hash, so if that curve is broken some day, your
passkeys are lost but nobody learns anything about the seed or your other keys. The arithmetic is
done by mbedTLS, which comes with ESP-IDF.


## 2. How one is made

```
m / P' / w' / 4' / s0' / s1' / s2' / s3'        k, one for each seed

b    = k with one seed, TH("authority/v0/passkey/multi", k1 || ... || kn) with several
salt = 16 random bytes from the device
id   = salt || the first 16 bytes of TH("authority/v0/passkey/id", b || salt)
key  = TH("authority/v0/passkey/key", b || salt)
```

- **s0..s3** come from the site's name the same way as for a context ([DESIGN.md](DESIGN.md) section
  3), with the tag `authority/v0/passkey/site`. The name is what the standard calls the relying
  party id, which is the address without `https://`, or a name above it. It can have up to 64
  characters.
- **key** is the private key as a big-endian integer. If it comes out as 0, or not below the curve's
  order, the device takes another salt.
- **id** is what the site stores and sends back when you sign in. The device doesn't store anything.
  It can tell that an id is its own by working out the second half again, and that only works for
  the site it was made for. A site can't learn anything from an id about the seed or about your
  other passkeys.
- With several seeds, it takes all of them, as it does for passwords. The device still recognizes
  passkeys made before you added seeds, and ones made from an old seed as long as it has that seed.
  If you replace two seeds one after the other, it won't recognize a passkey you made in between.

The signature is ECDSA with SHA-256, with the nonce from RFC 6979. The device checks each signature
before sending it, because a faulty one could give away the key. It also writes the authenticator
data itself, which has the site's name in it, and signs that together with the hash of what the
browser says.

| | |
|---|---|
| Flags | user present, user verified (the PIN), can be backed up, is backed up |
| Counter | always 0, which the standard allows. A device that stores nothing can't count |
| Attestation | none, and the maker's number is zeros. Nobody vouches for the device, and nothing names it |

[examples.json](examples.json) has examples with one seed and with three.


## 3. What the device is asked

`authority_new_passkey` takes the site and up to 32 ids that the site already has for the account.
The device shows you the site, and after you approve it returns the id and the public key. If one of
those ids is its own and was made from the seeds it has now, it returns that one and doesn't make
another.

`authority_use_passkey` takes the site, up to 32 ids and the hash. The device shows you the site,
and after you approve it returns the id it used, the authenticator data and the signature.

You need the device for every sign-in. There's no passkey that the computer can use by itself.


## 4. What the list is for

There are two ways a site can sign you in with a passkey.

If it asks for your name first, it looks up your account and sends the ids of your passkeys. The
device recognizes its own, so the seed is all you need.

If it doesn't ask, then something on your side has to know which accounts you have, and the answer
has to include a number the site gave the account when you made the passkey. There's no way to get
that number back from the seed.

So the app keeps the id, the site, the number and your name there in the encrypted list of sites
([PASSWORDS.md](PASSWORDS.md) section 3), and the device carries the list around. A passkey takes
about 90 bytes, so there's room for around 300. If all you have left is your words, passkeys keep
working at sites of the first kind. For the others you need a copy of the list, either from the
device or one you saved.


## 5. In the browser

There's a second extension for this, which answers in place of the browser when a page asks for a
passkey. It's separate from the one for passwords for two reasons. The browser only lets an
extension ask for this permission when it's installed, and once it's on, it handles every site. It
can't see the pages. The browser gives it the request and the address, and if a page made up an
address, the browser overwrites it with the real one.

The helper on your computer looks through the list and asks the device. A small window tells you
which site it is and what to do, and if you close it the site gets a no.

- The site has to belong to the address, by the same rules as for passwords
  ([PASSWORDS.md](PASSWORDS.md) section 6). The browser checks that too, and you can see the site on
  the device's screen.
- If you'd rather use a passkey on your phone or a USB key, **Use something else** gets the
  extension out of the way for two minutes. Clicking its button turns it off until you click again.
- Only Chrome and browsers based on it let an extension do this. Firefox and Tor Browser don't.

The app's Device page tells you how to add it. The folder is `host/browser/passkeys`.


## 6. What it does not do

- **It doesn't change how the site does recovery.** If someone can reset the account by email, they
  still can.
- **It doesn't work on the phone** yet, or with a seed that's kept on the computer.
- **There are no suggestions in the sign-in field.** While the extension is on, the browser tells
  sites it can't do that, and they show a button instead.
- **Some sites use one passkey under several of their own names,** using the standard's list of
  related origins. It only works at the name the passkey was made for and names below it.
- **Some sites only accept certified keys,** as companies and governments sometimes do. They'll
  refuse this one.
- Malware on your computer can ask the device to sign in at any site. The screen shows which site,
  and nothing is signed unless you approve it. If you do, the malware has that session, the same as
  it could have taken it from your browser.

It's been tested in Brave 149 and Chromium 151 on Linux, against a site made for the test that
checks every field. It hasn't been tested on real sites yet.
