# Passkeys

Many sites take a passkey and will never hear of [the protocol](PROTOCOL.md).  The device can make
passkeys for them and sign in with them.  Like [the passwords](PASSWORDS.md), this is a part apart
from the key.  A passkey can't be phished or leaked by the site.  The site still decides who gets back into an
account, though, and most do that by email.

The code is in `main/authority_passkey.c`, `host/authority/passkeys.py` and `host/browser/`.


## 1. The curve

Nearly every site asks for signatures on NIST's P-256, which nothing else here uses
([PROJECT.md](PROJECT.md) section 3).  So passkeys have a branch of their own.  If that curve ever
falls, the passkeys fall with it, and nothing about the seed or any other key can be learned
from them, because they are made behind hardened steps and a hash.  The arithmetic is mbedTLS's,
which ESP-IDF brings along.


## 2. How one is made

```
m / P' / w' / 4' / s0' / s1' / s2' / s3'        k, one for each seed

b    = k with one seed, TH("authority/v0/passkey/multi", k1 || ... || kn) with several
salt = 16 random bytes from the device
id   = salt || the first 16 bytes of TH("authority/v0/passkey/id", b || salt)
key  = TH("authority/v0/passkey/key", b || salt)
```

- **s0..s3** come from the site's name as a context's words do ([DESIGN.md](DESIGN.md) section 3),
  by the tag `authority/v0/passkey/site`.  The name is the relying party id, which is the address
  without `https://`, or a name above it.  At most 64 characters.
- **key** is the private key as a big-endian integer.  If it is 0 or not below the curve's order,
  the device takes another salt.
- **id** is what the site stores and gives back.  The device knows its own ids by the second half,
  for that site only, and stores nothing.  An id tells the site nothing about the seed or
  about other passkeys.
- With several seeds every one of them is needed, as with the passwords.  The device still knows
  passkeys made before seeds were added, and those of an old seed for as long as it holds one.  If
  two seeds are replaced one after the other, it does not know a passkey made in between.

A signature is ECDSA with SHA-256, its nonce made as RFC 6979 says.  The device checks each one before it
leaves, so that a glitch cannot give the key away.  It writes the authenticator data itself, which
names the site, and signs that with the hash of what the browser says.

| | |
|---|---|
| Flags | user present, user verified (the PIN), can be backed up, is backed up |
| Counter | always 0, which the standard allows.  A device that stores nothing cannot count |
| Attestation | none, and the maker's number is zeros.  Nobody vouches for the device, and nothing names it |

[examples.json](examples.json) has examples with one seed and with three.


## 3. What the device is asked

`authority_new_passkey` takes the site and up to 32 ids that the site has for the account.  The device shows
the site, and after an approval it gives the id and the public key.  If one of the ids is already its own
and made from the seeds it has now, it gives that id back instead and makes nothing.

`authority_use_passkey` takes the site, up to 32 ids and the hash.  The device shows the site, and
after an approval it gives the id it used, the authenticator data and the signature.

Every sign-in needs the device.  There are no everyday passkeys that a computer could use alone.


## 4. What the list is for

A site can sign somebody in in two ways.

- **It asks for a name first**, and then names the passkeys of that account.  The seed alone is enough
  for that.
- **It asks for nothing.**  Then something here has to know which accounts there are, and the answer has to
  carry a number that the site gave the account.  The seed cannot give that number again.

So the app keeps the id, the site, that number and the name in the sealed list of sites
([PASSWORDS.md](PASSWORDS.md) section 3), and the device carries the list.  A passkey takes about 90 bytes
there, so there is room for about 300.  If the seed words are all that is left,
passkeys still work at sites of the first kind.  At the others they work again once the device has a copy
of the list, or a saved copy is opened.


## 5. In the browser

A second extension stands in for the browser whenever a page asks for a passkey.  It is apart from the
one for passwords because the permission for this cannot be asked for later, and because it stands in for
every site.  It has no access to pages.  It gets the request and the
address from the browser, which writes the address itself and overwrites one that a page made up.

The helper on the computer goes through the list and asks the device.  A small window says which site
it is and what to do, and closing it is a no.

- The site must belong to the address by the rules for passwords ([PASSWORDS.md](PASSWORDS.md) section 6).  The
  browser checks that too, and so does the person who reads the device's screen.
- **Use something else** steps aside for two minutes, so that the browser itself answers, with a passkey on a
  phone or a USB key.  A click on the extension's button turns it off until the next click.
- Only Chrome and the browsers built on it let an extension do this.  Firefox and Tor Browser do not.

The app's Device page says how to add it.  The folder is `host/browser/passkeys`.


## 6. What it does not do

- **Recovery stays the site's.**  Whoever can reset the account by email still can.
- **No passkeys on the phone** so far, and none with a seed that is kept on the computer.
- **No suggestions in a sign-in field.**  The browser says it cannot do that while the extension is on, and
  sites then show their button.
- **A site that uses one passkey under several names** of its own, by the standard's list of related
  origins, works only at the name the passkey was made for and those below it.
- **A site that takes only certified keys** refuses this one, as some companies and governments do.
- Malware on the computer can ask the device for a sign-in at any site.  The screen names that site, and
  nothing is signed without an approval.  After one, the malware has that session, as the browser would.

It is tested in Brave 149 and Chromium 151 on Linux, against a site made for the test that checks every
field.  It is not yet tested at real sites.
