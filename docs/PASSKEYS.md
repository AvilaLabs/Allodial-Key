# Passkeys

A lot of sites accept passkeys, and most of them will never support [the protocol](PROTOCOL.md). So
your key can make passkeys too. If you have a signing device, the small board that holds your seed, the
device makes them. If your seed is still on your computer, the app does it there (section 6).

When you make a passkey for a site, the device creates a key for that site and gives it the public
half. To sign in, the site sends something to sign and the device signs it after you approve. You
can't be tricked into using it at a fake site, and there's nothing worth stealing in the site's
database. What it doesn't fix is recovery, because most sites will still let somebody back in by
email.

The code is in `main/authority_passkey.c`, `host/authority/passkeys.py`, `host/desktop/asking.py` and
`host/browser/`.


## 1. The curve

Nearly every site wants signatures on NIST's P-256, which we don't use for anything else
([PROJECT.md](PROJECT.md) section 3). In case that curve is broken some day, passkeys have a branch
of the seed to themselves. There are hardened steps and a hash between them and the seed, so you'd
lose the passkeys and nothing else. On the device the arithmetic is done by mbedTLS, which comes with
ESP-IDF, and on a computer by OpenSSL.


## 2. How one is made

```
m / P' / w' / 4' / s0' / s1' / s2' / s3'        k, one for each seed

b    = k with one seed, TH("authority/v0/passkey/multi", k1 || ... || kn) with several
salt = 16 random bytes from the device
id   = salt || the first 16 bytes of TH("authority/v0/passkey/id", b || salt)
key  = TH("authority/v0/passkey/key", b || salt)
```

The site's name goes into the path the same way as a context does ([DESIGN.md](DESIGN.md) section
3), with the tag `authority/v0/passkey/site`. That gives s0 to s3. The standard calls this name the
relying party id. It's the address without `https://`, or a name above it, with up to 64 characters.

The private key is `key` read as a big-endian integer. If that's 0 or not below the curve's order,
the device takes another salt.

The site stores `id` and sends it back when you sign in. The device doesn't store anything. It works
out the second half of the id again, and if that matches, the passkey is one of its own and was made
for this site. An id tells the site nothing about the seed or your other passkeys.

If you have several seeds, all of them go into it. The device still recognizes passkeys you made
before you added a seed, and ones made from a seed you've replaced, for as long as it has the old
one. If you replace two seeds one after the other, it won't recognize a passkey you made in between.

The signature is ECDSA with SHA-256, with the nonce from RFC 6979. A faulty signature could give
away the key, so the device checks each one before it sends it. The device also writes the
authenticator data, which has the site's name in it, and signs that together with the hash of what
the browser says.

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

The computer can't use a passkey by itself, so you need the device each time you sign in.


## 4. What the list is for

Some sites ask for your name first. They look up your account and send the ids of your passkeys, and
the device recognizes its own. For those the seed is all you need.

Other sites don't ask who you are. Then something on your side has to know which accounts you have,
and the answer has to include a number that the site gave the account when you made the passkey.
That number can't be made again from the seed.

So the app keeps it, with the id, the site and your name there, in the same encrypted list as your
passwords ([PASSWORDS.md](PASSWORDS.md) section 3). The device carries the list around, and there's
room for about 300 passkeys at 90 bytes each. If you ever have to start over from only your words,
you'd need a copy of the list to get into sites of the second kind.


## 5. In the browser

A second browser extension answers when a page asks for a passkey. We kept it apart from the one for
passwords because the browser only lets an extension ask for this permission when it's installed,
and from then on it handles passkeys at every site.

It can't see the pages. The browser gives it the request and the real address of the page, and it
passes both to a helper on your computer. The helper checks that the site belongs to that address,
by the same rules as for passwords ([PASSWORDS.md](PASSWORDS.md) section 6), and asks the device. A
small window tells you which site it is and what to do. If you close the window, the site gets a no.

Some page in another tab may be asking at the same moment, and it may ask all day. So the window
names every site that waits, and you choose the one you mean. A site that got a no has to wait
before its next window opens, two seconds the first time and longer each time after. The name of
the account in the window was written by the page, and the window says so.

Sometimes you'll want to use a passkey from your phone or a USB key. **Use something else** gets the
extension out of the way for two minutes, and clicking its button turns it off until you click
again.

Only Chrome and browsers based on it let an extension do this. Firefox and Tor Browser don't. The
app's Device page tells you how to add it, and the folder is `host/browser/passkeys`.


## 6. With a seed on your computer

If you started without a device, passkeys work too. They're the same ones that a device with your
words would make. When a site asks, a window of the app opens, shows you the site and the account
name, and asks for the password of your seed. It asks each time, for making a passkey and for every
sign-in, because the answer tells the site that you were checked. The window belongs to the app and
not to the browser, so you never type that password into anything the browser shows. If you close the
browser's window, the app's window goes away too.

This is weaker than a device, as everything is with a seed on a computer. Whoever breaks into it and
gets your password has your passkeys as well ([THREATS.md](THREATS.md) section 4).

A device that you move to later has new words, so it can't use these passkeys, and a passkey can't
name the one that comes after it. You have to replace each one at its site: sign in with the old one,
make a new one with the device, and take the old one away. The Device page lists the ones that are
left. The seed on your computer can't be erased before that list is empty. If you don't need a
passkey any more, remove it on the Passwords page, and it no longer counts.


## 7. On your phone

The app can answer for passkeys on Android 14 or later. You turn that on once: in the app, open
Phone, find Passkeys and tap Turn it on, and Android shows you the switch. When a page in Chrome asks
for a passkey, Android lists the apps that can answer. Choose Allodial Key, plug your device into the
phone, and approve it there.

The device makes the passkey, as it does on a computer, and the phone keeps nothing but the list. So
a passkey you made at your desk works on the phone and the other way round, and whoever steals the
phone can't sign in with any of them. It also means you need the device and the cable every time.

Android asks the app before you've unlocked anything. The app answers with one line that says
Allodial Key, the same for every site, so it doesn't give away where you have passkeys.

The browser tells the app which page is asking. We only believe that from a browser whose certificate
we've read from the maker's own copy, which so far is Chrome. Other browsers and apps don't get an
answer. To check whether an app belongs to a site, the phone would have to ask that site, and this app
has no internet access.


## 8. Without the device

The phone can also make a passkey by itself, from the everyday key. It's for people who have no
device, and for sites where you'd rather not get it out. This kind is weaker. Whoever opens your
phone can sign in there with it. The app never chooses it for you. It has its own button, with that
sentence next to it.

    m / P' / w' / 1' / g' / s0' / s1' / s2' / s3'     k, one for each seed

    b    = k with one seed, TH("authority/v0/everyday-passkey/multi", k1 || ... || kn) with several
    salt = 16 random bytes
    id   = salt || the first 16 bytes of TH("authority/v0/everyday-passkey/id", b || salt)
    key  = TH("authority/v0/everyday-passkey/key", b || salt)

`s0` to `s3` come from the site's name with the tag `authority/v0/everyday-passkey/site`. The device's
kind is behind `4'`, a hardened step beside the everyday branch, so nothing on the phone leads to it.
The app can tell the two kinds apart by the second half of the id. The site can't.

Your phone asks for your finger, your face or its code for every one of these sign-ins, also right
after you've opened the app, because the answer tells the site that you were checked. Your computer
has the everyday key as well, so it can sign in with these passkeys too. There it takes a click in
the small window, and the answer says that nobody was checked. A site that insists on a check won't
take that, and the app tells you so. The computer doesn't make passkeys of this kind.

If a site has one of each kind, the weaker one is what counts, since either of them opens the account.

If your phone is stolen, a new everyday key doesn't change anything at the sites. The app lists these
passkeys along with the passwords you have to change. Sign in at each site, make a new one and take the
old one away. The earlier everyday key stays on your computer and phone until nothing in the list needs it.


## 9. What it does not do

While the extension is on, you won't see passkeys suggested in the sign-in field, and sites show a
button for it. Some sites use one passkey under several of their own names, with the standard's list
of related origins. Ours only works at the name it was made for and names below it. Some companies
and governments only accept certified keys, and they'll refuse this one.

A site can probably tell that you have an extension like this. It answers in the browser's own words
and never at once unless you did something, but its window opens at other moments than the browser's own.

Malware on your computer can ask the device to sign in at any site. You'd see the site on the
screen, and if you approve it the malware has that session.

We've tested it in Brave 149 and Chromium 151 on Linux, against a site made for the test that checks
every field. On a phone we've tried both kinds in Chrome 124 on an emulator with Android 15. That
version of Chrome only asks other apps when a hidden setting is on, and we don't know yet which later
versions ask by themselves. It hasn't been tested on real sites or on a real phone yet.
