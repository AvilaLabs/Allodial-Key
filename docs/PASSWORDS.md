# Passwords from the seed

Most sites want a password, and will for a long time.  This makes one for each
site from the seed, so that there is no vault to steal, sync or lose.  It is a
part apart from the key, like [the inbox](INBOX.md).  A password is still a secret the site
sees at each sign-in, which is what [the protocol](PROTOCOL.md) does away with.

The code is in `host/authority/passwords.py`, `host/authority/sites.py` and `main/authority.c`
(`authority_password_key`).  It is used from the app's Passwords page, or with
`authority.cli password SITE`.


## 1. Two kinds

| | Made by | From | Someone in control of the computer |
|---|---|---|---|
| **everyday** | the computer | the everyday key | can make every one of them |
| **device only** | the device, one at a time, each approved on its screen | a branch no computer is ever given | gets those released while they are in control |

A bank, or anything else worth the walk to the drawer, is for the second kind.


## 2. How one is made

```
m / P' / w' ├── 1' / g' / s0' / s1' / s2' / s3' / n'     everyday
            └── 3' / s0' / s1' / s2' / s3' / n'          device only
```

- **s0..s3** come from the site's name as a context's words do ([DESIGN.md](DESIGN.md)
  section 3), by a tag of their own, so that no password shares a key with a
  sign-in: `h = TH("authority/v0/password/site", site)`,
  `si = be32(h[4i..4i+3]) & 0x7fffffff`.
- **n** is 0 at first, and one more each time the site gets a new password or a
  second account.  At most 1023.
- **k** is the 32-byte private key at the path.  With several seeds it is
  `TH("authority/v0/password/multi", k1 || ... || kn)` over all of them in slot
  order, so every seed is needed.  A password from before some of the seeds were
  added is made from the first ones, as it was then.  The list says how many that
  is (section 3), and the request to the device carries it as `seeds`.
- **The text**: read `TH("authority/v0/password/text", k || style || attempt)`
  as a big-endian integer, and take its last digits in base 58, most significant
  first, in Bitcoin's alphabet, which leaves out `0`, `O`, `I` and `l`.
  `attempt` starts at 0 and goes up by one until the text has a capital, a small
  letter and a digit.  `style` and `attempt` are one byte each.

| Style | Looks like | Strength |
|---|---|---|
| 0, long | `YnHgHq-QgeQHi-m7Y1aY`, 18 digits in three groups | 105 bits |
| 1, plain | `o4EdszPBwfnjiXjF`, 16 digits | 93 bits |
| 2, symbol | `pFkRkM7pgYtNZU6!`, 15 digits and a `!` | 87 bits |

Plain is for a site that takes no dashes, and symbol for one that takes at most
16 characters and wants a symbol among them.  A site with rules none of them
meets, fewer than 16 characters say, cannot be served.

The styles are settled.  Nothing is stored, so changing one would change every
password made with it.  Another can be added.

A site's name is its address without a leading `www.`, in small letters, by the
rules for a context.  Letters outside ASCII are written as DNS writes them
(`xn--...`).  Five are refused, because programs disagree on which name they make:
`ß`, its capital, the Greek `ς` at the end of a word, and two that cannot be seen.

[examples.json](examples.json) has examples of both kinds, with one seed and
with three.

**Why not BIP85**, Bitcoin's own standard for this?  It derives from the master
key, so only the device could make a password, and it names one by number alone,
so a lost list would leave nothing to go by.  It has no place for several seeds
either.  Its idea is the one used here.


## 3. The list of sites

A site's name and a small number are all it takes to make its password again, so
nothing has to be kept.  The app keeps a list all the same: the names, what each
signs in with, the kind, the style and the number.  [Passkeys](PASSKEYS.md) are in the same list.

It holds no password, but it says where someone has accounts.  So the file is
sealed (ChaCha20-Poly1305) with a key from the everyday branch, at
`m/P'/w'/1'/g'/l0'/l1'/l2'/l3'`, the words of `TH("authority/v0/password/list", "")`.
The generation is written outside, in the clear, because it says which everyday
key opens the file.  The file's size is rounded up, so that it says little.

A saved copy is the same file.  On another computer it opens once that one has
the everyday key; for an earlier generation the app asks the device.  Two lists
merge, the later change of a site winning.

Seeds may be added to the device later, or replaced.  So the list says of each
password from how many seeds it is made, the first ones, as `seeds`.  And it notes
which seeds were replaced, as `"replaced": [[slot, generation], ...]`, with the
first everyday key since then.  Which device-only passwords come from a replaced
seed follows from that, so a list that has not heard of the replacement is put
right when it is merged.  The device always gives an everyday key made from all the
seeds it has, one part for each, and the app takes the first parts of it.

Two computers must not give the same number to different everyday keys.  So a new
one also goes past the number on the list that the device carries.

**The device carries it.**  A list changed on one computer or phone reaches the
others through the device.  It keeps one sealed copy (`main/list_store.c`), which
it does not open.  Whenever an unlocked device is at a computer with the app open, or
at a phone, its copy and the list there are merged and both keep the result.  The
app says when the device lacks something.  Nothing needs approving for this.  The
device takes 20 changes at once and then one every ten minutes, to spare its flash.
One that has to wait is not lost, and goes over with the next sync.

Otherwise only one thing stops it.  If the everyday key was replaced on another computer,
the copy is sealed with the newer key, and the app offers to get that key first.
Anyone the device was unlocked for can have written that copy, so the app takes the
key only if it opens the copy, and never one more than 16 numbers ahead.

A copy sealed with an earlier everyday key may add sites, and may not remove one,
give it a weaker password, or say that a seed was replaced.  That key may have been replaced because somebody has it.
A change dated after the year 2100 counts as the oldest, so that no made-up date
wins for ever.

One case is not covered.  A site added by itself on two computers becomes one when
their lists meet, and a copy from before that can bring it back after it was removed.

The device talks slowly and has little room, so the copy is packed:

    "AKL1" | generation, 4 bytes | nonce, 12 bytes | ciphertext and tag

It is sealed with the same key, over `allodial-key carried list 1|0|<generation>`.
Inside is the list's JSON as a zlib stream, with zeros up to a multiple of 512
bytes.  A hundred sites take about 2 KB, and there is room for 28 KB.  A new copy is
written beside the old one and takes its place once it is whole, so pulling the
cable half way loses nothing.  Three wrong PINs or a factory reset erase it with
everything else.

**Without the list**, add the same sites again.  The first password of each
comes back at once, and one that was changed since after as many steps.


## 4. Changing one

The app makes the next number's password and keeps the old one at hand until the
site has the new one.  A number is never used twice at a site, even if the site
was taken off the list and added again.

When the everyday key is replaced, on the app's Device page, every everyday
password is due for a change: whoever had the old key can still make the old
ones.  The list shows which sites still have one.  Device-only passwords stay as they are.

When seeds are added, the passwords there are stay as they are.  Everyday ones
are due for a change then, since the everyday key is replaced with it, and
device-only ones can be changed at leisure.  The new ones need every seed.

When a seed is replaced, both kinds change.  The device goes on giving the
earlier device-only ones while it holds the old seed (`old` in the request, and
its screen says so).  It uses every old seed it holds, so with several replaced the
app first checks that those are the ones, and says so when they are not.


## 5. The clipboard

A copied password is offered for 30 seconds.  Then the app stops handing it over,
whatever window is in front.  Emptying the clipboard is not enough: under Wayland
a program may write to it only after a click, and GNOME keeps a copy of its own
that comes back when the program closes.  That copy is taken at once, so for the
first half second the app gives nothing.  This is tested on GNOME 50.  Windows, macOS and
other clipboard histories are not.


## 6. In the browser

An extension fills the password in at the right address and nowhere else, so a
false site gets nothing.  Where a site takes the key itself, it signs in with that
instead ([PROTOCOL.md](PROTOCOL.md) section 9).  It runs only after a click on its button (or
Ctrl+Shift+L), and may then see that one tab.  It has no access to other pages,
no part that runs by itself, and may not use the network.

The extension holds no key and no list.  It gives the address, as the browser
has it, to a helper on the computer, and the helper answers for that address
only: which accounts there are, then one password, after an approval on the
device if it is a device-only one.

- A site in the list covers the names below it: `shop.example` is filled at
  `login.shop.example`.  Where anybody can have a name below, as under
  `github.io` or `co.uk`, it covers only itself, and a site above such a name does
  not cover what is below it.  Those names are known from a short list of our own
  and the [public one](https://publicsuffix.org/list/) that browsers use, which is
  in this repository.
- Only https counts, except on this computer itself.
- Fields are filled in the page itself, never in a frame inside it, never in a
  hidden field, and never in a page that moved elsewhere meanwhile.  Nothing is
  submitted.
- A site added from the browser gets the name in the address bar, which cannot
  be edited there.  Otherwise a false site could talk somebody into typing the
  true name.

What gets past it: a certificate warning that somebody clicks away, a site that
lets strangers run pages below its name and is on neither list, and a program
running as the same user, which can read the everyday key anyway.

The app's Device page connects it to the browsers it finds, as does
`python3 -m browser install` in `host/`.  Chrome, Chromium, Brave, Edge and Vivaldi then take the folder
`host/browser/extension` through Load unpacked.  Firefox takes it as a temporary
add-on that is gone after a restart, until Mozilla has signed it.

Tor Browser is connected by that command only, on Linux.  `--tor-browser` names its folder if it is not
found.  The extension is loaded there as in Firefox, and Run in Private Windows has to
be set to Allow on its page in `about:addons`.  The Tor Project advises against adding
any extension, because it can make one Tor Browser look different from the others.  This
one does nothing in a page before its button is pressed.  Whether a site can notice it
after that has not been measured.

It is tested in Brave
149, Chrome for Testing 151 and Firefox 162 on Linux, against pages made to cheat it, and in
Tor Browser 16.0.4 at an onion address made for the test.  It is not yet tested at real
sites.

On Android an app does this, with one gap the extension does not have
([PHONE.md](PHONE.md) section 3).


## 7. What it does not do

- **A false site** gets a password that is pasted into it.  It is worth something
  at one site only, but that one is lost until it is changed.  The extension
  does not fill in there (section 6).
- **A stolen everyday key** makes every everyday password, those of sites added
  later too, until it is replaced and the passwords changed.  A password vault
  open on the same computer would be no better.
- **A leaked password** says nothing about any other, or about the key: each is
  behind hardened steps and a hash.
- **Losing one seed of several** loses the passwords, both kinds, unless the seed
  is still on the device: change them, or save them, before letting it go.
- The passwords cannot be chosen, and a password from before cannot be put in.
