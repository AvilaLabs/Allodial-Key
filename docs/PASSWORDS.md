# Passwords from the seed

Most sites want a password, and that isn't going to change soon. A password manager keeps them all
in a vault, which you then have to sync, back up and keep from being stolen. If the passwords are
made from the seed instead, the same ones can be made again at any time and there's no need for a
vault.

A password is still a secret that the site sees each time you sign in, which is the thing that [the
protocol](PROTOCOL.md) gets rid of. So this is kept apart from the main keys, like [the
inbox](INBOX.md).

The code is in `host/authority/passwords.py`, `host/authority/sites.py` and `main/authority.c`
(`authority_password_key`). You use it from the app's Passwords page, or with `authority.cli
password SITE`.


## 1. Two kinds

| | Made by | From | If someone controls your computer |
|---|---|---|---|
| **everyday** | the computer | the everyday key | they can make every one of them |
| **device only** | the device, one at a time, after you approve it on the screen | a branch no computer is ever given | they get the ones you use while they're in control |

Having to get the device out is a small price for something like your bank, so use the second kind
there.


## 2. How one is made

```
m / P' / w' ├── 1' / g' / s0' / s1' / s2' / s3' / n'     everyday
            └── 3' / s0' / s1' / s2' / s3' / n'          device only
```

- **s0..s3** come from the site's name the same way as for a context ([DESIGN.md](DESIGN.md) section
  3), with a tag of their own so that a password never shares a key with a sign-in: `h =
  TH("authority/v0/password/site", site)`, `si = be32(h[4i..4i+3]) & 0x7fffffff`.
- **n** starts at 0 and goes up by one each time you change the password or add a second account at
  the site. The highest is 1023.
- **k** is the 32-byte private key at the path. With several seeds it's
  `TH("authority/v0/password/multi", k1 || ... || kn)` over all of them in slot order, so you need
  every seed. If you add seeds later, the passwords you already had are still made from the first
  ones. The list says how many that is (section 3), and the request to the device carries it as
  `seeds`.
- **The text** comes from reading `TH("authority/v0/password/text", k || style || attempt)` as a
  big-endian integer and taking its last digits in base 58, most significant first. The alphabet is
  Bitcoin's, which leaves out `0`, `O`, `I` and `l`. Sites often insist on a capital, a small letter
  and a digit, so `attempt` starts at 0 and goes up by one until the text has all three. `style` and
  `attempt` are one byte each.

| Style | Looks like | Strength |
|---|---|---|
| 0, long | `YnHgHq-QgeQHi-m7Y1aY`, 18 digits in three groups | 105 bits |
| 1, plain | `o4EdszPBwfnjiXjF`, 16 digits | 93 bits |
| 2, symbol | `pFkRkM7pgYtNZU6!`, 15 digits and a `!` | 87 bits |

Use plain if the site won't take dashes, and symbol if it wants a symbol and won't take more than 16
characters. If a site's rules don't allow any of the three, for instance because it wants fewer than
16 characters, this can't make a password for it.

These styles can never change. Since nothing is stored, changing a style would change every password
that was ever made with it. We could still add another one.

The site's name is its address in small letters without a leading `www.`, by the rules for a
context. Letters outside ASCII are written the way DNS writes them (`xn--...`). Programs disagree on
what name a few of those letters give, so five are refused. They are `ß`, its capital, the Greek `ς`
at the end of a word, and two that can't be seen.

[examples.json](examples.json) has examples of both kinds, with one seed and with three.

Bitcoin has a standard for making passwords from a seed, BIP85, and the idea here is the same. It
derives them from the master key, so only the device could make one, even for sites where that's
more trouble than it's worth. It also tells passwords apart only by a number, so if you lost the
list you wouldn't know which number went with which site, and it has no way to use several seeds.


## 3. The list of sites

To make a password again you need the site's name and a small number. You could remember those
yourself, but the app keeps a list so you don't have to. It has the names, what you sign in with at
each, the kind, the style and the number. [Passkeys](PASSKEYS.md) are kept in the same list.

There are no passwords in it, but it does say where you have accounts, so the file is encrypted. The
key for that comes from the everyday branch at `m/P'/w'/1'/g'/l0'/l1'/l2'/l3'`, with the words of
`TH("authority/v0/password/list", "")`, and the cipher is ChaCha20-Poly1305. The generation is
written outside in the clear, because the app has to know which everyday key opens the file. The
size is rounded up so that it doesn't say much.

A backup is just a copy of the file. You can open it on another computer once that computer has the
everyday key, and if it was made with an earlier key the app asks the device for that one. When two
lists are merged, the later change to a site is the one that's kept.

You might add seeds to the device later, or replace one, and the passwords made before that don't
change by themselves. So for each password, the list says how many seeds it was made from, counting
from the first, as `seeds`. It also says which seeds were replaced and what the first everyday key
after that was, as `"replaced": [[slot, generation], ...]`. That's enough to work out which
device-only passwords came from a replaced seed, so a list that hasn't heard about it is corrected
when it's merged. The device always gives an everyday key with one part for each seed it has, and
the app uses as many of the first parts as it needs.

It would be a problem if two computers gave the same number to different everyday keys. To avoid it,
a new key also goes past the number on the list the device is carrying.

**The device carries it.** You'll want the same list on all your computers and your phone, and
there's no server to sync it, so the device takes it from one to the next. It keeps one encrypted
copy (`main/list_store.c`) without opening it. Whenever you unlock the device at a computer with the
app open, or at a phone, the two lists are merged and both keep the result. You don't have to
approve anything, and the app tells you when the device is missing something. To keep the flash from
wearing out, the device takes 20 changes right away and then one every ten minutes. If a change has
to wait it isn't lost, it just goes over the next time.

There's one other thing that can hold it up. If you replaced the everyday key on another computer,
the device's copy is encrypted with the newer key, and the app offers to get that key first. Anyone
the device was ever unlocked for could have put that copy there, so the app only takes the new key
if it really opens the copy, and never one more than 16 numbers ahead.

You may have replaced the everyday key because somebody stole it, and they could use it to make up a
list. So a copy made with an earlier key is allowed to add sites, but it can't remove one, give it a
weaker password, or say that a seed was replaced. A change dated after the year 2100 counts as the
oldest one, because otherwise a made-up date could win forever.

There's one case this doesn't cover. If you add the same site separately on two computers, the two
entries become one when the lists meet. A copy from before that can bring the site back after you've
removed it.

The connection to the device is slow and it doesn't have much room, so the copy is packed:

    "AKL1" | generation, 4 bytes | nonce, 12 bytes | ciphertext and tag

It's encrypted with the same key, over `allodial-key carried list 1|0|<generation>`. Inside is the
list's JSON as a zlib stream, padded with zeros to a multiple of 512 bytes. A hundred sites take
about 2 KB and there's room for 28 KB. The device writes a new copy next to the old one and only
switches over once it has all of it, so nothing is lost if you pull the cable halfway. Three wrong
PINs or a factory reset erase it along with everything else.

**If you lose the list,** add the same sites again. The first password for each comes back right
away. If you had changed one, change it again as many times and you'll get back to it.


## 4. Changing one

When you change a password the app makes the one for the next number, and it keeps the old one handy
until you've put the new one in at the site. It never uses a number twice for a site, even if you
remove the site from the list and add it again.

If you replace the everyday key on the app's Device page, all the everyday passwords need to be
changed, since someone who had the old key can still make the old ones. The list shows which sites
still have one. Device-only passwords aren't affected.

If you add seeds, the passwords you have keep working. The everyday key gets replaced as part of
that, so the everyday passwords should be changed, and you can change the device-only ones whenever
you like. The new ones need every seed.

If you replace a seed, both kinds change. As long as the device has the old seed, it can still make
the earlier device-only ones for you (`old` in the request, and the screen says so). It uses all the
old seeds it has, so if you've replaced several, the app first checks that they're the right ones
and tells you if they aren't.


## 5. The clipboard

When you copy a password, the app hands it out for 30 seconds and then stops, no matter which window
is in front. You'd think it could just empty the clipboard, but on Wayland a program can only write
to it after a click, and GNOME keeps its own copy that comes back when the program closes. GNOME
takes that copy immediately, so for the first half second the app doesn't give out anything. This is
tested on GNOME 50. It isn't tested on Windows, macOS or with other clipboard histories.


## 6. In the browser

The easiest way to lose a password is to type it into a site that only looks like the right one. The
extension compares the address before it fills anything in, so a fake site doesn't get it. If a site
takes the key itself, the extension signs in with that instead ([PROTOCOL.md](PROTOCOL.md) section
9). It does nothing until you click its button or press Ctrl+Shift+L, and then it can only see that
one tab. It can't see your other pages or use the network, and no part of it runs in the background.

It doesn't have the key or the list. It gives the address, as the browser reports it, to a helper on
your computer, and the helper only answers for that address. First it says which accounts there are,
and then it gives one password. For a device-only one you approve it on the device.

- If `shop.example` is in your list, it's also filled in at `login.shop.example`. That would be
  wrong for something like `github.io` or `co.uk`, where anybody can have a name below, so those
  only cover themselves, and a site above such a name doesn't cover what's below it. We know which
  names those are from a short list of our own and the [public one](https://publicsuffix.org/list/)
  that browsers use, which is included in this repository.
- The page has to use https, unless it's on your own computer.
- It fills in fields in the page itself. It won't fill in a frame, a hidden field, or a page that
  has moved on to another address in the meantime. It doesn't press the sign-in button for you.
- If you add a site from the browser, it gets the name from the address bar and you can't edit it
  there. Otherwise a fake site could talk you into typing the name of the real one.

It can still go wrong if you click through a certificate warning, or if a site lets strangers put
pages below its name and isn't on either list. A program running as you can read the everyday key
anyway.

The app's Device page connects it to the browsers it finds, and `python3 -m browser install` in
`host/` does the same. In Chrome, Chromium, Brave, Edge and Vivaldi, you then add the folder
`host/browser/extension` with Load unpacked. Firefox only takes it as a temporary add-on, which is
gone after a restart, until Mozilla has signed it.

For Tor Browser you have to use the command, and it only works on Linux. If it doesn't find Tor
Browser, give it the folder with `--tor-browser`. You load the extension as in Firefox, and then set
Run in Private Windows to Allow on its page in `about:addons`. The Tor Project advises against
adding any extension, because it can make your Tor Browser look different from everyone else's. This
one does nothing in a page before you press the button. We haven't measured whether a site could
notice it after that.

It's been tested in Brave 149, Chrome for Testing 151 and Firefox 162 on Linux, against pages made
to trick it, and in Tor Browser 16.0.4 at an onion address made for the test. It hasn't been tested
on real sites yet.

On Android there's an app that does this. It has one gap that the extension doesn't
([PHONE.md](PHONE.md) section 3).


## 7. What it does not do

- If you paste a password into **a fake site**, the site has it. It's only good for that one
  account, but you've lost that one until you change it. The extension wouldn't have filled it in
  (section 6).
- With **a stolen everyday key**, the thief can make every everyday password, including ones for
  sites you add later, until you replace the key and change the passwords. A password manager open
  on the same computer would have lost them all too.
- **A leaked password** doesn't tell anyone your other passwords or anything about the key, because
  there are hardened steps and a hash in between.
- If you have several seeds and **lose one**, you lose the passwords of both kinds, unless the seed
  is still on the device. Change them or save them before you let it go.
- You can't choose a password, and you can't put in one you already have.
