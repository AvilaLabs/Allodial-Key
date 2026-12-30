# Passwords from the seed

Most sites want a password, and that isn't going to change soon. The usual way to have a good one
for every site is a password manager, which keeps them all in a vault. Then you have to sync the
vault, back it up and keep it from being stolen. We make the passwords from the seed instead. The
same ones can be made again whenever you need them, so they don't have to be stored anywhere.

A password still isn't as good as signing in with a key ([PROTOCOL.md](PROTOCOL.md)), because the
site sees it every time you use it.

The code is in `host/authority/passwords.py`, `host/authority/sites.py` and, on the device,
`main/authority.c`. The computer asks the device with `authority_get_password`
([DESIGN.md](DESIGN.md) section 7). You use it from the app's Passwords page, or with `authority.cli
password SITE`.


## 1. Two kinds

An everyday password is made by your computer from the everyday key. That's convenient, but somebody
who gets into the computer can make every one of them.

A device-only password is made by the device, one at a time, after you approve it on the screen. It
comes from a branch of the seed that no computer is ever given. If somebody is in control of your
computer, they only get the ones you use while they're there. You have to get the device out each
time, so use these for your bank and other sites where it's worth the trouble.


## 2. How one is made

```
m / P' / w' ├── 1' / g' / s0' / s1' / s2' / s3' / n'     everyday
            └── 3' / s0' / s1' / s2' / s3' / n'          device only
```

The site's name goes into the path the same way as a context does ([DESIGN.md](DESIGN.md) section
3). It has a tag of its own, so a password never shares a key with a sign-in: `h =
TH("authority/v0/password/site", site)`, `si = be32(h[4i..4i+3]) & 0x7fffffff`. The number `n`
starts at 0 and goes up by one each time you change the password or add a second account at the
site. The highest is 1023.

The private key at the end of the path, 32 bytes, is `k`. With several seeds it's
`TH("authority/v0/password/multi", k1 || ... || kn)` over all of them in slot order, so you need
every seed. If you add seeds later, the passwords you already had are still made from the first
ones. The list says how many that is (section 3), and the request to the device carries it as
`seeds`.

To get the text, `TH("authority/v0/password/text", k || style || attempt)` is read as a big-endian
integer, and its last digits in base 58 are the password, most significant first. The alphabet is
Bitcoin's, which leaves out `0`, `O`, `I` and `l`. Many sites insist on a capital, a small letter
and a digit, so `attempt` starts at 0 and goes up by one until the text has all three. `style` and
`attempt` are one byte each.

| Style | Looks like | Strength |
|---|---|---|
| 0, long | `YnHgHq-QgeQHi-m7Y1aY`, 18 digits in three groups | 105 bits |
| 1, plain | `o4EdszPBwfnjiXjF`, 16 digits | 93 bits |
| 2, symbol | `pFkRkM7pgYtNZU6!`, 15 digits and a `!` | 87 bits |

Use plain if the site won't take dashes, and symbol if it wants a symbol and won't take more than 16
characters. If a site wants fewer than 16 characters, or has some other rule that none of the three
fit, we can't make a password for it.

We could add another style, but these three can never change, because that would change every
password that was made with them.

The site's name is its address in small letters without a leading `www.`, by the rules for a
context. Letters outside ASCII are written the way DNS writes them (`xn--...`). Programs disagree on
what name a few of those letters give, so five are refused. They are `ß`, its capital, the Greek `ς`
at the end of a word, and two that can't be seen.

[examples.json](examples.json) has examples of both kinds, with one seed and with three.

Bitcoin has a standard for making passwords from a seed, BIP85, and we took the idea from there. We
didn't use it as it is. It derives them from the master key, so you'd need the device for every
password. It also tells them apart only by a number, and if you lost the list you wouldn't know
which number went with which site.


## 3. The list of sites

To make a password again you need the name of the site, the kind, the style and the number. You
could remember those, but the app keeps a list so you don't have to. It also has what you sign in
with at each site. [Passkeys](PASSKEYS.md) are kept in the same list.

There are no passwords in the list, but it shows where you have accounts, so the file is encrypted.
The key for that comes from the everyday branch at `m/P'/w'/1'/g'/l0'/l1'/l2'/l3'`, with the words
of `TH("authority/v0/password/list", "")`, and the cipher is ChaCha20-Poly1305. The generation is
written outside in the clear, because the app has to know which everyday key opens the file. The
size is rounded up so that it doesn't say much. Another computer can open
the file once it has the everyday key, and if it was made with an earlier key, the app asks the
device for that one.

**The device carries it.** You'll want the same list on all your computers and your phone. There's
no server to sync it, so the device takes it from one to the next. It keeps one encrypted copy
(`main/list_store.c`), without opening it. When you unlock the device at a computer with the app
open, or at a phone, the two lists are merged and both keep the result. You don't have to approve
anything, and the app tells you when the device is missing something.

**When a site was changed on both sides,** the later change is kept, but later doesn't always mean
right. Say you change a password on your laptop, and before the two have synced you give the same
site another name on your desktop. The desktop's version is the later one, and it still has the old
password. The numbers show that something is missing here, since the laptop's password has a higher
number than the one the desktop knew. So the merged entry keeps both passwords and looks like one
you're in the middle of changing, with the new one and the one before. You try them at the site and
say which one it has. If there are more than two, the others go beside it with "(2)" behind the
name, as described below.

Once you've said which one is right, the list also remembers that the other one isn't, as a removed
entry with the date of the version you answered for. An old copy with that version can then be merged
as often as you like without the question coming back. If another computer set that same password
itself, its version has another date and you're asked again.

An app from before this was added can read these lists and shows such an entry as one that's being
changed. It still merges by date alone, so it can lose a password until you update it.

The device has room for 28,608 bytes, which is somewhere between 700 and 1,000 sites. When the list
gets longer than that, the device keeps the older one it has. The Passwords page says so and tells
you about how many sites fit. The app keeps the whole list on your computer, but only there, so keep a
copy of it (under Backup). Each computer goes on with a list of its own then.

Allodial Suite can show the list too, and keep a sealed copy of up to 44,000 bytes
([PROTOCOL.md](PROTOCOL.md) section 13). It gets no passwords.

Writing to flash memory wears it out, so the device takes 20 changes right away and then one every
ten minutes. A change that has to wait goes over the next time.

If you replaced the everyday key on another computer, the device's copy is encrypted with the newer
key, and the app offers to get that key first. Anyone the device was ever unlocked for could have
put that copy there. So the app only takes the new key if it really opens the copy, and never one
more than 64 numbers ahead.

If the device's key doesn't open the copy, the app leaves it there and tells you. The likely reason
is that you mistyped your passphrase, which gives you a different key and different passwords with
no other warning. The copy is only written over if you say so.

Two computers must not give the same number to different everyday keys. So a new key goes past the
number on the list the device is carrying, and the app puts the list back on the device with the new
number right after. If you pull the cable in between, the app tells you to sync again before you
replace the key anywhere else. If it happens anyway, no password is lost, because the list doesn't
go by the number alone. Before a new key counts, the app first takes over everything the list on the
device has, so a computer that switches off in the middle has it too.

You may have replaced the everyday key because somebody stole it, and they could use the old one to
make up a list. So a copy made with an earlier key can add sites, but it can't change anything about
one you have already. If such a copy says that a site got another password, the app can't know
if that was you on another computer, so it shows both. The one from the copy has "(2)" behind the
name. The same happens if you gave a site a new password on a computer that didn't have the new key
yet. These two are never put into one entry, or a thief's password could end up as the new one of a
site you use. When your computers have synced, the "(2)" goes away if the entry itself has that password. If
it stays, one of the two is what the site has, and you can remove the other. A site you removed in
the meantime can come back this way. A copy from an earlier key also can't fill up your list,
because once the device's copy is half full the app adds nothing more from one.

To know which of two changes came later, each one is dated in `changed`. The date starts with the
number of the everyday key you had when you made the change, and the time on the clock comes after
that. So whatever you do with a new key counts as later than anything done with an old one. Somebody
who stole the old key can write any time they like, and it still comes before. A computer's clock can
be wrong too, so a change is always dated later than the version it replaces, whatever the clock
says.

If the list on your computer is damaged, the app doesn't write over it. It takes the list from the
device, or from a copy you open, and puts the damaged file aside as `sites.damaged`. It tells you
so, because whatever you changed after that list was made is missing. If you replace your everyday
key while the list is damaged, the app does the same. You may be replacing it because somebody has
it, and that can't wait for a file.

Somebody who has the everyday key you use now can change the whole list, and what they did to it
stays when you replace the key. They could remove your sites, or write in so many removed ones that
the device has no room for the rest. A copy you made before has your sites, and since they are only
names, you can also add them again.

If you add the same site separately on two computers, the two entries become one when the lists
meet. After that, a copy from before can bring the site back once you've removed it. We haven't
fixed that. If you add two different accounts at one site that way, both start with number 0 and so
they get the same password. The list shows both, and changing one of them fixes it.

**Seeds that were added or replaced.** Your passwords don't change by themselves when you add a seed
or replace one. For each password, the list says how many seeds it was made from, counting from the
first, as `seeds`. It also has a mark of the key that made it, as `of`. For an everyday password
that is the first 6 bytes of `SHA256(k)`, where `k` is the key this list would be encrypted with
under that everyday key. For a device-only one it's the first 6 bytes of the SHA256 of the marks the
device gives for those seeds, one after the other. The app compares the mark with what you have now.
That's how it knows which passwords came from a replaced key or seed, and if the right one is gone
it tells you so, where it would otherwise give you a wrong password. The device always gives an
everyday key with one part for each seed it has, and the app uses as many of the first parts as it
needs.

**The copy on the device.** The connection is slow and the device doesn't have much room, so its
copy is packed:

    "AKL1" | generation, 4 bytes | nonce, 12 bytes | ciphertext and tag

It's encrypted with the same key, over `allodial-key carried list 1|0|<generation>`. Inside is the
list's JSON as a zlib stream, padded with zeros to a multiple of 512 bytes. A hundred sites take
about 2 KB and there's room for 28 KB. The device writes a new copy next to the old one and switches
over once it has all of it, so nothing is lost if you pull the cable halfway. Three wrong PINs or a
factory reset erase it along with everything else.

**Copies.** Your words bring back every key, but not this list, so you should have a copy of it
somewhere. The Passwords page has two ways to make one, under Backup, and it says how many sites
aren't in any copy yet. Your words open all of them, so it doesn't matter much who finds one.

You can pick a folder, for example on a USB stick or one that syncs to a server. The app then saves
a new copy there after every change, also when the browser extension adds a site. If the folder
isn't there because you've unplugged the stick, it tries again the next time you open the page.
Whoever runs the folder sees that the file belongs to Allodial Key, how large it is, when it changes
and the number of your everyday key. So they learn about when you sign up for things and how often
you replaced that key, but not where you have accounts. If you start over with an empty list, the copy of the old one
stays and the new list gets a file of its own. The same goes if the file in the folder isn't the one
the app wrote there last.

You can also print it. The app makes a PDF with the packed form from below in QR codes, and a page
has room for about a hundred sites. To get the list back, take a photo of each page and open the
photos in the app, or open the PDF itself if you still have it. A photo that's blurred or taken from
far away won't work, and the app tells you how many codes it's missing. We've tested this with
computed photos, tilted, dim and noisy, and not with a real printer and camera yet. The paper only
has what was in the list on that day.

A copy opens with the words you had when it was made. If you've replaced a seed since, the new words
don't open it, so the app stops counting it and you should make another.

**If you lose the list** and have no copy, add the same sites again. The first password for each comes back right
away. If you had changed one since, choose It doesn't work at that site. The app then shows the ones with
later numbers too (section 4).


## 4. Changing one

When you change a password, the app makes the one for the next number and keeps the old one handy
until you've put the new one in at the site. It never uses a number twice for a site, even if you
go back to the old password, or remove the site from the list and add it again. When two lists are
merged, the highest number that either of them ever used counts. Numbers go up to 1023. You won't get
there, but somebody with your everyday key could write that number into the list, and then the app
picks any that is free.

**When a password doesn't work,** the list and the site don't agree. Perhaps you changed it on a
computer that never synced, or you said a change was done and the site hadn't taken it. Choose It
doesn't work, and the app shows the other passwords this site could have. Every one of them can be
made again, because nothing goes into them but your keys, the name of the site, the kind, the style
and the number. First come the ones the list still knows of for that site, then every number up to
the highest one used there, with each key and in each style, and after those the numbers that
come next. You see five at a time and can ask for more. A device-only one is made when you ask for
it, and you approve it on the device each time.

The app doesn't try any of them for you. It can't talk to the site, and a site may lock you out after
too many wrong passwords, so try them one at a time. When one works, say so, and the list keeps it.
If none does, have the site reset your password and choose Change password.

Some changes to your keys mean that you have to change passwords too. If you replace the everyday
key because it was stolen, whoever has it can still make all the old everyday passwords. The list
shows which sites still have one. If you lost the computer and the device together, a new computer
can't know how many everyday keys there had been. It then skips to #16 when you replace the
key, so that it doesn't hand out one the thief already has. Device-only passwords aren't affected.

If you add seeds, the everyday key is replaced as part of that, so the everyday passwords should be
changed. The device-only ones keep working and you can change them whenever you like. The new ones
need every seed.

If you replace a seed, both kinds change. As long as the device has the old seed, it can still make
the earlier device-only ones for you (`old` in the request, and the screen says so). It uses all the
old seeds it has, so if you've replaced several, or the same one twice, the app first checks that
they're the right ones and tells you if they aren't.


## 5. The clipboard

When you copy a password, you have 30 seconds to paste it. After that the app stops giving it out.

You'd think it could just empty the clipboard. On Wayland a program can only write to it after a
click, and GNOME keeps its own copy that comes back when the program closes. GNOME takes that copy
immediately, so for the first half second the app doesn't give out anything. We've tested this on
GNOME 50. It isn't tested on Windows, macOS or with other clipboard histories.


## 6. In the browser

The easiest way to lose a password is to type it into a site that only looks like the right one. A
browser extension can prevent that, because it compares the address before it fills anything in. If
a site takes the key itself, the extension signs in with that ([PROTOCOL.md](PROTOCOL.md) section
9).

The extension does nothing until you click its button or press Ctrl+Shift+L, and then it can only
see that one tab. It doesn't have your key or your list, and it can't use the network. It gives the
address of the page, as the browser reports it, to a helper on your computer. The helper says which
accounts you have there and gives out one password. If you have more than one account, you pick. For
a device-only one you approve it on the device.

If `shop.example` is in your list, it's also filled in at `login.shop.example`. That would be wrong
for something like `github.io` or `co.uk`, where anybody can have a name below. Those only cover
themselves, and a site above such a name doesn't cover what's below it. We know which names those
are from a short list of our own and the [public one](https://publicsuffix.org/list/) that browsers
use, which is included in this repository.

The page has to use https, unless it's on your own computer. The extension fills in fields in the
page itself and leaves alone frames, hidden fields, and a page that has moved on to another address
in the meantime. It doesn't press the sign-in button for you. If you add a site from the browser, it
gets the name from the address bar and you can't edit it there. Otherwise a fake site could talk you
into typing the name of the real one.

It can still go wrong if you click through a certificate warning, or if a site lets strangers put
pages below its name and isn't on either list. A program running as you can read the everyday key
anyway.

**Adding it.** The app's Device page connects it to the browsers it finds, and `python3 -m browser
install` in `host/` does the same. In Chrome, Chromium, Brave, Edge and Vivaldi, you then add the
folder `host/browser/extension` with Load unpacked. Firefox only takes it as a temporary add-on,
which is gone after a restart, until Mozilla has signed it.

For Tor Browser you have to use the command, and it only works on Linux. If it doesn't find Tor
Browser, give it the folder with `--tor-browser`. You load the extension as in Firefox, and then set
Run in Private Windows to Allow on its page in `about:addons`. The Tor Project advises against
adding any extension, because it can make your Tor Browser look different from everyone else's. We
haven't measured whether a site could notice this one after you press the button. Before that it
does nothing in a page.

We've tested it in Brave 149, Chrome for Testing 151 and Firefox 162 on Linux, against pages made to
trick it, and in Tor Browser 16.0.4 at an onion address made for the test. It hasn't been tested on
real sites yet.

On Android there's an app that does this. It has one gap that the extension doesn't
([PHONE.md](PHONE.md) section 3).


## 7. What it does not do

You can't choose a password, and you can't put in one you already have.

If you paste a password into a fake site, the site has it. Your other accounts are fine, because one
password doesn't tell anyone the others or anything about the key. The extension wouldn't have
filled it in (section 6).

Somebody who steals the everyday key can make all your everyday passwords, including ones for sites
you add later, until you replace the key and change them. That's about the same as somebody getting
into an open password manager.

If you have several seeds and lose one, you lose the passwords of both kinds, unless the seed is
still on the device. Change them or save them before you let it go.


## 8. Coming from another password manager

Your old passwords can't be brought over, because ours are made from the seed. You have to change
the password at each site once, and the app keeps track of that for you.

Export your passwords from the old app or browser as a CSV file and choose Move from another app on
the Passwords page. The app takes the address of each site and the name you sign in with, and
ignores the rest of the file. It reads what Chrome, Firefox, Safari, Bitwarden, 1Password, LastPass,
KeePassXC and Proton Pass write. We wrote the tests from how those files are described, and haven't
tried an export from each of them. The export has all your old passwords in plain text, so the app
offers to delete it for you.

Then you go through the sites. For each one the app makes the new password and opens the page where
you change it. Many sites have that at a fixed address, `/.well-known/change-password`, and the app
opens it in your browser without asking the site anything itself. You sign in with the old password
from your old app and put in the new one. When you say that the site has it, it's a site like all
the others. You can stop at any time and go on another day, but keep the old app until you're
through.

The sites that are still waiting are kept in `moving.sealed`, encrypted like the list. That file
stays on this computer. The device doesn't carry it and it isn't in the copies.
