# Bluesky accounts

When you make an account at Bluesky, its server gets the keys to it. That's why it's so easy. The
server signs your posts and you never see a key. It also means the server can lock you out or move
your account somewhere else, and so can anyone who breaks into it.

Bluesky is built on a protocol called AT, and its designers thought about this. Each account has a
record in a public directory that says which server it's at and which keys control it. There can be
up to five of those keys, in order, and a key can undo what the keys below it did for 72 hours. You
can put a key of your own at the top. Hardly anybody does, because then you have to keep that key
somewhere safe for years and still find it on the day you need it.

You already do that with your seed. So the device can make this key, and your words bring it back.
You go on using Bluesky the way you did. If the server ever turns on you, plug in the device and
take the account back.

The code is in `main/authority_plc.c`, `host/authority/plc.py`, `host/authority/atproto.py` and
`host/desktop/public.py`.


## 1. What it doesn't do

The server still signs your posts, so it can post as you until you've moved away from it. It also
has the only copy of your posts unless you saved them yourself. Bluesky lets you download them.

It only works if somebody notices. If the server changes the record and nobody looks for 72 hours,
the change stays. The app looks every few hours while it's open and tells you what it found, so
open it now and then. A server that wants your account could also shut you out without touching the
record. Then there's no deadline, and the device can sign the move whenever you're ready.

The directory is run by one organization today. It can't make up a change to a Bluesky account,
since every change is signed and the app checks them all from the first one on. But it could refuse
to take yours, or hide a new one from you. The app keeps the hash of the newest entry it was ever
shown, and warns you if that one is missing later. Some other servers sign with P-256, and the app
doesn't check those signatures. It tells you about the change all the same.

Everyone can read the record. They can see that your account has another key at the top and when it
was put there. They can't tell what kind of device it's on, and the key says nothing about your
other keys.

If you have several accounts, the directory could still work out that they're yours, because the
same address asks about all of them. The app can go through Tor to avoid that. It then takes another
way for each account and doesn't ask about them all at the same moment, unless you press Look now.
Someone who watches the directory for long enough could still guess it from the timing, because the
app starts and stops asking about all of them when you open and close it. On your own computer, the
file that says which accounts you protect isn't encrypted.
When you enter a name that ends in `.bsky.social`, the app looks it up at Bluesky. For a name at a
domain of your own it asks the domain first, so your internet provider can see that domain if you
don't use Tor.

This works for accounts whose number starts with `did:plc:`, which is nearly all of them. A few
people tie theirs to a web address instead (`did:web:`), and those have no such record.


## 2. The key

```
m / P' / w' / 5' / d0' / d1' / d2' / d3'        k, one for each seed

key  = k with one seed, TH("authority/v0/plc/multi", k1 || ... || kn) with several
```

The account's number goes into the path the same way as a context does ([DESIGN.md](DESIGN.md)
section 3), with the tag `authority/v0/plc/did`. That gives d0 to d3. The number is the whole text
`did:plc:` and the 24 characters after it. Your name at Bluesky isn't used, because you can change
that and the number always stays the same.

The key is on Bitcoin's curve, which the directory accepts. Each account gets another key, so two
accounts of yours don't show by their keys that they belong to the same person.

If you have several seeds, all of them go into it and all of them have to be on the device. It's
one key as far as the directory knows, so a set where two of three seeds are enough doesn't work
that way here. The device still knows its key from before you added a seed or replaced one, for as
long as it has the old seed. That's also so if you replaced two or three, one after the other. The
app then asks you to put the new key in the old one's place. The device looks for all of its old
keys in the record and they all go, even if this computer never knew about them.

[examples.json](examples.json) has examples with one seed and with three.


## 3. What the device signs

Every version of the record is called an operation. It holds the whole record, the hash of the
operation before it, and a signature by one of the keys that the one before it named.

To change something, the computer gives the device two operations. The first is the record as it is
now, with its signature, and the second is the record as it would be. The device doesn't take the
computer's word for what's different. It reads both, checks that the second one names the first
one's hash, and shows you every difference on its screen. That can be a new server, a new name or
another key in control. If nothing is different, then signing undoes whatever came after the first
one, and the screen says so.

It refuses in these cases. For the first three it always gives the same answer, because a program on
your computer could otherwise ask about any account and learn whether it's yours.

- Its own key isn't in the first operation, since the signature would be worth nothing.
- Its own key isn't at the top of the second one. It won't sign itself out.
- The new key would go in while the old one stays. If you replaced a seed because it was stolen,
  whoever has it could go on using the old key.
- The operation closes the account for good.
- There's anything in it that the device can't read or can't show in full. The directory allows
  more than the device does here, and about one operation in 3,000 we looked at was refused.
- It would take more than 30 screens to show. Nobody reads that much with care, and the T-Display
  runs out of memory at about 45. An undo is always short.

The device can't see the directory. It knows what changes from the first operation to the second,
but not whether the first one is still the latest. If a computer with malware on it gives the
device an older one, your change also undoes what the server did in the last 72 hours. The app
always asks the directory first.

`authority_get_plc_key` takes the account's number and returns the public key after you approve. If
the computer also gives it the record, as `from`, it returns which of the keys in there are its own
from before, as `earlier`.

`authority_sign_plc` takes the number, the two operations as `from` and `to`, and a commitment to
the computer's random number. After you approve it returns its own commitment, the public key and
the hash it is going to sign. Then `authority_signature` works as it does for everything else
([DESIGN.md](DESIGN.md) section 7), so the computer can tell that the device didn't hide anything
in the signature. The directory only takes ECDSA, and this is the ECDSA half of the same standard.

The standard lets a device choose how it makes its own nonce, but asks it to say how. Here it's what
libsecp256k1 does by itself, RFC 6979 with HMAC-SHA256. The computer's commitment `hc` goes in as
the additional data of its section 3.6, so the input is `key || m || hc`, 32 bytes each, with `m`
reduced modulo the order of the curve. Nothing else can put anything in that place. The key signs in
these two requests only, and neither takes additional data from the computer. Examples are in
`host/tests/vectors/ecdsa_device.json`.

The second signature that would survive a quantum computer isn't there, since the directory has no
place for it.


## 4. Putting the key there

Your device's key isn't in the record yet, so the first change has to be signed by the server. In
the app this is **Protect an account**, and it goes like this.

1. You enter your name at Bluesky. The app finds the number, gets the record and checks it, and
   makes sure that the record has the same name.
2. The device makes the key.
3. You enter your account's password, and a code if you've turned on a second step. The app sends
   them to the server that the record names and doesn't keep them. An app password isn't enough.
4. The server emails you a code, and you enter that too.
5. The server signs. Before the app sends this to the directory, it checks that the device's key
   was put at the top and that nothing else is different.

You won't need the password for this again. The other keys stay where they were, below yours, and
the server needs one of them to go on working. If your key is in the record already, say because
you did this on another computer, the device is enough.

A server usually has two keys and signs with the lower one. For the first 72 hours the upper one
could still undo this, and the app shows you until when.

If the device had a key in the record and somebody changed it in the last three days, the app
doesn't ask for your password. It shows you the change and offers to undo it. If the key was taken
out longer ago, look closely at the server's name before you enter the password.


## 5. When something changes

The app keeps the hash of the last version you've seen. If there's a newer one that your device
didn't sign, it tells you what's different and when the 72 hours are over.

Often it was you, because changing your name at Bluesky changes the record too. Then choose **It
was me**. If it wasn't, choose **Undo it**. The device signs the last version you knew, and
nothing after that counts any more. The server can try again, and you can undo that too,
but you'll want to move to another server at that point.

The 72 hours run for each change by itself. If somebody made one four days ago and another
yesterday, only the second can be undone, and the app says so and tells you where that leaves you.
It goes on showing the first one until you say it was you.

A server can also put something in the record that the device can't read, along with a change you
asked for. After that the device couldn't sign anything for the account any more. The app warns you
when that happens, and you should undo it even if the rest was your own doing.

The app doesn't sign anything on top of a change you haven't seen. If it comes across one while
giving the account a new key, it stops and shows you the change first.

The device can sign the move. The app can't do the rest yet, which is making the account at the new
server and bringing the posts over.


## 6. How well it's tested

We took 9,000 changes from the real directory, spread over more than three years, and the app could
read all but three of them. For 32 accounts we had it go through the whole history, and every hash
and signature was right.

Putting a key in, undoing a change and replacing a seed have only been tried with made-up accounts,
against a server and a directory that we wrote for the tests. The device was a T-Display that
approves by itself. Nobody has done it with a real account yet, so don't try it first with one you
care about.
