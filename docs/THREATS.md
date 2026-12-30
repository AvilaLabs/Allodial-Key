# Threats

This goes through what happens if something of yours is stolen, or if somebody gets into your
computer.

There are two kinds of keys. The owner keys decide who an account belongs to. They come from your
seed and stay on the signing device, a small board that isn't used for anything else. The everyday
key is on your computer and phone. It signs you in and makes your everyday passwords, but it can't
change the owner. If somebody gets the everyday key, you use the device to replace it. If they get
the seed, they can take your accounts.

Nobody outside the project has reviewed any of this yet. The inbox is covered separately in
[INBOX.md](INBOX.md) section 4.


## 1. Stolen computer

Say someone steals your laptop. If it was off or locked, the everyday key is encrypted with your
login password, so they have to get past that first.

If it was unlocked, they can sign in as you. At a site that uses the key they can't take the account
away from you, because that needs the device. You use the device to give the site a new everyday
key, and it stops accepting the old one. They can also make the passwords that come from the
everyday key, and somebody who has your password to a site can usually change it, so change those as
soon as you can. It's the same with a phone.

If you connect a phone to a computer that has the seed itself, the everyday key goes across in a code
on the screen. Somebody could take a picture of it, or a camera in the room could. The code is
encrypted with 12 characters that the computer only shows once the code is gone. There are 2^60 ways
to choose them, and each try takes 300,000 rounds of HMAC-SHA512. One RTX 4090 does about 10,000 tries
a second, going by a published benchmark, so on average it would take 1.8 million years. With a
million of those cards it's close to two years, and about 7 TWh of electricity. If somebody
could have seen both the code and the characters, they have the everyday key. The page has a button to
make a new one.

Even from a locked laptop they can find out which sites you use the key with, which Bluesky accounts
you protect and what you called your other computers, since those files aren't encrypted. The list
for your passwords is. A key could also end up on the disk if the app
crashes, or if the system runs short of memory while the key is in use. Encrypting the whole disk
covers both. If you told the app to keep its keys in plain files (`--store files`), then disk
encryption is the only thing protecting them.

If you don't have a device and the seed itself is on the laptop, they get that too, encrypted with
your password. They can try passwords for as long as they like. Each try is slow, but a short or
common password will still be found. Erasing the seed later doesn't help if they already have a copy
of your files, or an old backup.


## 2. Stolen device

Say someone steals your device. They need the PIN to use it, and it erases itself after three wrong
ones. It also won't check a PIN until it gets a secret that's stored on your computer or phone, so
with only the device they can't even start guessing. They can see how many computers and phones have
such a secret, because the device names each one by a random number when somebody plugs it in.

It's different if they take your computer too, and it was unlocked. Now they have the secret. The
device still only gives them three tries, but someone who knows how could copy the contents of its
memory chip to another machine, where nothing counts the tries. A six-digit PIN only has a million
possibilities. A computer can go through all of them in about half an hour.

The chip can encrypt its memory, which would prevent this. Once that's turned on it can never be
turned off, so we've left it off for now ([DESIGN.md](DESIGN.md) section 9). If you lose both at
once, assume they'll get your seed, and replace it before they do.


## 3. Tampered device

Suppose someone has your device for a few minutes and then gives it back. The boards are open, so
anybody can put their own software on one. It would look the same as before, and it could save your
PIN and seed the next time you use it. We don't have a way to detect that yet.

They could also give you a different board that looks like yours. Your computer can catch that one.
When you set up the device, it made a secret that it shares with the computer, and now it has to
prove that it knows the secret before the app tells you to enter your PIN. A fake can't, so the app
warns you. The fake can still show you a PIN screen, so look at the computer first.

Somebody determined can get around this. If they still have your real device, the fake can pass the
question on to it and pass the answer back. Then they see your PIN as you enter it, and the real
device unlocks for them that one time. They could also have copied what the proof is made from out
of the memory chip. There's no check the first time you set up a device, because there's no secret
yet, and none when you use QR codes in place of a cable, because you'd have to hold up extra codes
every time. With QR codes you also wouldn't notice a fake that says it's already unlocked. Keep the
device somewhere other people can't get to it, like the paper with your words.


## 4. Malware

Malware on your computer gets the everyday key and anything you type. It can't get the owner keys,
because the device never gives them out. What it can do is ask the device to sign something and hope
that you press the button.

That's why the device has its own screen. It shows you what you're about to sign, and malware on the
computer can't change what it says. The one thing you couldn't check that way is a key. If you
signed up for a site and the malware put its own key in place of yours, all you'd see is a different
long number. So the device doesn't take keys from the computer. It writes the whole message itself
and puts its own keys in.

You do have to trust the software on the device. Every signature has a random number in it, and
dishonest software could use that to give away the seed a little at a time. When the owner signs,
the computer helps choose the number, so it would notice. Passkeys don't allow for that.

Look at the number too when you replace an everyday key. The device shows `generation: #g`, and it
should be one more than the last, or up to 16 on a new computer. Malware could ask for #1000 instead. The
number can only go up, and at 1023 it ends. If you approve that, the sites you already use refuse
the new key, because they take at most 64 more at a time. Accounts you make after that start with that
number, and there you can't replace the key many times more ([PROTOCOL.md](PROTOCOL.md) section 5).

The device doesn't ask you about everything. It carries your encrypted list of sites from one
computer to the next, and while it's unlocked, malware can erase that list or put back an old one.
Your other computers bring back what they know the next time you plug it in.

If you don't have a device and keep the seed on your computer, malware only has to wait until you
type the password. Then it has the seed and all of your accounts. You can move to a device later,
and the app makes sure it has new words. It can only move the accounts it knows about, and any
others stay with the old words. If somebody already has the old ones, it comes down to which of you
gets to each site first.


## 5. Stolen or lost seed

Somebody who has your seed can do everything you can. You'd replace it with a new one at each site,
and you have to get there before they do. It's the same as when someone finds the words for your
Bitcoin wallet.

You can use several seeds so that you don't depend on one, for example three where any two can act
as the owner. Someone who finds one of them can see which accounts are yours, but that's all, and
you have time to replace it. For this to help you have to keep them apart. If all three are on one
device, somebody who breaks into it has all three.

A site doesn't know that you've replaced a seed until you tell it, and it keeps accepting the old
one until then. Keep the old seed on the device until you've told every site, or you could lose the
account at one you missed. The computer has the list, and `swap-all` shows you which are left.

If you lose the device, the words give you all of your keys back. You may have to add your sites to
the list again. If you lose the words, replace the seed while the device still works. If you lose
both, the accounts are gone and nobody can reset them for you. If you use a passphrase, forgetting
it is the same as losing the words. Typing it wrong doesn't give you an error, just different keys.


## 6. Sites

A site that uses the key only has your public keys, so someone who copies its database can't sign in
as you. If you gave the site an address for notices, they get that.

A phishing site doesn't get anything it can use either. Each signature is made for one site's name,
and the app only sends it to that site. Passkeys work the same way. Passwords don't, and you can
still be tricked into giving one to the wrong site. With both of them, if the site resets accounts
by email, someone who gets into your email can get in anyway.

You can tell a site to allow no way in but your keys, if it offers that
([PROTOCOL.md](PROTOCOL.md) section 5). Then a stolen password or a taken email address is no longer
enough. But if you lose your words, the site can't help you either, and you have only its word that it
keeps to this. If you add your key to an account that had a password, whoever knows that password can
take the key off again for the first 30 days. So change the password first if you aren't sure of it.

There's a problem with sign-in links that we haven't solved. The link sends your browser to the app,
at an address on your computer that's always the same. If you share the computer, somebody else's
program could be waiting there and get the request. It can't sign it, but it can see where you're
signing in, or show you a page of its own. When a site or a program asks for an encryption key, it could
also answer with one of its own, and it could then read what gets encrypted with it. The one who asks
has to check for that ([PROTOCOL.md](PROTOCOL.md) section 12). The browser extension doesn't use that address, so it's
the better choice on a shared computer. When the app opens a site for you, the address is also in
the list of running programs for a moment, where other users of the computer can read it. The
extension does rely on the browser, and a browser that's been taken over could sign you in without
asking. If you use Allodial Suite, a program that you once gave its encryption key to can also ask for
your list of sites, though not for the passwords ([PROTOCOL.md](PROTOCOL.md) section 13). On a Mac, the app also can't tell when a request comes from another user, so read what it
says before you approve it.


If you connect a program or a site that encrypts, the answer with its key goes through your browser,
and the browser can keep the address it came with in its history. The answer is sealed, and only the
program that asked can open it. But the seal is made on the curve, so somebody who has a copy of your
browser's history and a quantum computer could open it one day. You can clear the history after you've
connected something ([DESIGN.md](DESIGN.md) section 8).


## 7. Privacy

Two sites can't tell from your keys that you're the same person, because each one gets a different
key. They might still be able to tell from your IP address, or because you gave them both the same
email address.

The timing can give it away too. If you replace your key at twenty sites in one evening and those
sites compare notes, it's not hard to guess that the twenty accounts belong together. The app can
spread it over about a week and use a separate Tor route for each site. If the key was stolen you
don't have a week, so tell them all at once. Passwords have the same problem, since you change them
by hand at each site.

The everyday key has a number, which goes up by one when you replace it, and it's the same number at
every site. Most people will be at a low one, so it doesn't say much, but if you've replaced yours
eleven times, two sites could tell that by comparing.

A site can also see how many seeds your account has and how many of them have to sign. If you use an
unusual number, that makes you easier to recognize.

Bluetooth is off unless you turn it on. While it's on, anyone nearby can tell that you have a
device. Somebody who records the connection and can break the P-256 curve one day could read at
which sites you used it and what you approved. The keys and passwords that cross it are sealed a
second time without any curve ([DESIGN.md](DESIGN.md) section 7), so those stay closed. A program on
your computer can recognize your device while it's unlocked and ask whether a passkey was made by
it, and a web page may be able to tell that the app is running. The browser extension for passkeys
answers sites in the browser's own words, but it doesn't behave exactly like the browser, so a site
that tries can probably tell that you have one. If you move your everyday key by QR code, it's shown
on the screen, where a camera could pick it up.
