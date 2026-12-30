# Passwords on a phone

You'll want your passwords on your phone too. This is an Android app that makes the same ones as
your computer does ([PASSWORDS.md](PASSWORDS.md)) and fills them in. It can also sign in at sites
that take the key itself.

It needs Android 11 or later. It doesn't have permission to use the internet and doesn't use any of
Google's libraries. The code is in `phone/`.

There's no release yet. We've tested it on an emulator with Android 15 and the software device. On a
real phone, a Pixel 10 Pro with Android 16, we've connected it to a LilyGO T-Display over the cable.
We haven't tried syncing the list or filling in passwords there.


## 1. Connecting it

If you have a device that you set up on a computer, do this.

1. On the computer, go to **Device** and then **Add a phone**. The device asks for its PIN and makes
   an unlock secret for the phone, and the computer shows it as a QR code.
2. Scan the code with the phone.
3. Plug the device into the phone with a USB-C cable. The device proves that it made the secret, and
   then the app tells you to enter the PIN. After you've entered it and approved on the device's
   screen, the phone gets the everyday key.
4. The list of sites comes over the same cable, if the device has been at the computer since you
   last changed the list.

Somebody who sees the QR code can't get your passwords from it, because they'd need the device too.
But if they took a picture of it and later get hold of the device, the PIN alone won't stop them for
long ([THREATS.md](THREATS.md) section 2). If you think that happened, remove the phone on the
computer and add it again.

If the device's key doesn't open the list of sites it carries, the app stops and says so. Usually
that means a passphrase was mistyped on the device.

If the device stays dark on a USB-C to USB-C cable, turn the plug over at the device's end. A phone
only gives power to something that identifies itself as a USB-C device, which takes two small
resistors on the board, and some boards seem to do that in only one direction. With the LilyGO
T-Display and a Pixel 10 Pro it stayed dark one way and worked the other.

**A device with nothing on it** can be set up from the phone, if our software is on it already. Plug
it in and choose **Set up a new device**. It shows you the words of a new seed and asks you for a PIN,
and then it asks if this phone may have the everyday key. The seed is made on the device and the phone
never sees it. To put the software on a board you need a computer.

**Without a device** the phone can still sign you in and make your passwords. To make an account at
a site it needs the words of your seed each time (section 4). It can't replace the everyday key or
make a device-only password, and nothing carries the list for you. The app tells you this before you
choose it. There are two ways to do it.

If your seed is on a computer ([DESIGN.md](DESIGN.md) section 4), choose **Connect a phone** there and
enter the password of the seed. The computer shows a code, for two minutes at most. When the phone has
read it, say so on the computer, and it takes the code away and shows 12 characters that you type into
the phone. The code has the everyday key and your list in it, and it only opens with those characters.
Both are made for this one time.

If no computer has your key, you can type the words of your seed into the phone. It makes the everyday
key from them and forgets the words. The words can't tell it how often you've replaced that key, so it
asks if the key is in use anywhere. If you lost the computer it was on, the phone goes on with #16, as
a new computer does. If you still have the computer, take a code from it. Anyone who gets the words
can take all of your accounts, and a phone is a worse place to type them than a device, so only do
this if you have no other way. The app has its own keys for it, so that no keyboard learns the words.

After you change something on the phone or the computer, plug the device in there, and then plug it
in where the change should go ([PASSWORDS.md](PASSWORDS.md) section 3). The app tells you when the
device is missing something. Without a device, take a new code from the computer to bring its changes
to the phone. To take changes to the computer, save a copy on the phone and open it there.


## 2. What it keeps

The phone has the unlock secret if there's a device, the everyday key, and a note of which app belongs
to which site. If you use Allodial Drive, it also has the keys it gave to that app.
These are encrypted with a key in Android's keystore, which can be used for a minute after you open
the phone's lock with a finger, a face or its code. The list of sites is encrypted with the everyday
key, as it is on a computer, and has no passwords in it. None of this goes into Android's backups.

The app won't run on a phone that has no screen lock. It locks itself after a minute in the
background and as soon as the screen goes off, and it doesn't show up in screenshots. If you copy a
password, it's taken back after 30 seconds, or when the screen goes off.

Another app could try to get you to tap something here without knowing it, by drawing over the app or
by opening it right under your finger. From Android 12 on, other apps can't draw over it. A tap also
doesn't count until the app has been in front of you for a moment, or while anything covers it.

For a device-only password you need the cable and an approval every time. You can look at it or copy
it in the app, but it isn't filled in for you.


## 3. Filling in

When you tap a password field, Android asks the app, and the app shows one line. You unlock it and
pick an account, and until then it doesn't say anything about what's in your list.

In an app, you say once which site the app belongs to. Any app can call itself whatever it likes, so
after that we recognize it by its package and the certificate it was signed with. If the app shows a
web page inside itself, with Android's own web view, that only gets the password of the site you
picked for the app. If Android doesn't say which page it is, it gets nothing.

In a browser it goes by the address, with the rules in PASSWORDS.md section 6. That means trusting
the browser to tell the truth about the address, so we only accept browsers whose certificate we've
read from the maker's own copy. So far that's only Chrome. In any other browser you have to copy the
password.

You have to tell Chrome to ask, in its settings under Autofill services, with *Autofill using
another service*. Google says it works from version 135 on. Version 124 never asked when we tested
it.

There's one gap here that the desktop extension doesn't have. A page can contain a frame from
another site, for example an advertisement. Android only tells us the address of the outer page, and
the fields in the frame look like they belong to it. So a password for the outer site could be
filled into the frame and go to the other site. Copying the password from the app wouldn't help,
since you'd be pasting it into the same field.


## 4. Signing in with the key

A site that takes the key has a link for the phone. It opens the app, which tells you the site's
name and asks if you want to sign in there. If you say yes, the everyday key signs and the site
opens in your browser again, signed in. You don't need the device for this, even if you made the
account on the computer. If you have several browsers, the app asks which one it's for.

You can make a new account from the phone too. The app shows you the site's name and the number of
your everyday key, and then the owner key has to sign. If you have a device, you plug it in and
approve the account there, as you would on a computer. If you don't, you type the words of your seed,
the phone signs with them and forgets them again. That only works with one seed. The site gives you
five minutes for all this, so have the device or the words ready. After that you start again on its
page.

You still need the computer to change an account's contact address and to tell a site that you replaced
the everyday key. Until it's been told, it won't know the phone's new key.

Your browser's history keeps the answer that the app sent through it. Nobody can sign in with it, but
it shows which site it was for and your public key there.

We've tried this in Chrome on the emulator, and not yet in other browsers or on a real phone. How it
works and what can go wrong is in [PROTOCOL.md](PROTOCOL.md) section 9.


## 5. Passkeys

If you have a device, it can make and use passkeys for pages in Chrome on your phone, on Android 14 or
later. You plug it in each time. The phone can also make a weaker kind by itself, which opens for
whoever opens your phone. Both are described in [PASSKEYS.md](PASSKEYS.md), sections 7 and 8.


## 6. Allodial Drive and Messages

These two apps can ask this one for something. Drive gets the key it encrypts your files with, the one
that Allodial Suite gets on a computer, and Messages can have your device sign for a conversation. The
app shows you who asks and what for, and nothing happens until you say yes.

It only answers an app that has one of their two names and is signed with the same certificate as this
one. It looks at that before it asks you and again before it gives the answer. Any other app gets
nothing, and doesn't learn whether there's a key on this phone. What they can ask for is in
[PROTOCOL.md](PROTOCOL.md) section 14.


## 7. When it goes wrong

If you lose the phone, replace the everyday key on the computer, remove the phone there, and change
the everyday passwords. Until you do, anyone who can open the phone's lock has all of them. That
includes somebody who knows your lock code, and a program that you allowed to use Android's
accessibility service, because it can read the screen and press buttons. They can't get the owner
keys, the seed, the device-only passwords or the passkeys your device made, because those aren't on the phone.

It's the same if somebody takes the phone while the app is open, or a program has completely taken
it over. They can get the everyday key from memory, as they could on a computer.

If a password doesn't work at the site, choose It doesn't work under it. The app shows the other ones
that site could have, as on the computer ([PASSWORDS.md](PASSWORDS.md) section 4), and you say which
one worked.

Sometimes the app can't open what it keeps, for instance because you removed the phone's lock. Then
it offers to start over. Connect it again and it gets the sites back from the device.


## 8. Building it

`phone/build.sh` needs Android's build tools, platform 36, the NDK and a JDK. It doesn't use Gradle
and doesn't download anything. When it's done it checks the permissions, that no class uses the
network, and that every call exists on Android 11, or on 14 in the part that answers for passkeys.

```
phone/test.sh                  the tests that need no phone
phone/test.sh device PORT      with the software device
phone/build.sh                 build/release-unsigned.apk
phone/build.sh debug           for trying it, never for real passwords
```

To sign a release, set `KEYSTORE`, `KEY_ALIAS` and `KEYSTORE_PASS` (a file that holds the password).
Android only accepts an update signed with the same key, so if that key is lost, everyone has to
install the app again from scratch.
