# Passwords on a phone

This is an Android app that makes the passwords of [PASSWORDS.md](PASSWORDS.md) on your phone and
fills them in. It can also sign in at sites that take the key itself. It doesn't have permission to
use the internet and doesn't use any of Google's libraries. You need Android 11 or later. The code
is in `phone/`.

There's no release yet. It's been tested on an emulator with Android 15 and with the software
device. On a real phone, a Pixel 10 Pro with Android 16, we've connected it to a LilyGO T-Display
over the cable, but syncing the list and filling in passwords haven't been tried there.


## 1. Connecting it

You have to set the device up on a computer first.

1. On the computer, go to **Device** and then **Add a phone**. The device asks for its PIN and makes
   an unlock secret for the phone, and the computer shows it as a QR code.
2. Scan the code with the phone.
3. Plug the device into the phone with a USB-C cable. The device proves that it made the secret, and
   only then does the app tell you to enter the PIN. After you've entered it and approved on the
   device's screen, the phone gets the everyday key.
4. The list of sites comes over the same cable, if the device has been at the computer since you
   last changed the list.

If the device stays dark on a USB-C to USB-C cable, turn the plug over at the device's end. A phone
only gives power to something that identifies itself as a USB-C device, which takes two small
resistors on the board, and some boards seem to do that in only one direction. With the LilyGO
T-Display and a Pixel 10 Pro it stayed dark one way and worked the other.

If someone sees the QR code, they don't have your passwords. The code is only half of what unlocks
the device, so they'd still need the device and its PIN. The everyday key itself is never shown on a
screen.

After you change something on the phone or the computer, plug the device in there, and then plug it
in where the change should go ([PASSWORDS.md](PASSWORDS.md) section 3). The app tells you when the
device is missing something.


## 2. What it keeps

| File | Holds | Encrypted with |
|---|---|---|
| `secrets` | the unlock secret, the everyday key, which app belongs to which site | a key in Android's keystore, usable for a minute after you open the phone's lock with a finger, a face or its code |
| `list` | the sites, no passwords | the everyday key, as on a computer |

Neither of them goes into Android's backups. The app won't run on a phone that has no screen lock.
It locks itself after a minute in the background and as soon as the screen goes off, and it doesn't
show up in screenshots. From Android 12 on, other apps can't draw over it. If you copy a password,
it's taken back after 30 seconds.

For a device-only password you need the cable and an approval every time. You can look at it or copy
it in the app, but it isn't filled in for you.


## 3. Filling in

When a password field is in front, Android asks the app, and the app shows one line. It doesn't say
anything about what's in your list until you've unlocked it and picked an account.

- **In an app,** you say once which site the app belongs to. After that it's recognized by its
  package and the certificate it was signed with, because any app can call itself whatever it likes.
  A browser that doesn't say which page it's on gets nothing.
- **In a browser,** it goes by the address, with the rules in PASSWORDS.md section 6. That means
  trusting the browser to tell the truth about it, so we only accept ones whose certificate we've
  read from the maker's own copy. So far that's only Chrome.
- You have to tell Chrome to ask, in its settings under Autofill services, with *Autofill using
  another service*. Google says it works from version 135 on. Version 124 never asked when we tested
  it. It does work in a page that an app shows with Android's own web view.

There's one gap here that the desktop extension doesn't have. A page can contain a frame from
another site. Android only tells us the address of the outer page, and the fields in the frame look
like they belong to it, so a password for the outer site could be filled into the frame and go to
the other site. This matters if a site shows something from strangers near its sign-in, such as an
advertisement. Copying the password from the app wouldn't help, since you'd be pasting it into the
same field.


## 4. Signing in with the key

A site that takes the key has a link for the phone. It opens the app, which tells you the site's
name and asks if you want to sign in there. If you say yes, the everyday key signs and the site
opens in your browser again, signed in. You don't need the device for this, even if you made the
account on the computer. If you have several browsers, the app asks which one it's for.

We've tried this in Chrome on the emulator, and not yet in other browsers or on a real phone. How it
works and what can go wrong is in [PROTOCOL.md](PROTOCOL.md) section 9.

To make a new account you still need the computer and the device. The same goes for telling a site
that you replaced the everyday key, and until it's been told it won't know the phone's new key.


## 5. When it goes wrong

- **If the app can't open what it keeps,** for instance because you removed the phone's lock, it
  offers to start over. Connect it again and it gets the sites back from the device.
- **If you lose the phone,** replace the everyday key on the computer, remove the phone there, and
  change the everyday passwords. Until you do, anyone who can open the phone's lock has all of them.
- **If someone knows your lock code,** they can open the app.
- **If the phone is taken while the app is open,** or a program has completely taken it over, they
  can get the everyday key from memory, as they could on a computer.

The owner keys, the seed and the device-only passwords aren't on the phone, so they can't be taken
from it. What [THREATS.md](THREATS.md) says about losing the everyday key applies to the phone too.


## 6. Building it

`phone/build.sh` needs Android's build tools, platform 36, the NDK and a JDK. It doesn't use Gradle
and doesn't download anything. When it's done it checks the permissions, that no class uses the
network, and that every call exists on Android 11.

```
phone/test.sh                  the tests that need no phone
phone/test.sh device PORT      with the software device
phone/build.sh                 build/release-unsigned.apk
phone/build.sh debug           for trying it, never for real passwords
```

To sign a release, set `KEYSTORE`, `KEY_ALIAS` and `KEYSTORE_PASS` (a file that holds the password).
Android only accepts an update signed with the same key, so if that key is lost, everyone has to
install the app again from scratch.
