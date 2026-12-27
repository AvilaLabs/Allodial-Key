# Passwords on a phone

An app for Android that makes the passwords of [PASSWORDS.md](PASSWORDS.md) on
the phone and fills them in, and signs in at sites that take the key itself.  It has no permission to use the internet, needs
Android 11 or later, and uses no library of Google's.  The code is in `phone/`.

**State.**  It is tested on an emulator with Android 15 and against the software device.  On
a Pixel 10 Pro with Android 16 it has been connected to a LilyGO T-Display over the
cable.  Syncing the list and filling in have not been tested on a real phone, and there is
no release.


## 1. Connecting it

The device has to be set up on a computer first.

1. On the computer, **Device**, then **Add a phone**.  The device asks for its PIN
   and makes an unlock secret for the phone.  The computer shows it as a QR code.
2. The phone reads the code.
3. The device goes into the phone with a USB-C cable.  It proves that it made the
   secret, and the app says to enter the PIN only then.  After the PIN and an
   approval on its screen, it gives the phone the everyday key.
4. The list of sites comes over the same cable, if the device was at the computer
   since the list was last changed.

**The cable.**  If the device stays dark on a USB-C to USB-C cable, turn the plug
over at the device's end.  A phone gives power only to something that says it is a
USB-C device, which takes two small resistors, and some boards seem to do that for
one way round only.  The LilyGO T-Display stayed dark on a Pixel 10 Pro one way and
worked the other.

A camera that sees the first code gets no password.  The code holds half of what
unlocks the device, and the device and its PIN are still needed.  The everyday key
itself is never shown on a screen.

**After a change**, on the phone or on the computer, the device carries it to the
other: plug it in where the change was made, then where it should arrive
([PASSWORDS.md](PASSWORDS.md) section 3).  The app says when the device lacks something.


## 2. What it keeps

| File | Holds | Sealed by |
|---|---|---|
| `secrets` | the unlock secret, the everyday key, which app belongs to which site | a key in Android's keystore, usable for a minute after the phone's lock was opened with a finger, a face or its code |
| `list` | the sites, no passwords | the everyday key, as on a computer |

Neither goes into Android's backups.  A phone without a screen lock is refused.
The app locks after a minute in the background and as soon as the screen goes off,
and its window stays out of screenshots.  From Android 12 on, no other app can draw
over it.  A copied password is taken back after 30 seconds.

Device-only passwords take the cable and an approval each time.  They can be
shown or copied in the app, and are not filled in.


## 3. Filling in

Android asks the app when a password field is in front, and the app shows one line.
Nothing about the list is said before the person unlocks it and picks an account.

- **In an app**, the person says once which site the app belongs to.  It is then
  known by its package and the certificate it was signed with, never by the name it
  gives itself.  A browser that names no page gets nothing, since it could be on any.
- **In a browser**, the address decides, by the rules in PASSWORDS.md section 6.
  That means believing the browser, so only those whose certificate was read from
  the maker's own copy are known.  For now that is Chrome.
- Chrome has to be told to ask, in its settings under Autofill services, with
  *Autofill using another service*.  Google says this works from version 135 on, and
  version 124 never asked in a test.  It works in a page shown inside an app by
  Android's own web view.

**One gap that the desktop extension does not have.**  If a page holds a frame from
another site, Android names only the outer page, and the frame's fields look like
the page's own.  A password for the outer site, filled into such a frame, goes to the
other site.  A site that shows strangers' frames
near its sign-in, an advertisement say, is where it would matter.  Copying from
the app instead does not help, since it is the field that is false.


## 4. Signing in with the key

A site that takes the key shows a link for the phone.  It opens the app, which asks
whether to sign in to that site, by name.  After a yes the everyday key signs and the
site opens in the browser again, signed in.  The device is not needed, not even for an
account that was made on the computer.  With several browsers on the phone the app
asks which one it is for.

This has been tried in Chrome on the emulator, and not in other browsers or on a real
phone.  How it works and what can go wrong is in [PROTOCOL.md](PROTOCOL.md) section 9.

A new account still takes the computer and the device.  So does telling a site about
a replaced everyday key, and until it has been told, the phone's new key is unknown
there.


## 5. When it goes wrong

- **What the app keeps cannot be opened**, because the phone's lock was removed, say.
  It then offers to start over.  Connected again, the phone gets the sites back from
  the device.
- **The phone is lost.**  Replace the everyday key on the computer, remove the
  phone there, and change the everyday passwords.  Until then, whoever opens the
  phone's lock has them all.
- **Someone knows the phone's lock code.**  They can open the app.
- **The phone is taken while the app is open**, or a program has taken it over
  completely.  The everyday key is in its memory then, as on a computer.
- **The owner keys, the seed and the device-only passwords** are not on the phone.

The app starts from the everyday key, so everything in [THREATS.md](THREATS.md)
about losing that key holds here too.


## 6. Building it

`phone/build.sh` needs Android's build tools, platform 36, the NDK and a JDK, and
downloads nothing.  There is no Gradle.  It checks what it built: the
permissions, that no class reaches for a network, and that every call exists
on Android 11.

```
phone/test.sh                  the tests that need no phone
phone/test.sh device PORT      with the software device
phone/build.sh                 build/release-unsigned.apk
phone/build.sh debug           for trying it, never for real passwords
```

With `KEYSTORE`, `KEY_ALIAS` and `KEYSTORE_PASS` (a file that holds the password)
it signs the release.  Android takes an update only if the same key signed it, so
losing that key means everyone has to install the app anew.
