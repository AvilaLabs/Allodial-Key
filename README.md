<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/allodial-key-name-dark.svg">
    <img src="docs/logo/allodial-key-name.svg" alt="Allodial Key" height="72">
  </picture>
</h1>

Allodial Key is an online identity that you own, made to replace the email address your accounts
depend on now.

When you sign up for a site today, it takes your email address and uses that to let you back in if
you forget your password. If someone gets into your email, they can do the same thing and take the
account. A long password or a passkey doesn't help much if the site will still send a reset link to
that mailbox. The address isn't really yours either, since the company that runs it can close it.

With Allodial Key, you give the site a public key when you sign up, and it takes a signature from
the matching private key to change who owns the account. You make the keys yourself. They all come
from one seed, which you write down as 12 or 24 words, and if you lose everything else you can get
the same keys back from the words. The site doesn't have to reset anything for you, so nobody can
talk it into resetting your account for them.

You can keep the seed on your computer, and that's enough to try it out. The trouble is that malware
on the computer could copy the seed and take all of your accounts for good. Bitcoin users have the
same problem, and they solve it by keeping the seed on a signing device, which is a small separate
computer that doesn't do anything else. You can make one for this from an $8 board. The seed stays
on the board, and when something has to be signed, the board shows you what it is on its own screen
and waits for you to press a button.

It would be a nuisance to get the device out every time you sign in, so your computer has a second
key that can sign in but can't change the owner. If the computer is stolen, you use the device to
replace that key, and the site stops accepting the old one. Someone could still use your accounts
until you do that, but they can't keep them.

Sites have to add support for this and none have yet. In the meantime you can use the same seed to
make passwords for the sites you have now, and the device can be your passkey in Chrome and Brave.

The software is new and nobody outside the project has reviewed it, so don't use it for anything
important yet.


## How it works

There are two kinds of keys, and both come from the seed. The owner keys can change an account, so
they stay on the device. The everyday key signs you in and makes your passwords, but it can't change
the owner. It goes to your computer and your phone.

![One seed gives every key. Owner keys and device-only passwords stay on the device. The everyday key goes to the computer and the phone.](docs/drawings/keys.svg)

Say you're signing up for a site. The site sends its request to your computer, and the computer
passes it on to the device. There might be malware on the computer that changes the request on the
way, so the device shows you on its own screen what it's about to sign. If that isn't what you asked
for, you press no.

![A site asks the computer, the computer asks the device, and only the signature goes back.](docs/drawings/approve.svg)

If you lose the computer, the device makes a new everyday key for the next one. It also signs a
message for each site that says to use the new key from now on.

![The device gives a new computer a new everyday key and tells the site to refuse the old one.](docs/drawings/replace.svg)

Each site gets a different key, so two sites can't tell from the keys that you're the same person.

If you don't want everything to depend on one seed, you can have three of them and need any two to
act as the owner. Then a thief who finds one can't change anything, and if you lose one you can
replace it.


## Without a device

If you don't have a board yet, the app can make the seed on your computer and lock it with a
password. Besides the malware, there's no separate screen to check what you're signing, so you have
to believe what the computer shows you. The app tells you about this before it starts.

When you get a device, it makes a new seed and the app moves your accounts over to it. After the
last one has moved you can erase the seed on the computer.


## Passwords and passkeys

It will be a long time before many sites support this, so you can also use the seed with sites as
they are now.

The app can make a password for each site from the seed. It can make the same one again whenever you
need it, so there's no vault of passwords to steal or back up. A browser extension fills them in.
There's an Android app that does the same, and you bring your list of sites over by plugging the
device into the phone. For your bank, or anything else that matters more, the device can make the
password so that the computer can't do it by itself.

The device can also make passkeys. Most sites that take them only accept a curve called P-256.
Bitcoin doesn't use it and we don't use it for anything else, so passkeys have a branch of the seed
to themselves. You need a second extension for this, and it only works in Chrome and browsers based
on it.


## The inbox

Most sites will still send a password reset to your email, and somebody who gets into your mailbox
can use that. There's an experimental inbox that only your key can open. You run it on a small
server with your own domain, and it encrypts each message to your key as it comes in. You don't need
it to use the rest.


## Boards

The LilyGO T-Display is the one it's tested on. The rest are boards that Jade supports. The firmware
builds for them, but I haven't run it on them yet. The prices are from the makers' own shops in
December 2026.

These have a camera, so they can work without a cable or Bluetooth by passing QR codes back and
forth with your webcam. That's only been tested on the emulator so far.

- LilyGO T-Display S3 Pro, with the GC0308 camera ($47)
- M5Stack CoreS3, but not the SE, which has no camera ($49)
- Waveshare ESP32-S3-Touch-LCD-2, with camera ($24)
- Waveshare ESP32-S3-Touch-LCD-3.5, with camera and case ($35)

These connect by USB or Bluetooth.

- LilyGO T-Display, the tested one ($8, or $12 with a case)
- LilyGO T-Display S3 ($9, or $13 with a case)
- M5Stack StickS3 ($22)
- M5Stack Basic ($40)
- LilyGO T-Watch S3 ($43)
- M5Stack Fire ($50)

An old laptop that never goes online again could do the same job with its webcam and screen, but the
software for that isn't written. You'd want to take out the Wi-Fi card, the drive, the microphone
and the speakers, and start it from a read-only stick. If the Wi-Fi is soldered on, as it is in some
laptops, it's no use for this.


## Trying it

There's no release yet, so you have to build it. [Building and flashing](docs/BUILDING.md) covers
the firmware and the settings for each board, and [the computer's side](host/README.md) covers the
app. Don't flash this onto an official Jade.


## Status

It works on a LilyGO T-Display and on the emulator. We use the app on Linux. Its tests pass on macOS
and Windows, but nobody has plugged a board into those yet. Passwords and passkeys have only been
tested against sites made for testing.


## More to read

- [The project](docs/PROJECT.md) has the reasoning, and how it compares with YubiKey, SQRL and
  others
- [Design](docs/DESIGN.md) has the keys and signatures, and [protocol](docs/PROTOCOL.md) has what a
  site does
- [Threats](docs/THREATS.md) goes through what happens if something is stolen
- [Passwords](docs/PASSWORDS.md), [passkeys](docs/PASSKEYS.md) and [the phone](docs/PHONE.md)
- [The inbox](docs/INBOX.md), and [running one without your name on it](docs/ANONYMOUS.md)


## License

This is a fork of Blockstream's Jade under the same terms. The whole is GPL v3 ([COPYING](COPYING)),
and Blockstream's original files are MIT ([LICENSE](LICENSE)). It isn't affiliated with Blockstream.
