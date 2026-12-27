<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/allodial-key-name-dark.svg">
    <img src="docs/logo/allodial-key-name.svg" alt="Allodial Key" height="72">
  </picture>
</h1>

Allodial Key brings Bitcoin's way of holding a secret to online accounts.

A cheap board generates a seed and backs it up as words. It shows in plain words
what it's about to sign, and the key never leaves it. Bitcoin hardware wallets
guard coins this way. This one guards identity and recovery, the two jobs email
does for almost every account today.


## How it works

**Owner keys** stay on the device and handle the big actions, like signing up or
replacing a key.

**Everyday keys** live on the computer and handle sign-ins, so the device can stay
in a drawer.

![One seed gives every key. Owner keys and device-only passwords stay on the device. The everyday key goes to the computer and the phone.](docs/drawings/keys.svg)

The computer is never trusted with anything serious. It passes the question on, the
device shows it, and nothing is signed until a button is pressed there.

![A site asks the computer, the computer asks the device, and only the signature goes back.](docs/drawings/approve.svg)

If the computer is stolen, one owner action replaces its key.

![The device gives a new computer a new everyday key and tells the site to refuse the old one.](docs/drawings/replace.svg)

Every site sees a different key and stores nothing worth stealing. One seed is
enough, and a set such as 2 of 3 works too. It only uses cryptography Bitcoin
uses, apart from the optional passkeys.


## Starting without a device

The app can also make a seed on the computer and keep it there, locked with a
password. It costs nothing, and it's far less safe. Whoever breaks into that
computer can take every account for good, and the app says so before it starts.

Once a device arrives, every account moves to keys the device made. The seed on the
computer is erased when nothing needs it any more.


## The inbox

Most sites will keep sending password resets by email, so there is an experimental
inbox that only the key opens. It has no password, and mail is sealed to the key as
it arrives. It's optional, and the key doesn't depend on it.


## Passkeys

Plenty of sites take a passkey now. The device can make those too and sign in with
them, through a small extension for Chrome, Brave and the like. They use a different
curve from everything else here, so they get a branch of their own that nothing else
rests on.


## The phone

An Android app fills in the same passwords and signs in at sites that take the
key. It has no permission to use the internet. It gets its key from the device
over a cable, and the device carries the list of sites back and forth. There's no
release to install yet.


## Devices

The LilyGO T-Display is the tested one. The others carry over from Jade. Their
firmware builds, but it hasn't been run on them yet. Prices are rough, from the makers'
own shops in December 2026.

**With a camera.** These can work with no cable and no Bluetooth, passing QR codes
back and forth with the computer's webcam. That is tested on the emulator only.

- LilyGO T-Display S3 Pro, with the GC0308 camera ($47)
- M5Stack CoreS3, not the SE, which has no camera ($49)
- Waveshare ESP32-S3-Touch-LCD-2, with camera ($24)
- Waveshare ESP32-S3-Touch-LCD-3.5, with camera and case ($35)

**Without a camera.** These connect by USB or Bluetooth.

- LilyGO T-Display, the tested one ($8, or $12 with a case)
- LilyGO T-Display S3 ($9, or $13 with a case)
- M5Stack StickS3 ($22)
- M5Stack Basic ($40)
- LilyGO T-Watch S3 ($43)
- M5Stack Fire ($50)

**An old laptop.** Any laptop that never goes online again could hold the seed and
use its own webcam and screen for the QR codes. The software for it isn't written,
so it's a possibility and not something to use today. It's also bulkier, and
being safe means opening it up. The Wi-Fi and Bluetooth card comes out, along with
the drive, the microphone and the speakers, and it starts from a read-only stick.
Some laptops have the Wi-Fi soldered on, which rules them out.

[Building and flashing](docs/BUILDING.md) has the settings for each one.


## Status

Early and experimental. It runs on a LilyGO T-Display and on a desktop emulator.
It hasn't been audited, no site supports it yet, and it shouldn't hold anything
that matters.


## More

- [The project](docs/PROJECT.md), what it's for and the rules it follows
- [Design](docs/DESIGN.md) and [protocol](docs/PROTOCOL.md)
- [Threats](docs/THREATS.md), who can do what
- [The inbox](docs/INBOX.md)
- [An inbox without a name](docs/ANONYMOUS.md)
- [Passwords from the seed](docs/PASSWORDS.md), and [on a phone](docs/PHONE.md)
- [Passkeys](docs/PASSKEYS.md)
- [Building and flashing](docs/BUILDING.md)
- [The computer's side](host/README.md)


## License

Forked from Blockstream's Jade, under the same terms. The collection is GPL v3
([COPYING](COPYING)) and Blockstream's original files are MIT
([LICENSE](LICENSE)). Not affiliated with Blockstream. Never flash this onto an
official Jade.
