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

Allodial land is held outright, with no lord above it. Most accounts sit under an
email provider, and whoever controls the mailbox can reset everything behind it.
An allodial key has nothing above it. The seed words are the only way back in.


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
uses.


## The inbox

Most sites will keep sending password resets by email, so an email inbox that
only the key opens is in the works. It has no password, and mail is sealed to the
key as it arrives. It's optional, and the key doesn't depend on it.


## The phone

An Android app fills in the same passwords, and has no permission to use the
internet. It gets its key from the device over a cable, and the device carries the
list of sites back and forth. The cable works on a first real phone, a Pixel 10 Pro,
and there's nothing to install yet.


## Devices

Only the LilyGO T-Display has been tested by hand. The others carry over from Jade
and their firmware builds, but nobody has tried this version on one yet. Prices are
rough, from the makers' own shops in December 2026.

**With a camera.** These can work with no cable and no Bluetooth, passing QR codes
back and forth with the computer's webcam. Both sides are built, and so far that has
only been tried on the emulator.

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
use its own webcam and screen for the QR codes. It's a possibility, not something
to use today, because the software for it isn't written. It's also bulkier, and
being safe means opening it up. The Wi-Fi and Bluetooth card comes out, along with
the drive, the microphone and the speakers, and it starts from a read-only stick.
Some laptops have the Wi-Fi soldered on, which rules them out.

[Building and flashing](docs/BUILDING.md) has the settings for each one.


## Status

Early and experimental. It runs on a LilyGO T-Display and on a desktop emulator.
It hasn't been audited, no site supports it yet, and it shouldn't hold anything
that matters.


## More

- [The project](docs/PROJECT.md), what it's for and what's been decided
- [Design](docs/DESIGN.md) and [protocol](docs/PROTOCOL.md)
- [Threats](docs/THREATS.md), who can do what
- [The inbox](docs/INBOX.md)
- [An inbox without a name](docs/ANONYMOUS.md)
- [Passwords from the seed](docs/PASSWORDS.md), and [on a phone](docs/PHONE.md)
- [Building and flashing](docs/BUILDING.md)
- [The computer's side](host/README.md)


## License

Forked from Blockstream's Jade, under the same terms. The collection is GPL v3
([COPYING](COPYING)) and Blockstream's original files are MIT
([LICENSE](LICENSE)). Not affiliated with Blockstream. Never flash this onto an
official Jade.
