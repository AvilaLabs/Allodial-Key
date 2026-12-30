# The computer's side

This is everything that runs on your computer. You need Python 3.10 or later. The desktop app's
window is the only part that needs a package.


## Setting up

```
curve/build.sh        # once, with gcc: libsecp256k1, the signing library of Bitcoin Core
```

Everything that uses a secret key goes through that library. Plain Python would take a slightly
different time for each key, and someone who can measure it could learn something about the key. If
the library is missing, the programs won't work with a real key.


## The command line

With a device plugged in over USB:

```
C="python3 -m authority.cli --device serial:/dev/ttyACM0"
$C unlock                          # the device proves it is yours, then the PIN is typed on it
$C watchonly                       # this computer keeps the watch-only key
$C everyday 0                      # and the everyday key, generation 0
$C address shop.example            # owner and everyday key at a site, no device needed
$C sign-everyday shop.example "Log in at 09:00"
$C sign shop.example "Pay 40 USD"  # an owner signature, approved on the device
$C replace shop.example 1          # after a computer was lost: generation 1
```

`python3 -m authority.cli --help` lists the rest. On a debug build you can use `test-seed`, which
loads the public test seed. That seed has no unlock secret to prove, so you have to add `--unproved`
to the commands after it.

To unlock the device you type the PIN on it, and this computer sends a secret that it keeps
([PROJECT.md](../docs/PROJECT.md) section 5). `add-holder`, `holders` and `remove-holder` manage
which computers and phones have such a secret.

Secrets are kept in the login keyring. If you'd rather have them in plain files under `--home`, use
`--store files`. `move-to-keyring` moves such files into the keyring later.


### With a site

The protocol is in [PROTOCOL.md](../docs/PROTOCOL.md), and `authority.server` is the reference site.
For tests you can use `--software-seed`, which does everything in software without a device.

```
python3 -m authority.server --context shop.example --port 8080
python3 -m authority.cli new-test-seed         # twelve words for testing

C="python3 -m authority.cli --url http://127.0.0.1:8080 --device serial:/dev/ttyACM0"
$C signup shop.example
$C signin shop.example
$C contact shop.example me@example.org 1       # the last number has to grow each time
$C chain shop.example 1 100                    # register a sign-in chain
$C signin-chain shop.example
$C replace shop.example 1
```

After you replace a seed on the device, you have to tell every site:

```
$C recognizers                                 # the sites this computer knows of
$C swap shop.example 2                         # tell one site about the new seed in slot 2
python3 -m authority.cli --device ... swap-all 2       # tell them all
```

When `swap-all` is done it lists any sites that still don't have the new seed. Keep the old one on
the device until that list is empty. It tells the sites one right after another. If you put `--proxy
tor` before the command it goes through Tor, and fails if Tor isn't running. Without it, a site with
an onion address isn't asked at all, because looking the name up would show others which one you use.

If you've added seeds on the device, move every account to all of them before you replace one of the
first ones:

```
$C grow shop.example                           # one site
python3 -m authority.cli --device ... grow-all # all of them
```

`move` takes an account from a seed in software to the device. On a new computer, `find` finds your
account at a site from the keys the device has.


## The desktop app

The app sets up a blank board, and after that it's where you look after the device. So far it only
supports the LilyGO T-Display.

```
pip install PySide6-Essentials
python3 -m desktop.bundle ../build tdisplay fw.zip     # a firmware build as one file
python3 -m desktop --firmware fw.zip
python3 -m desktop --home DIR --store files --port 0 --no-device  # a second one, to try things, that leaves yours alone
```

[BUILDING.md](../docs/BUILDING.md) says how to make a package that can be installed.

To set up a board, the app writes the firmware through the program in the chip's ROM and then does
the first unlock. You see the seed words and enter the PIN on the device, and the computer never has
them. If you start without a device, the app keeps the seed on this computer, encrypted with a
password, and the Device page has a button that moves every account to a device later.

The Device page is where you unlock and lock it, put the everyday key on this computer, add and
remove computers and phones, and replace keys. To connect another computer you take a pairing file
to it. The file is no use to anyone without the device and its PIN. When you replace a key, you
approve everything on the device in one go. The app then tells all the sites at once, or one at a
time over about a week while it's open. It can go through Tor, or through Tor Browser if you have
that open.

Updates don't touch the device's storage and are only accepted from a signed list. The app checks
for one when you tell it to, and never installs an older version.

The Passwords page makes a password when you ask for it and keeps the encrypted list of sites
([PASSWORDS.md](../docs/PASSWORDS.md)). It also saves copies of the list and takes the names of your
sites from another password manager. Reading a photo of a printed copy needs `qr/build.sh` to have
been run. The Inbox page is only there if you've added an inbox
([INBOX.md](../docs/INBOX.md)).

The Accounts page puts a key of the device at the top of a Bluesky account. While the app is open it
looks at the public record every six hours and tells you if anything has changed
([PUBLIC.md](../docs/PUBLIC.md)).

The app looks at the device when you move a cable, when you come back to its window and after each
thing you do. It doesn't check on a timer, because the device counts any message as use, and then it
would never lock itself.

You also connect the browser extension on the Device page. It signs in with the key or fills in a
password. `python3 -m browser install` does the same and can also do Tor Browser. If you move this
folder you have to do it again. A second extension is for passkeys, and it works in Chrome and the
browsers based on it ([PASSKEYS.md](../docs/PASSKEYS.md)).


## Systems

| | Linux | macOS | Windows |
|---|---|---|---|
| The port | `/dev/ttyACM0`, `/dev/ttyUSB0` | `/dev/cu.usbmodem...`, `/dev/cu.usbserial...` | `COM3` and the like |
| The app's files | `~/.local/share/allodial-key` | `~/Library/Application Support/allodial-key` | `%APPDATA%\allodial-key` |
| Secrets | the login keyring | the login keychain | files that Windows encrypts for this user |
| The signing library | gcc | clang | Git's bash and a MinGW gcc |
| Bluetooth and QR codes | yes | no | no |

I use the app with real boards on Linux. On macOS and Windows its tests run on every push, but
nobody has connected a board there yet.

On Windows, a board with a CP210x or CH340 chip may need a driver from the chip's maker. On macOS,
Python from python.org doesn't trust any website until you've run its "Install Certificates" step,
which the inbox needs. The app also can't tell on macOS if it's another user of the same computer
that's connecting to it ([THREATS.md](../docs/THREATS.md) section 6).


## Bluetooth

This works on Linux. Bluetooth is off until you turn it on in the device's settings, and you have to
pair the device once with BlueZ:

```
bluetoothctl                 # power on, agent on, default-agent
  scan on                    # shows the device's address; then scan off
  pair AA:BB:CC:DD:EE:FF     # confirm the number on both sides
  trust AA:BB:CC:DD:EE:FF
  disconnect AA:BB:CC:DD:EE:FF
python3 -m authority.cli --device ble:AA:BB:CC:DD:EE:FF/random unlock
```

Connect the cable the first time, to set the PIN or to add this computer. The computer gets its unlock
secret then, and that never goes over Bluetooth. If this computer got its secret over Bluetooth with an
earlier version, connect the cable, run `add-holder`, and remove the old one with `remove-holder`.

The test build that approves everything by itself has a fixed address,
`ble:AA:BB:CC:DD:EE:FF/public`.


## QR codes

If the device has a camera, you can use it without a cable or a radio
([DESIGN.md](../docs/DESIGN.md), "The air-gap QR transport").

```
qr/build.sh                                    # once, with gcc
python3 -m authority.cli --device qr unlock    # and every other command
```

A page opens in your browser. It shows the request to the device's camera and reads the answer with
your webcam. You need to have "Air gap (QR)" open on the device, and you press its top left button
each time the page tells you to. The device shows an owner signature as about a hundred codes, over
and over, and the computer needs at least 73 of them, so it takes most of a minute.


## Tests

```
tests/c/build.sh                                       # the firmware's C, with the sanitizers on
python3 -m unittest discover -s tests -t .             # the tests that need a device are skipped
```

If you have the emulator or a board with a debug build ([BUILDING.md](../docs/BUILDING.md)), set
`DEVICE` to run those too. They load the public test seed and erase whatever is on the device.

```
DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_device
DEVICE=serial:/dev/ttyACM0 python3 -m unittest tests.test_device
DEVICE=ble:AA:BB:CC:DD:EE:FF/public python3 -m unittest tests.test_device
```

| Tests | Cover |
|---|---|
| `test_crypto`, `test_hashsig`, `test_message`, `test_examples` | the key tree, both signatures, the message rules and [examples.json](../docs/examples.json) |
| `test_kept` | that this version can read what each released version wrote, and gives the same keys |
| `test_protocol`, `test_threshold`, `test_web` | the protocol, sets of seeds, the browser flow |
| `test_server` | how the servers here refuse a request that is still coming in, and how a connection is ended |
| `test_device`, `test_device_*`, `test_holder` | the device: approvals, the proof before the PIN, unlocking, storage, sets of seeds, damaged and hostile messages |
| `test_write_limit` | how often the list may be rewritten. Restart a board before this one, and before `test_device_list` and `test_device_hostile` |
| `test_qr_airgap`, `test_webcam` | the QR codes, on an emulator built with `--camera` |
| `test_encryption`, `test_listing`, `test_locks` | what a site or Allodial Suite may ask for, the encryption key, the list of sites and the key of one file |
| `test_passwords`, `test_browser`, `test_browser_real` | passwords, passkeys, the list of sites, both extensions |
| `test_desktop_backup` | copies of the list in a folder and on paper, and coming from another password manager |
| `test_plc`, `test_device_plc`, `test_desktop_public` | Bluesky accounts, with made-up ones |
| `test_inbox`, `test_inbox_*` | the inbox |
| `test_desktop`, `test_desktop_*` | the app and its window |

Some of them need more than that, and it says so at the top of the file. `test_device_setup_ui`
works the device's own screens on an emulator built with `--no-ci --display v1`. `test_browser_real`
takes `BROWSERS`, a list such as `brave,chromium,firefox`, or `TORBROWSER` and `TOR`.
`test_inbox_tor` takes `TOR`, the path of the program.


## Where things are

| Folder | What |
|---|---|
| `authority/` | keys, signatures, the device's messages, the recognizer, the holder and the command line |
| `desktop/` | the app, with its window in `ui/` |
| `browser/` | the extension and the helper it talks to |
| `inbox/` | the inbox's server and client |
| `curve/`, `qr/` | the C libraries |
| `packaging/` | what makes the installable app |
| `tests/` | the tests |

Each module says what it does at the top of the file.
