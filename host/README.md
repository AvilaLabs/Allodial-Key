# Host tools

Python 3.10+, standard library only.  The design is in
[../docs/DESIGN.md](../docs/DESIGN.md).

| Module | What |
|---|---|
| `authority/keys.py` | the key tree: BIP39 seed, BIP32, owner, watch-only and everyday keys, replacements |
| `authority/secp.py` | secp256k1, BIP340, anti-exfil (standard 0.21.0, BIP340 part) |
| `authority/hashsig.py` | the hash-based owner signature (SHA-256 only), reference for the firmware's C |
| `authority/message.py` | message rules, signed hashes, verification; `verify_owner` requires both signatures |
| `authority/screen.py` | the device's pages, computed exactly as the firmware does |
| `authority/ble.py` | Bluetooth LE transport: ATT over a kernel L2CAP socket, stdlib only |
| `authority/qr.py` | the air-gap QR transport against the libjade emulator (QR codes in and out of its camera and screen) |
| `authority/device.py` | serial/BLE/TCP client; checks every key and both signatures, runs the anti-exfil exchange |
| `authority/protocol.py` | the recognizer protocol's statements, challenge format and hash chain ([../docs/PROTOCOL.md](../docs/PROTOCOL.md)) |
| `authority/recognizer.py` | the reference recognizer: verifies everything, stores public data only, optional JSON store |
| `authority/holder.py` | the holder's side: `SoftwareHolder` (seeds, tests only) and `DeviceHolder` (owner actions on the device), each with one seed or a set, and the public record of each recognizer signed up at |
| `authority/secret_store.py` | where the computer keeps its secrets: the OS login keyring (Secret Service over a minimal D-Bus client) or files |
| `authority/server.py` | the reference site: the protocol over HTTP on 127.0.0.1, plus a small client |
| `authority/bip39-english.txt` | the BIP39 English word list (same bytes as libwally's, hash checked on load) |
| `authority/cli.py` | command line (`python3 -m authority.cli --help`) |

`inbox/` is the email inbox, experimental and separate ([../docs/INBOX.md](../docs/INBOX.md)):

| Module | What |
|---|---|
| `inbox/server.py` | the server: a recognizer with one account, its addresses and its mail |
| `inbox/smtp.py` | the SMTP receiver, which relays nothing |
| `authority/passwords.py`, `authority/sites.py` | a password for each site from the seed, and the sealed list of sites ([docs/PASSWORDS.md](../docs/PASSWORDS.md)) |
| `inbox/seal.py`, `authority/aead.py` | sealing a message to the holder's key; ChaCha20-Poly1305, from OpenSSL or in Python |
| `inbox/store.py` | sealed messages on disk: open, held or deleted |
| `inbox/rules.py` | the statements the owner signs for it |
| `inbox/client.py` | the holder's side (`python3 -m inbox.client --help`) |
| `inbox/app.py`, `inbox/ui/` | the same in the browser (`python3 -m inbox.app`) |
| `inbox/mail.py` | a message as plain text that cannot steer the terminal |
| `inbox/transport.py` | HTTP directly or through Tor, and never both |
| `inbox/watch.py` | where the domain points, asked of two resolvers |
| `inbox/dkim.py`, `inbox/lookup.py` | whether a message is really from the domain it says, and the DNS question for the key |
| `inbox/hosted.py` | the inbox as a program that the desktop app starts, with the key of its own domain and no more |
| `inbox/upkeep.py` | when the domain's registration and the certificate run out |

A walk through the tree with a device on USB, test seed loaded:

```
cd host
C="python3 -m authority.cli --device serial:/dev/ttyACM0"
$C test-seed                       # debug builds only
$C watchonly                       # the computer keeps the watch-only key
$C everyday 0                      # ...and everyday branch 0
$C address shop.example            # owner and everyday key, no device needed
$C pubkey shop.example             # the owner key pair; the hash-based key needs the device
$C sign-everyday shop.example "Log in at 09:00"
$C sign shop.example "Pay 40 USD"  # owner signatures on the device; the hash one goes to a file
$C verify-owner OWNER HASHKEY shop.example "Pay 40 USD" SIG authority-home/owner-signature.hashsig
$C replace shop.example 1          # "the computer leaked": move to generation 1
```

## Unlocking

`unlock` asks the device to load the wallet: you type the PIN on the device, and the computer supplies the second factor, a 32-byte secret the device made when the PIN was set and handed over once, over the same cable or Bluetooth link.  It is kept in the OS login keyring (`--store keyring`, the default; with `--store files`, in `holder-secrets.json` in `--home`), and read back from the keyring before the device is told it is stored.  The everyday key is kept the same way.  `move-to-keyring` moves existing files from `--home` into the keyring and erases them only once every secret reads back.  The device keeps only a tag to recognise the secret, so it cannot unlock without this computer, and a wrong secret is refused before it costs a PIN attempt.  If it is lost, restore the device from its seed words.  Up to four holders can unlock the same device, for instance a computer and a phone: `add-holder` (you confirm on the device and enter the PIN there) keeps the new holder's secret in `--holder-home` (default `--home`), `holders` lists their ids and `remove-holder ID_HEX` removes one, though never the last.  Changing the PIN keeps only the holder you unlocked with.

## The signing library

`curve/build.sh` builds `build/libcurve.so` once, with gcc.  It is libsecp256k1, the library Bitcoin Core signs with, from the same sources as the device's.  Everything here that uses a secret key goes through it, because the plain Python would take a slightly different time for each key.  With a real key the programs stop and say so if it is missing.  The tests run without it too, and compare the two when it is there.

## macOS and Windows

| | Linux | macOS | Windows |
|---|---|---|---|
| the port | `/dev/ttyACM0`, `/dev/ttyUSB0` | `/dev/cu.usbmodem...`, `/dev/cu.usbserial...` | `COM3` and the like |
| the app's files | `~/.local/share/allodial-key` | `~/Library/Application Support/allodial-key` | `%APPDATA%\allodial-key` |
| secrets | the login keyring | the login keychain | files that Windows encrypts for this user |
| the signing library | gcc | clang | Git's bash and a MinGW gcc |

Bluetooth and the QR codes work on Linux only.  A board with a CP210x or CH340 chip may need its maker's driver on
Windows.  Python from python.org does not trust any website on macOS until its "Install Certificates" step was run, and
the inbox needs that.  On macOS the app cannot tell when another user of the same computer connects to it
([THREATS.md](../docs/THREATS.md)).

## Air gap (QR)

A device with a camera can be used with no cable and no radio: the same messages, as animated QR codes
(BC-UR type `authority-rpc`), shown to the device's camera and read back off its screen.  The design is in
[../docs/DESIGN.md](../docs/DESIGN.md) ("The air-gap QR transport").

```
qr/build.sh                                           # once: needs gcc
python3 -m authority.cli --device qr unlock           # and every other command; also authority.app and inbox.app
```

`--device qr` opens a page in the browser (`authority/webcam.py`, served to this computer only).  It shows the
request to the device's camera and reads the answer off the device's screen with the webcam.  On the device, open
"Air gap (QR)" first, and press its top left button each time the page says so.  An owner signature is 73 codes or
more, so it takes the better part of a minute.  It has worked with the page in a real browser, but with the
emulator's screen in place of the webcam's picture: nobody has tried it with a real webcam and a board.

`qr/build.sh` builds `build/libqrhost.so` from the firmware's own QR, BC-UR and k_quirc sources, which `qr.py`
loads with ctypes; no packages are needed.  For the tests, `authority/qr.py` is also a transport straight to the
emulator's camera and screen, with no browser.

```
libjade/make_libjade.sh --camera                      # in the firmware directory; or cmake -DCAMERA=CAMERA
build_linux/libjade/libjade_daemon --tcp 30135 &
cd host && qr/build.sh
DEVICE=tcp:127.0.0.1:30135 python3 -m unittest tests.test_qr_airgap tests.test_webcam     # about 8 minutes
```

The tests start the loop with the debug-build request `debug_airgap_start` (refused over QR like every `debug_*` method) rather than by navigating the menu.  They need the unattended CI build with a camera and wipe the device's stored wallet; they skip otherwise.
The emulator accepts one connection, so the transport sends its own requests (camera frames, button presses, the
screen) over the connection the test also uses for everything else.

## The desktop app (being built)

`desktop/` is an app that sets up a blank board and looks after a device that has a key, for now the LilyGO T-Display.
Only on Linux has it been used with a board.  It is written for macOS and Windows too, where GitHub's machines run its
tests on every push, but nobody has plugged a device in there or looked at the window.

```
pip install PySide6-Essentials                             # the window; everything else needs no packages
python3 -m desktop.bundle ../build tdisplay fw.zip         # a firmware build as one file
python3 -m desktop --firmware fw.zip
```

`flash.py` writes the firmware through the program in the ESP32's ROM, with no other tool, and refuses a chip that
is locked.  `setup.py` finds the board, installs, and takes the first unlock; the seed words and the PIN stay on the
device.  `words.py` has every text, with the definitions of its words and the answers behind the question mark, and
`window.py` and `ui/` show them.

The device's page unlocks and locks it, puts the everyday key on this computer, and adds and removes computers.
Moving the cable locks the device, so a second computer cannot be added over it: the first one writes the new
computer's unlock secret to a pairing file (`computers.py`), which the second one takes in and erases.  The file opens
nothing without the device and the PIN.  Removing a computer does not stop its everyday key, which has to be replaced.
The page looks at the device when a cable is moved, when the window is returned to and after each action, never on a
clock, because any message counts as use and would keep the device from locking itself.

Newer firmware goes on over the old one and leaves the device's storage alone (`flash.install(keep=True)`), and only
where the storage is laid out the same.  `release.py` makes, signs and checks the list of a release; the app asks
GitHub for it only when told to, and never goes back to an older version.

The passwords page (`sites_page.py`) makes a password when it is asked for and keeps only the sealed list of sites.
`clipboard.py` takes a copied one back after 30 seconds, also from GNOME, which keeps a copy of its own.

The inbox page (`inbox_page.py`) is there once an inbox is added.  `inbox.py` starts `inbox/hosted.py`, gives it the
everyday key for its domain, and makes the owner's signatures it asks for, always under that domain.

`browser/` is the extension that fills passwords in (Chromium browsers and Firefox) and the helper it talks to: which
site an address belongs to is `address.py`, the list and the device `vault.py`, the messages `helper.py`.
`python3 -m browser install` tells the browsers where the helper is, and has to be run again if this folder moves.
[PASSWORDS.md](../docs/PASSWORDS.md) section 6 has the rules it follows.

The parts, the passwords page aside, have each been run on a T-Display with a test build that approves by itself: installing (48 seconds), the
first seed and PIN, and two computers sharing the device.  Nobody has yet gone through the whole of it by hand.

## Protocol

Version 0 of the recognizer protocol, [../docs/PROTOCOL.md](../docs/PROTOCOL.md).  Run a site, then use
the same CLI against it (`--url`); CONTEXT is the context you expect, and the holder refuses any other.
Owner actions need the device; `--software-seed` does everything in software, for tests only.

```
python3 -m authority.server --context shop.example --port 8080 [--store FILE] [--cutoff UNIX_TIME]
python3 -m authority.cli new-test-seed          # a fresh 12-word mnemonic, TEST ONLY
C="python3 -m authority.cli --url http://127.0.0.1:8080 --software-seed 'MNEMONIC'"   # or --device ...
$C signup shop.example
$C signin shop.example
$C contact shop.example me@example.org 1       # sequence must grow; address "none" removes it
$C chain shop.example 1 100                    # register hash chain series 1, 100 values
$C signin-chain shop.example
$C replace shop.example 1                      # with --url: replace the everyday key on the server
```

The chain position and, for a software holder, the generation are kept in `--home`, with the list of recognizers signed up at.

With a set of seeds (2 of 3, say) the commands are the same; a device that holds a set needs no option.  In software, give
`--software-seed` once per seed in slot order, and `--threshold`.  After a seed is replaced:

```
$C recognizers                                 # where this holder signed up
$C swap shop.example 2                         # tell one recognizer about the new seed in slot 2, then replace the everyday key
python3 -m authority.cli --device ... swap-all 2   # the same at every recognizer in the list (no --url)
```

`swap-all` ends by naming every recognizer that still lacks the swap.  Until that list is empty, keep the old seed on
the device; `Remove old seed` in its Options drops it.  One seed, or a set where every seed must sign, is replaced the
same way: the old seed signs the swap.

On a new computer, after `unlock` and `everyday`, the account is found from the keys the device holds:

```
$C find shop.example                           # with --url; --account takes one by id when the choice is not clear
```

## Bluetooth LE (Linux)

Pair once with BlueZ, then use `--device ble:ADDR[/random|/public]`.
It is off until it is turned on in the device's settings.
Normal builds advertise a private (random) address; the unattended test
build a fixed public one (`ble:AA:BB:CC:DD:EE:FF/public`).
Without a suffix the address is taken as public.

```
bluetoothctl                 # power on, agent on, default-agent
  scan on                    # note the device's address, then: scan off
  pair AA:BB:CC:DD:EE:FF     # confirm the number on the device and in bluetoothctl
  trust AA:BB:CC:DD:EE:FF
  disconnect AA:BB:CC:DD:EE:FF   # bluetoothd may hold its own link; free it
python3 -m authority.cli --device ble:AA:BB:CC:DD:EE:FF/random ...
DEVICE=ble:AA:BB:CC:DD:EE:FF/random python3 -m unittest tests.test_device
```

The transport talks ATT itself and needs the bonded key, so an unpaired
device fails with an "insufficient encryption/authentication" error.

## Tests

```
./tests/c/build.sh                       # C drivers for the message rules, pages and hash signature, ASan + UBSan
python3 -m unittest tests.test_hashsig    # the firmware's hash signature matches the reference byte for byte
python3 -m unittest tests.test_protocol   # the protocol: software holder, HTTP, persistence; with DEVICE set, a device too
python3 -m unittest tests.test_inbox      # the inbox: sealing, SMTP, attacks, a proxy; with DEVICE set, a device too
python3 -m unittest tests.test_inbox_sender tests.test_inbox_upkeep   # who a message is from; what runs out, and copies
TOR=/path/to/tor python3 -m unittest tests.test_inbox_tor             # everything through a real Tor
python3 -m unittest tests.test_desktop    # the desktop app: flashing a made-up chip, the firmware file, the texts
python3 -m unittest tests.test_desktop_window  # its window; with DEVICE set, the seed and PIN on an emulator too
python3 -m unittest tests.test_passwords tests.test_desktop_passwords  # passwords, the list, and their page
python3 -m unittest tests.test_desktop_replace tests.test_desktop_approvals tests.test_desktop_update  # replacing a key, sign-ins, newer firmware
python3 -m unittest tests.test_desktop_inbox  # an inbox in the app; with DEVICE set, claimed and moved to a new seed on a device
python3 -m unittest tests.test_browser                                    # the extension's helper, with no browser
BROWSERS=brave,chromium,firefox python3 -m unittest tests.test_browser_real   # the extension in them, against pages that cheat
python3 -m unittest tests.test_desktop_key  # its page for a device with a key; with DEVICE set, two computers on an emulator
python3 -m unittest tests.test_examples   # docs/examples.json, for other people's versions; with DEVICE set, the firmware too
python3 -m unittest tests.test_crypto     # BIP340, BIP32, BIP39, anti-exfil vectors; the tree
python3 -m unittest tests.test_message    # C and Python agree on rules and every page
./build/fuzz_message 1000000 1            # random requests through the page layout
DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device   # end to end: the emulator or a board
DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device_statements   # the device builds sign-up, chain and contact statements; free text is refused
```

`tests.test_device_wire` covers broken, late, joined and oversized messages, bad parameters and typed-in words.
`tests.test_device_keyset` covers sets of seeds on any debug build, a board included.  `tests.test_device_setup_ui` drives
the device's own setup, restore and replace screens, on an emulator built with `libjade/make_libjade.sh Debug --camera
--no-ci --display v1`; how to run it is at the top of the file.  `tests.test_device_storage` (emulator only) loads a
wallet stored by an earlier version.

The device tests need a debug build: they load the public test mnemonic
(`abandon ... about`).  Never put a real seed on a debug build: its debug
calls let the connected computer replace the seed.  A debug build says
"DEBUG BUILD" on its home screen; for a board you will keep a seed on, build
from `configs/sdkconfig_display_ttgo_tdisplay_release.defaults` (or the
`..._tdisplays3procamera_release.defaults`) instead.  Those turn debug mode
off; they do not turn on secure boot or flash encryption, which burn eFuses and
are your decision.
