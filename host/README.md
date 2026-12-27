# The computer's side

Everything that runs on a computer: the command line, the desktop app, the browser extension,
the inbox and the tests. It needs Python 3.10 or later. Only the desktop app's window needs a
package.


## Setting up

```
curve/build.sh        # once, with gcc: libsecp256k1, the signing library of Bitcoin Core
```

Everything that uses a secret key goes through that library, because plain Python would take a
slightly different time for each key. With a real key the programs stop if it is missing.


## The command line

With a device on USB:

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

`python3 -m authority.cli --help` lists the rest. A debug build takes `test-seed`, which loads
the public test seed. A test seed has no unlock secret to prove, so the commands after it need
`--unproved`.

**Unlocking** takes the PIN, typed on the device, and a secret that this computer keeps
([PROJECT.md](../docs/PROJECT.md) section 5). `add-holder`, `holders` and `remove-holder`
manage which computers and phones have one.

**Secrets** are kept in the login keyring. `--store files` keeps them in plain files under
`--home` instead, and `move-to-keyring` moves such files into the keyring.


### With a site

The protocol is in [PROTOCOL.md](../docs/PROTOCOL.md). `authority.server` is the reference site.
`--software-seed` does everything in software, for tests only.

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

After a seed was replaced on the device, every site has to be told:

```
$C recognizers                                 # the sites this computer knows of
$C swap shop.example 2                         # tell one site about the new seed in slot 2
python3 -m authority.cli --device ... swap-all 2       # tell them all
```

`swap-all` ends by naming every site that still lacks the new seed. The old one has to stay on
the device until that list is empty. It tells them one right after the other. `--proxy tor`
before the command goes through Tor, and fails if Tor is not running.

After seeds were added on the device, every account has to be moved to all of them, before one of the
first seeds is replaced:

```
$C grow shop.example                           # one site
python3 -m authority.cli --device ... grow-all # all of them
```

`move` takes an account from a seed in software to the device.

On a new computer, `find` gets the account from the keys the device holds.


## The desktop app

It sets up a blank board and looks after a device that has a key. For now it supports the LilyGO
T-Display.

```
pip install PySide6-Essentials
python3 -m desktop.bundle ../build tdisplay fw.zip     # a firmware build as one file
python3 -m desktop --firmware fw.zip
```

- **Setting up** writes the firmware through the program in the chip's ROM, then takes the first
  unlock. The seed words and the PIN stay on the device.
- **Starting without a device** keeps the seed on this computer, sealed with a password. The
  Device page then has a button that moves every account to a device.
- **Device** unlocks and locks it, puts the everyday key on this computer, adds and removes
  computers and phones, and replaces keys. Another computer joins with a pairing file, which
  opens nothing without the device and its PIN.
- **Telling sites about a new key** takes one round of approvals on the device. The app then sends
  it to all of them at once, or one at a time over about a week while it is open. It can go
  through Tor, or through Tor Browser while that is open.
- **Updates** leave the device's storage alone and are only taken from a signed list. The app
  looks for one when told to, and never goes back to an older version.
- **Passwords** makes a password when it is asked for and keeps the sealed list of sites
  ([PASSWORDS.md](../docs/PASSWORDS.md)).
- **Inbox** is there once an inbox is added ([INBOX.md](../docs/INBOX.md)).

The app looks at the device when a cable is moved, when its window is returned to and after each
action, and never on a clock. Any message counts as use and would keep the device from locking
itself.

The Device page also connects the browser extension, which signs in with the key or fills in a
password. `python3 -m browser install` does the same and includes Tor Browser. Either has to be done
again if this folder moves. A second extension keeps passkeys on the device, in Chrome and the browsers
built on it ([PASSKEYS.md](../docs/PASSKEYS.md)).


## Systems

| | Linux | macOS | Windows |
|---|---|---|---|
| The port | `/dev/ttyACM0`, `/dev/ttyUSB0` | `/dev/cu.usbmodem...`, `/dev/cu.usbserial...` | `COM3` and the like |
| The app's files | `~/.local/share/allodial-key` | `~/Library/Application Support/allodial-key` | `%APPDATA%\allodial-key` |
| Secrets | the login keyring | the login keychain | files that Windows encrypts for this user |
| The signing library | gcc | clang | Git's bash and a MinGW gcc |
| Bluetooth and QR codes | yes | no | no |

The app is used with real boards on Linux. On macOS and Windows its tests run on every push, and
no board has been connected there yet.

- A board with a CP210x or CH340 chip may need its maker's driver on Windows.
- Python from python.org trusts no website on macOS until its "Install Certificates" step was
  run. The inbox needs that.
- On macOS the app cannot tell when another user of the same computer connects to it
  ([THREATS.md](../docs/THREATS.md) section 5).


## Bluetooth

It is off until it is turned on in the device's settings, and works on Linux. The device is paired
once with BlueZ:

```
bluetoothctl                 # power on, agent on, default-agent
  scan on                    # shows the device's address; then scan off
  pair AA:BB:CC:DD:EE:FF     # confirm the number on both sides
  trust AA:BB:CC:DD:EE:FF
  disconnect AA:BB:CC:DD:EE:FF
python3 -m authority.cli --device ble:AA:BB:CC:DD:EE:FF/random unlock
```

The test build that approves by itself has a fixed address, `ble:AA:BB:CC:DD:EE:FF/public`.


## QR codes

A device with a camera works with no cable and no radio ([DESIGN.md](../docs/DESIGN.md),
"The air-gap QR transport").

```
qr/build.sh                                    # once, with gcc
python3 -m authority.cli --device qr unlock    # and every other command
```

A page opens in the browser, shows the request to the device's camera and reads the answer with
the webcam. "Air gap (QR)" has to be open on the device, and its top left button is pressed each
time the page says so. An owner signature is 73 codes or more and takes the better part of a
minute.


## Tests

```
tests/c/build.sh                                       # the firmware's C, with the sanitizers on
python3 -m unittest discover -s tests -t .             # the tests that need a device are skipped
```

With the emulator or a debug build on a board ([BUILDING.md](../docs/BUILDING.md)), `DEVICE` runs
those too. They load the public test seed and wipe what the device holds.

```
DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_device
DEVICE=serial:/dev/ttyACM0 python3 -m unittest tests.test_device
DEVICE=ble:AA:BB:CC:DD:EE:FF/public python3 -m unittest tests.test_device
```

| Tests | Cover |
|---|---|
| `test_crypto`, `test_hashsig`, `test_message`, `test_examples` | the key tree, both signatures, the message rules and [examples.json](../docs/examples.json) |
| `test_protocol`, `test_threshold`, `test_web` | the protocol, sets of seeds, the browser flow |
| `test_device`, `test_device_*`, `test_holder` | the device: approvals, the proof before the PIN, unlocking, storage, sets of seeds, damaged and hostile messages |
| `test_write_limit` | how often the list may be rewritten. A board has to be freshly started for it, and for `test_device_list` and `test_device_hostile` |
| `test_qr_airgap`, `test_webcam` | the QR codes, on an emulator built with `--camera` |
| `test_passwords`, `test_browser`, `test_browser_real` | passwords, passkeys, the list of sites, both extensions |
| `test_inbox`, `test_inbox_*` | the inbox |
| `test_desktop`, `test_desktop_*` | the app and its window |

Some need more, and say so at the top of the file. `test_device_setup_ui` drives the device's own
screens on an emulator built with `--no-ci --display v1`. `test_browser_real` takes `BROWSERS`,
a list such as `brave,chromium,firefox`, or `TORBROWSER` and `TOR`, and `test_inbox_tor` takes `TOR`, the path of the
program.


## Where things are

| Folder | What |
|---|---|
| `authority/` | keys, signatures, the device's messages, the recognizer, the holder and the command line |
| `desktop/` | the app, with its window in `ui/` |
| `browser/` | the extension and the helper it talks to |
| `inbox/` | the inbox's server and client |
| `curve/`, `qr/` | the C libraries |
| `tests/` | the tests |

Each module says at its top what it does.
