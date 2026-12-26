# Building and flashing

Three things can be built from this repository: the firmware for a board, the
firmware as a desktop emulator (`libjade`), and the C drivers the host tests
use.  Only the first needs hardware.

**Never flash this onto an official Blockstream Jade.**  Those units have
secure boot and their own keys, and the configurations for them were removed.


## Boards

A board is chosen by copying its file from `configs/`.

| Configuration (`configs/sdkconfig_display_...`) | Chip | State |
|---|---|---|
| `ttgo_tdisplay`, `ttgo_tdisplay_release` | esp32 | LilyGO T-Display.  The one tested by hand; the release build runs on every push |
| `ttgo_tdisplays3procamera`, `..._release` | esp32s3 | LilyGO T-Display S3 Pro with camera, for the QR air gap.  Release build on every push |
| `m5blackgray`, `m5core2`, `m5fire`, `m5stickcplus`, `m5stickcplus2` | esp32 | From Jade.  Built once with this firmware, on 26 December 2026; never run |
| `m5cores3`, `m5sticks3`, `ttgo_tdisplays3`, `ttgo_twatchs3`, `waveshares3_touch_lcd2`, `waveshares3_touch_lcd35` | esp32s3 | The same |

Before buying one:

- The T-Display S3 Pro is sold with a GC0308 or an OV5640 camera.  Its
  configuration has only the GC0308's driver.
- The CoreS3 SE has no camera, and `m5cores3` expects one.
- The Core2 sold now (v1.1) has a different power chip (AXP2101) from the one
  `m5core2` drives (AXP192), so it is not expected to work.
- The Core2, StickC Plus and StickC Plus2 are discontinued.
- Both Waveshare boards are also sold without the camera.

A file without `_release` is a **debug build**: the connected computer can load
and replace the seed, and the home screen says "DEBUG BUILD".  Use it with the
public test seed only.  The release files turn debug mode off.  They leave flash
encryption and secure boot off, because those burn one-time fuses in the chip and
are the owner's decision ([THREATS.md](THREATS.md) section 2 says what is lost
without them).  No board should hold a real seed yet: DESIGN.md section 9 has the
reason.


## The firmware

It needs ESP-IDF v5.5.5, Espressif's toolchain
([their guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.5/esp32/get-started/index.html)):

```
git clone -b v5.5.5 --recursive https://github.com/espressif/esp-idf.git ~/esp/esp-idf-v5.5.5
~/esp/esp-idf-v5.5.5/install.sh esp32 esp32s3
```

Then, from the root of this repository, for the T-Display:

```
git submodule update --init --recursive
. ~/esp/esp-idf-v5.5.5/export.sh
cp configs/sdkconfig_display_ttgo_tdisplay.defaults sdkconfig.defaults
rm -rf sdkconfig build
idf.py set-target esp32            # esp32s3 for the S3 boards
idf.py build
idf.py -p /dev/ttyACM0 flash
```

`sdkconfig` is generated from `sdkconfig.defaults` and is not updated when that
changes, so delete it, and `build`, when changing board or options.

The port is usually `/dev/ttyACM0` or `/dev/ttyUSB0` on Linux.  If it can't be
opened, the user is not in the group that owns it (`ls -l /dev/ttyACM0`, often
`dialout`): `sudo usermod -aG dialout $USER`, then log in again.  A board that
isn't found at the default speed may need `-b 115200`.


## A release

A tag like `1.1.0` has GitHub build the firmware file for each board.  The app
accepts one only from a list signed by the release key, an owner key at the name
`allodial-key.release`:

```
cd host
python3 -m desktop.release make DIR                        # DIR has the files from the GitHub run
python3 -m desktop.release sign DIR --device serial:/dev/ttyACM0
python3 -m desktop.release check DIR
```

The files and `firmware.json` then go on the releases page.  The public half of
the key is `KEY` in `host/desktop/release.py`.  It is not set yet, so for now the
app offers only firmware given to it with `--firmware`.  Builds are reproducible,
so anyone can build the same tag and compare what they get.


## The emulator

`libjade` is the same firmware compiled for the desktop, with stand-ins for the
hardware.  It is for tests only: anything that connects can read its storage.
[Its README](../libjade/README.md) has the details.

```
export IDF_PATH=~/esp/esp-idf-v5.5.5
libjade/make_libjade.sh Debug --camera
build_linux/libjade/libjade_daemon --tcp 30121
```

This build presses its own buttons.  `--no-ci` waits for input instead.


## The tests

```
cd host
tests/c/build.sh                                       # the firmware's C, compiled for the host
curve/build.sh                                         # Bitcoin's signing library, which the app needs
python3 -m unittest discover -s tests -t .             # no device needed; the device tests skip
DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_device      # the emulator
DEVICE=serial:/dev/ttyACM0 INTERACTIVE=1 python3 -m unittest tests.test_device    # a board, debug build
```

They use Python 3.10 or later and no packages.  [host/README.md](../host/README.md)
lists every test and what it covers.


## Formatting

`./format.sh` runs clang-format 19 over the C code.
