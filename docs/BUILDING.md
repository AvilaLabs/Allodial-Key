# Building and flashing

This covers the firmware for a board, the emulator, and the app for Linux.

**Never flash this onto an official Blockstream Jade.** Those have secure boot and their own keys,
and we've removed the configurations for them.


## Boards

To choose a board, you copy its file from `configs/`.

| Configuration (`configs/sdkconfig_display_...`) | Chip | State |
|---|---|---|
| `ttgo_tdisplay`, `ttgo_tdisplay_release` | esp32 | LilyGO T-Display, the board everything is tested on. A release build is made on every push |
| `ttgo_tdisplays3procamera`, `..._release` | esp32s3 | LilyGO T-Display S3 Pro with camera, for the QR air gap. A release build is made on every push |
| `m5blackgray`, `m5core2`, `m5fire`, `m5stickcplus`, `m5stickcplus2` | esp32 | From Jade. They build, but nobody has run this firmware on them yet |
| `m5cores3`, `m5sticks3`, `ttgo_tdisplays3`, `ttgo_twatchs3`, `waveshares3_touch_lcd2`, `waveshares3_touch_lcd35` | esp32s3 | The same |

The configuration for the T-Display S3 Pro only has the driver for the GC0308 camera, and the board
is also sold with an OV5640. `m5cores3` expects a camera, which the CoreS3 SE doesn't have, and both
Waveshare boards are also sold without one. `m5core2` drives an AXP192 power chip. The Core2 they
sell now (v1.1) has an AXP2101, so I wouldn't expect it to work. The Core2, StickC Plus and StickC
Plus2 are discontinued.

A file without `_release` in its name makes a **debug build**. The computer it's connected to can
load and replace the seed, and the home screen says "DEBUG BUILD". Only use it with the public test
seed. There's also a test build that approves every request by itself.

The release files turn debug mode off. They don't turn on flash encryption and secure boot, because
those burn fuses in the chip that you can't change back. [THREATS.md](THREATS.md) sections 2 and 3
say what can happen without them. Don't put a real seed on any board yet.


### Which one to buy

The prices are from the makers' own shops in December 2026.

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


## The firmware

You need Espressif's toolchain, ESP-IDF v5.5.5 ([their
guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.5/esp32/get-started/index.html)):

```
git clone -b v5.5.5 --recursive https://github.com/espressif/esp-idf.git ~/esp/esp-idf-v5.5.5
~/esp/esp-idf-v5.5.5/install.sh esp32 esp32s3
```

Then, for the T-Display, from the root of this repository:

```
git submodule update --init --recursive
. ~/esp/esp-idf-v5.5.5/export.sh
cp configs/sdkconfig_display_ttgo_tdisplay.defaults sdkconfig.defaults
rm -rf sdkconfig build
idf.py set-target esp32            # esp32s3 for the S3 boards
idf.py build
idf.py -p /dev/ttyACM0 flash
```

`sdkconfig` is generated from `sdkconfig.defaults` the first time and doesn't follow it after that,
so if you change the board or an option, delete it and `build` first.

On Linux the port is usually `/dev/ttyACM0` or `/dev/ttyUSB0`. If you get an error opening it, your
user probably isn't in the group that owns it. You can see which one that is with `ls -l
/dev/ttyACM0`. It's often `dialout`, and then `sudo usermod -aG dialout $USER` adds you, after which
you have to log in again. If the board isn't found at the default speed, try `-b 115200`.


## The app for Linux

`host/packaging/linux/build.sh` makes two files, a folder with an installer that works on most
distributions, and a `.deb` for Debian and Ubuntu.

```
VERSION=0.1.0 host/packaging/linux/build.sh OUT tdisplay.zip
host/packaging/linux/check.sh OUT/allodial-key-0.1.0-linux-x86_64.tar.xz
```

`tdisplay.zip` is the firmware that the app will put on a board, made with `desktop.bundle`
([host/README.md](../host/README.md)). Without it the app can't set up a new board.

The package has its own copy of Qt, taken from the wheels named in `qt.txt` and checked by their
hashes, with the parts we don't use removed. Python and OpenSSL come from your system, so they get
their security updates from your distribution. You need Python 3.10 or later.

`check.sh` installs the package for a made-up user in a temporary folder, starts it, runs the tests
of the window on the installed copy, and removes it again. Set `QT` to a folder that has the whole
PySide6, because the tests use a module that isn't in the package.


## A release

When a tag like `1.1.0` is pushed, GitHub builds the firmware file for each board. The app only
accepts a file that's on a list signed by the release key, which is an owner key at the name
`allodial-key.release`:

```
cd host
python3 -m desktop.release make DIR                        # DIR has the files from the GitHub run
python3 -m desktop.release sign DIR --device serial:/dev/ttyACM0
python3 -m desktop.release check DIR
```

Then put the files and `firmware.json` on the releases page. The public half of the key goes in
`KEY` in `host/desktop/release.py`. We haven't made that key yet, so for now the app only offers
firmware you give it with `--firmware`. The builds are reproducible, so you can build the same tag
yourself and see if you get the same file.

What a version writes has to be readable by all the later ones, or people lose their passwords. So
each release also adds a folder to `host/tests/kept/` with the files it wrote and what has to come
out of them, and the tests open every one of those from then on. With the software device running:

```
cd host
DEVICE=tcp:127.0.0.1:30121 python3 -m tests.test_kept write 0.1.0
../phone/test.sh keep 0.1.0
```


## The emulator

`libjade` is the same firmware compiled for your computer, with something in place of each piece of
hardware. Only use it for testing, because anything that connects to it can read its storage.
There's more in [its README](../libjade/README.md).

```
export IDF_PATH=~/esp/esp-idf-v5.5.5
libjade/make_libjade.sh Debug --camera
build_linux/libjade/libjade_daemon --tcp 30121
```

This build presses its own buttons. Add `--no-ci` if you want it to wait for input.


## The tests

```
cd host
tests/c/build.sh                                       # the firmware's C, compiled for the host
curve/build.sh                                         # Bitcoin's signing library, which the app needs
python3 -m unittest discover -s tests -t .             # no device needed; the device tests skip
DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_device      # the emulator
DEVICE=serial:/dev/ttyACM0 INTERACTIVE=1 python3 -m unittest tests.test_device    # a board, debug build
```

They need Python 3.10 or later and no packages. [host/README.md](../host/README.md) lists the tests
and what they cover.


## Formatting

Run `./format.sh` on the C code before you commit. It uses clang-format 19.
