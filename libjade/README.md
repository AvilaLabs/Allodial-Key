# libjade

libjade provides the Allodial Key firmware in a native library.

It can be thought of as an emulated or virtual Allodial Key device that runs using
native code in the address space of the application linked to it.

libjade exposes several RPC calls that allow an external program to read
and write storage, fetch the screen contents, and push input events
to/from the emulated device. These RPC calls mean that a libjade
instance is NOT SECURE FROM EXTERNAL APPLICATIONS, and that SECRET DATA CAN
BE READ FROM THE RUNNING FIRMWARE.

This initial implementation is HIGHLY EXPERIMENTAL AND INCOMPLETE, and
should UNDER NO CIRCUMSTANCES BE USED BEYOND DEVELOPMENT AND TESTING.

## Building and running

libjade is built using cmake. You must have `IDF_PATH` set in your environment
in the same way as when doing normal jade development. Note that the idf
tooling is not used, but the idf-provided mbed-tls library is built natively.

To build, run:

```
./libjade/make_libjade.sh [Debug|Release|RelWithDebInfo|MinSizeRel|Sanitize]
```

The above command builds the files `libjade.[so|dylib]`, `libjade_static.a` and
`libjade_daemon` in the directory `build_linux/libjade/`.

Use `--help` to print other command line options.  `--camera` adds the camera (the air-gap QR transport): the
host pushes frames with the `set_camera_bytes` libjade request, and reads the screen with `get_display_bytes`.

See `libjade/libjade.h` for the exposed programmatic interface, and
the function `process_libjade_request()` in `libjade/libjade.c` to
see the available libjade-specific RPC calls available.

The standard build is what the host's device tests run against, from the root of this repo:

```
build_linux/libjade/libjade_daemon --tcp 30121 &
cd host && DEVICE=tcp:127.0.0.1:30121 python3 -m unittest tests.test_device
```

Note that the standard build uses CI-mode, where the firmware auto-selects a
default option (OK/continue) instead of waiting for user input. To provide
your own user input programmatically, build with `--no-ci` (see `--help`).

`libjade_daemon` exposes the emulated device over TCP, a socket or a pseudo serial port (`--help`), and
`host/authority/device.py` talks to it exactly as to a board.  `host/tests/ui_driver.py` reads its screen and
presses its buttons.

## Status

- All remaining message handlers are implemented.
- GUI activities arising from the dashboard process are currently leaked.
- Some operations that are expected to be constant-time are currently not.
- Sensitive stack clearing is not implemented.
- Memory is not locked from paging.
- No safety or security analysis has been performed on any code under the
  `libjade/` directory.
- The programmatic interface is not stable and may change in future releases,
  including in incompatible ways.

## Implementation

Portions of the expected runtime/hardware environment are implemented using
native code stubs. Some portions of the firmware itself are also
re-implemented as stubs.

On startup, the firmware code runs in a separate thread and processes
messages using the standard CBOR interface and the standard firmware code.
Threads for the GUI, events etc are handled in the same way as the native
firmware, using the host O/S threading support via pthreads.
