"""Setting up a board, without the window: finding it, installing the firmware, and the first unlock."""

import glob
import os
import time

from authority.device import Device, DeviceBusy, DeviceError, framed

from . import flash

BOARDS = {'tdisplay': 'LilyGO T-Display'}       # those tried by hand
BOARD_TYPES = {'TTGO_TDISPLAY': 'tdisplay'}     # as the device names them
USB_CHIPS = {'1a86:55d4', '1a86:7523', '10c4:ea60'}     # the USB serial chips on them: CH9102, CH340, CP2104


class SetupError(Exception):
    """Said to the person as it is."""


class HasKey(SetupError):
    """The board already holds somebody's key."""


def ports(sys_tty: str = '/sys/class/tty') -> list:
    """The serial ports whose USB chip is one of those."""
    found = []
    for tty in sorted(glob.glob(os.path.join(sys_tty, 'tty[AU]*'))):
        usb = os.path.realpath(os.path.join(tty, 'device'))
        for _ in range(3):      # the USB device is one or two folders up from its port
            try:
                with open(os.path.join(usb, 'idVendor')) as v, open(os.path.join(usb, 'idProduct')) as p:
                    if f'{v.read().strip()}:{p.read().strip()}' in USB_CHIPS:
                        found.append('/dev/' + os.path.basename(tty))
                break
            except OSError:
                usb = os.path.dirname(usb)
    return found


def look(dev, tries: int = 1):
    """What a board says about itself, or None if it does not run this firmware."""
    for _ in range(tries):
        try:
            info = dev.call('get_version_info', {'nonblocking': True}, timeout=1.5)
        except (TimeoutError, DeviceError):
            continue
        if isinstance(info, dict) and 'JADE_STATE' in info:
            return info
    return None


def install(path: str, bundle, say=lambda phase, share: None, erase_key: bool = False,
            open_port=flash.Port, open_device=Device.serial, keep: bool = False) -> dict:
    """Put the firmware on the board at `path` and return what it says of itself afterwards.  A board that already
    holds a key is refused unless `erase_key`: its seed goes with everything else.  With `keep` the key stays."""
    try:
        if not erase_key and not keep:
            with open_device(path) as dev:
                info = look(dev, 2)
            if info and info.get('JADE_HAS_PIN'):
                raise HasKey('This device already holds a key. Installing again erases it, and only its seed words '
                                 'bring it back.')
        port = open_port(path)
        try:
            flash.install(port, bundle, say, keep)
        finally:
            port.close()
        say('start', 1)
        with open_device(path) as dev:
            info = look(dev, 12)
    except PermissionError:
        raise SetupError('This user may not use the port. The question mark says how to allow it.') from None
    except DeviceBusy:
        raise SetupError('Another program is using the board. Close it and try again.') from None
    except flash.FlashError as e:
        raise SetupError(str(e)) from None
    except OSError:
        raise SetupError('The board was unplugged. Plug it in and try again.') from None
    if not info:
        raise SetupError('The software was installed but the board did not start. Unplug it and plug it in again.')
    if info['JADE_VERSION'] != bundle.version:
        raise SetupError(f'The board runs another version ({info["JADE_VERSION"]}) than the one installed.')
    return info


def first_unlock(dev, holder, say=lambda phase: None, timeout: float = 3600):
    """The seed and the PIN, chosen on the device.  `say` hears 'seed', then 'pin' once there is a seed, then 'link'.
    The device's unlock secret goes to `holder` before the device is told that it is kept."""
    info = look(dev, 2)
    if not info:
        raise SetupError('The device does not answer. Unplug it and plug it in again.')
    if info.get('JADE_HAS_PIN'):
        raise SetupError('This device is already set up.')
    dev.send('setup', 'auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
    phase, deadline = 'seed', time.monotonic() + timeout
    say(phase)
    while True:
        try:
            reply = dev._read_message(1)
        except TimeoutError:
            if time.monotonic() > deadline:
                raise SetupError('Nothing happened on the device for an hour. Start this step again.') from None
            # answered at once, whatever the device is showing
            dev.t.write(framed({'id': 'look', 'method': 'get_version_info', 'params': {'nonblocking': True}}))
            continue
        if reply['id'] == 'look' and phase == 'seed' and reply.get('result', {}).get('JADE_STATE') == 'UNSAVED':
            phase = 'pin'
            say(phase)
        if reply['id'] == 'setup':
            break
    if 'error' in reply:
        raise SetupError('Setup was stopped on the device. Nothing was saved.')
    if reply.get('result') is not False:
        say('link')
    if not dev._holder_exchange(reply.get('result'), holder, 30):
        raise SetupError('Setup was stopped on the device. Nothing was saved.')
