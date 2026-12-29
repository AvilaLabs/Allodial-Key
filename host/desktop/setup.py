"""Setting up a board, without the window: finding it, installing the firmware, and the first unlock."""

import glob
import os
import re
import sys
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
    if sys.platform == 'darwin':
        return _mac_ports()
    if sys.platform == 'win32':
        return _windows_ports()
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


def no_ports() -> list:
    """For an app that was started without devices"""
    return []


def _mac_ports(dev: str = '/dev') -> list:
    """The USB serial ports, whatever their chip.  Beside its own driver a Mac may have the chip maker's, and then one
    board has two ports with the same ending: that driver's is taken."""
    found = {}
    for kind in ('usbserial', 'usbmodem', 'SLAB_USBtoUART', 'wchusbserial'):
        for path in sorted(glob.glob(os.path.join(dev, f'cu.{kind}*'))):
            ending = path.partition(f'cu.{kind}')[2].lstrip('-')
            found[ending or path] = path
    return sorted(found.values())


def _windows_ports() -> list:
    """The ports there are now, of which the registry says that they belong to one of those chips."""
    import winreg
    local, usb = winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Enum\USB'

    def each(path, get):
        try:
            with winreg.OpenKey(local, path) as key:
                i = 0
                while True:
                    yield get(key, i)
                    i += 1
        except OSError:         # no such key, or no more in it
            return
    here = {value for _, value, _ in each(r'HARDWARE\DEVICEMAP\SERIALCOMM', winreg.EnumValue)}
    found = set()
    for chip in each(usb, winreg.EnumKey):
        m = re.match(r'VID_(\w{4})&PID_(\w{4})', chip, re.I)
        if m and f'{m[1]}:{m[2]}'.lower() in USB_CHIPS:
            for unit in each(rf'{usb}\{chip}', winreg.EnumKey):
                found |= {value for name, value, _ in each(rf'{usb}\{chip}\{unit}\Device Parameters', winreg.EnumValue)
                          if name == 'PortName'}
    return sorted(here & found, key=lambda port: (len(port), port))


def look(dev, tries: int = 1):
    """What a board says about itself, or None if it does not run this firmware."""
    for _ in range(tries):
        try:
            info = dev.call('get_version_info', {'nonblocking': True}, timeout=1.5)
        except (TimeoutError, DeviceError):
            continue
        if isinstance(info, dict) and 'JADE_STATE' in info:
            v = info.get('JADE_VERSION')        # it is shown, and a look-alike could write a letter there
            return info | {'JADE_VERSION': v if isinstance(v, str) and re.fullmatch(r'[0-9A-Za-z.+-]{1,40}', v) else 'unknown'}
    return None


def install(path: str, bundle, say=lambda phase, share: None, erase_key: bool = False,
            open_port=flash.Port, open_device=Device.serial, keep: bool = False) -> dict:
    """Put the firmware on the board at `path` and return what it says of itself afterwards.  A board that already
    holds a key is refused unless `erase_key`: its seed goes with everything else.  With `keep` the key stays."""
    careful = False
    try:
        if not erase_key and not keep:
            with open_device(path) as dev:
                info = look(dev, 2)
            if info and info.get('JADE_HAS_PIN'):
                raise HasKey('This device already holds a key. Installing again erases it, and only its seed words '
                                 'bring it back.')
            careful = not info
        port = open_port(path)
        try:
            flash.install(port, bundle, say, keep, careful)
        finally:
            port.close()
        say('start', 1)
        with open_device(path) as dev:
            info = look(dev, 12)
    except PermissionError:
        raise SetupError('This user may not use the port. The question mark says how to allow it.') from None
    except DeviceBusy:
        raise SetupError('Another program is using the board. Close it and try again.') from None
    except flash.InUse:
        raise HasKey('This device does not answer, and it may hold a key. Installing again erases it, and only its seed '
                     'words bring it back.') from None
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
    if not dev._holder_exchange(reply.get('result'), holder, 30, True):
        raise SetupError('Setup was stopped on the device. Nothing was saved.')
