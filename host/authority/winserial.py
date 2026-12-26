"""A serial port on Windows, through kernel32: what device.py and desktop/flash.py need of one.

A board restarts when its RESET line (RTS) is held without its BOOT line (DTR).  A driver may turn both on when the port
is opened and off when it is closed, one after the other, so here both are let go at once and RESET always first."""

import ctypes
import errno
import time
from ctypes import c_char, c_int, c_uint8, c_uint16, c_uint32, c_void_p

from .device import DeviceBusy

READ_WRITE, OPEN_EXISTING, NO_HANDLE = 0xC0000000, 3, c_void_p(-1).value
IN_USE = (5, 32, 170)           # access denied, sharing violation, busy.  A free port is open to every user
SET_RTS, CLEAR_RTS, SET_DTR, CLEAR_DTR = 3, 4, 5, 6
PURGE_ALL = 15
FOREVER = 0xFFFFFFFF
WRITE_MS = 5000


class Settings(ctypes.Structure):
    """DCB in winbase.h"""
    _fields_ = [('size', c_uint32), ('baud', c_uint32), ('flags', c_uint32), ('reserved', c_uint16),
                ('xon_limit', c_uint16), ('xoff_limit', c_uint16), ('bits', c_uint8), ('parity', c_uint8),
                ('stop', c_uint8), ('xon', c_char), ('xoff', c_char), ('error', c_char), ('end', c_char),
                ('event', c_char), ('reserved1', c_uint16)]


def kernel32():
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateFileW.restype = c_void_p
    k.CreateFileW.argtypes = [ctypes.c_wchar_p, c_uint32, c_uint32, c_void_p, c_uint32, c_uint32, c_void_p]
    for name, *args in (('CloseHandle',), ('SetupComm', c_uint32, c_uint32), ('GetCommState', c_void_p),
                        ('SetCommState', c_void_p), ('SetCommTimeouts', c_void_p), ('EscapeCommFunction', c_uint32),
                        ('PurgeComm', c_uint32), ('ClearCommError', c_void_p, c_void_p),
                        ('ReadFile', c_void_p, c_uint32, c_void_p, c_void_p),
                        ('WriteFile', c_void_p, c_uint32, c_void_p, c_void_p)):
        f = getattr(k, name)
        f.restype, f.argtypes = c_int, [c_void_p, *args]
    return k


def last_error() -> int:
    return ctypes.get_last_error()


class Port:
    """`path` is COM3 or the like."""
    def __init__(self, path: str, baud: int = 115200, wait: float = 3):
        self._k, end = kernel32(), time.monotonic() + wait
        while True:
            self._h = self._k.CreateFileW('\\\\.\\' + path, READ_WRITE, 0, None, OPEN_EXISTING, 0, None)
            if self._h != NO_HANDLE:
                break
            code = last_error()
            if code not in IN_USE:
                raise OSError(errno.ENODEV, f'{path} could not be opened (Windows error {code})')
            if time.monotonic() >= end:
                raise DeviceBusy(0, 'another program is using the device')
            time.sleep(0.05)
        try:
            self._ms = None
            self.lines(False, False)
            self._must(self._k.SetupComm(self._h, 4096, 4096))
            self.speed(baud)
            self.flush()
        except BaseException:
            self.close()
            raise

    def _must(self, ok):
        """Never a PermissionError: that is what Windows calls a board that was unplugged."""
        if not ok:
            raise OSError(errno.EIO, f'the serial port failed (Windows error {last_error()})')

    def speed(self, baud: int):
        s = Settings(size=ctypes.sizeof(Settings))
        self._must(self._k.GetCommState(self._h, ctypes.byref(s)))
        # 8 data bits, no parity, 1 stop bit, no flow control, and both lines left to lines()
        s.baud, s.flags, s.bits, s.parity, s.stop = baud, 1, 8, 0, 0
        self._must(self._k.SetCommState(self._h, ctypes.byref(s)))

    def lines(self, boot: bool, reset: bool):
        """Hold BOOT (DTR) or RESET (RTS) low.  DTR comes last: Windows' own USB driver passes RTS on only with it."""
        dtr, rts = SET_DTR if boot else CLEAR_DTR, SET_RTS if reset else CLEAR_RTS
        for what in (dtr, rts, dtr) if reset else (rts, dtr):
            self._must(self._k.EscapeCommFunction(self._h, what))

    def flush(self):
        self._must(self._k.PurgeComm(self._h, PURGE_ALL))

    def write(self, data: bytes):
        self._timeouts(1)
        n = c_uint32()
        while data:
            self._must(self._k.WriteFile(self._h, data[:4096], min(len(data), 4096), ctypes.byref(n), None))
            if not n.value:
                raise TimeoutError('the device takes no data')
            data = data[n.value:]

    def read(self, timeout: float) -> bytes:
        """What there is, or what comes first within `timeout` seconds."""
        self._timeouts(max(1, min(int(timeout * 1000), FOREVER - 1)))
        buf, n = ctypes.create_string_buffer(4096), c_uint32()
        self._must(self._k.ReadFile(self._h, buf, 4096, ctypes.byref(n), None))
        if not n.value:         # nothing came, or it is gone
            self._must(self._k.ClearCommError(self._h, ctypes.byref(c_uint32()), None))
        return buf.raw[:n.value]

    def _timeouts(self, ms: int):
        if ms != self._ms:
            self._must(self._k.SetCommTimeouts(self._h, (c_uint32 * 5)(FOREVER, FOREVER, ms, 0, WRITE_MS)))
            self._ms = ms

    def close(self):
        try:
            self.lines(False, False)
        except OSError:
            pass
        self._k.CloseHandle(self._h)
