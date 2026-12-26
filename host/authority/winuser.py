"""Whose program is at the other end of a connection on this computer, on Windows."""

import ctypes
import os
import socket
import struct
from ctypes import c_int, c_uint32, c_void_p

QUERY_PROCESS, QUERY_TOKEN, TOKEN_USER = 0x1000, 8, 1
CONNECTIONS = 4         # TCP_TABLE_OWNER_PID_CONNECTIONS
DENIED = 5


def _program(client, server) -> int:
    """The id of the process that opened this connection, or 0."""
    f = ctypes.WinDLL('iphlpapi').GetExtendedTcpTable
    f.argtypes, f.restype = [c_void_p, c_void_p, c_int, c_uint32, c_int, c_uint32], c_uint32
    size = c_uint32(1 << 16)
    for _ in range(5):          # it may grow meanwhile
        buf = ctypes.create_string_buffer(size.value)
        if not f(buf, ctypes.byref(size), 0, socket.AF_INET, CONNECTIONS, 0):
            break
    else:
        return 0
    ends = b''.join(struct.pack('!4sH2x', socket.inet_aton(host), port) for host, port in (client, server))
    for i in range(struct.unpack_from('<I', buf)[0]):
        _, *at, program = struct.unpack_from('<I4sH2x4sH2xI', buf, 4 + 24 * i)
        if struct.pack('<4sH2x4sH2x', *at) == ends:
            return program
    return 0


def user(program: int):
    """The user's id (SID) of a process, b'' if this user may not even ask, None if it cannot be told."""
    k, a = ctypes.WinDLL('kernel32', use_last_error=True), ctypes.WinDLL('advapi32')
    k.OpenProcess.restype = c_void_p
    k.OpenProcess.argtypes, k.CloseHandle.argtypes = [c_uint32, c_int, c_uint32], [c_void_p]
    a.OpenProcessToken.argtypes = [c_void_p, c_uint32, c_void_p]
    a.GetTokenInformation.argtypes = [c_void_p, c_int, c_void_p, c_uint32, c_void_p]
    a.GetLengthSid.argtypes, a.GetLengthSid.restype = [c_void_p], c_uint32
    process, token, buf = k.OpenProcess(QUERY_PROCESS, 0, program), c_void_p(), ctypes.create_string_buffer(256)
    if not process:
        return b'' if ctypes.get_last_error() == DENIED else None
    try:
        if not a.OpenProcessToken(process, QUERY_TOKEN, ctypes.byref(token)):
            return None         # a program of this user's that runs as administrator, say
        try:
            if not a.GetTokenInformation(token, TOKEN_USER, buf, len(buf), ctypes.byref(c_uint32())):
                return None
            sid = c_void_p.from_buffer(buf).value
            return ctypes.string_at(sid, a.GetLengthSid(sid))
        finally:
            k.CloseHandle(token)
    finally:
        k.CloseHandle(process)


def another(client, port: int) -> bool:
    program = _program(client[:2], ('127.0.0.1', port))
    theirs = user(program) if program else None
    return theirs is not None and theirs != user(os.getpid())
