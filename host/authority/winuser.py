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
    return _find(socket.AF_INET, client, server) or _find(socket.AF_INET6, client, server)


def _find(family: int, client, server) -> int:
    """A program may come by way of IPv6 too, which has a table of its own and writes 127.0.0.1 as ::ffff:127.0.0.1."""
    f = ctypes.WinDLL('iphlpapi').GetExtendedTcpTable
    f.argtypes, f.restype = [c_void_p, c_void_p, c_int, c_uint32, c_int, c_uint32], c_uint32
    size = c_uint32(1 << 16)
    for _ in range(5):          # it may grow meanwhile
        buf = ctypes.create_string_buffer(size.value)
        if not f(buf, ctypes.byref(size), 0, family, CONNECTIONS, 0):
            break
    else:
        return 0
    old = family == socket.AF_INET
    row = struct.Struct('<4x4s2s2x4s2s2xI' if old else '<16s4x2s2x16s4x2s2x4xI')
    want = [(b'' if old else b'\0' * 10 + b'\xff\xff') + socket.inet_aton(host) if part == 0 else struct.pack('!H', port)
            for host, port in (client, server) for part in (0, 1)]
    for i in range(struct.unpack_from('<I', buf)[0]):
        *at, program = row.unpack_from(buf, 4 + row.size * i)
        if at == want:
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
    if not program:
        return True
    theirs = user(program)
    return theirs is not None and theirs != user(os.getpid())
