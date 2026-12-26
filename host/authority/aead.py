"""ChaCha20-Poly1305 (RFC 8439), the cipher Bitcoin's own connections use (BIP324).

The system's OpenSSL library does the work when it is there, since Python's standard library offers no
cipher; the plain Python below does it otherwise, and checks the other in the tests.
"""

import ctypes
import ctypes.util
import glob
import hmac
import os
import struct
import sys

TAG_LEN = 16
_M32 = 0xffffffff


class BadTag(ValueError):
    pass


def _block(key_words, counter: int, nonce_words) -> bytes:
    start = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, *key_words, counter, *nonce_words]
    x = list(start)
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & _M32
            t = x[d] ^ x[a]
            x[d] = (t << 16 | t >> 16) & _M32
            x[c] = (x[c] + x[d]) & _M32
            t = x[b] ^ x[c]
            x[b] = (t << 12 | t >> 20) & _M32
            x[a] = (x[a] + x[b]) & _M32
            t = x[d] ^ x[a]
            x[d] = (t << 8 | t >> 24) & _M32
            x[c] = (x[c] + x[d]) & _M32
            t = x[b] ^ x[c]
            x[b] = (t << 7 | t >> 25) & _M32
    return struct.pack('<16I', *((a + b) & _M32 for a, b in zip(x, start)))


def chacha20(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    k, n = struct.unpack('<8I', key), struct.unpack('<3I', nonce)
    stream = b''.join(_block(k, counter + i, n) for i in range((len(data) + 63) // 64))[:len(data)]
    return (int.from_bytes(data, 'little') ^ int.from_bytes(stream, 'little')).to_bytes(len(data), 'little')


def poly1305(key: bytes, data: bytes) -> bytes:
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    acc = 0
    for i in range(0, len(data), 16):
        acc = (acc + int.from_bytes(data[i:i + 16] + b'\x01', 'little')) * r % ((1 << 130) - 5)
    return ((acc + int.from_bytes(key[16:32], 'little')) & ((1 << 128) - 1)).to_bytes(16, 'little')


def _tag(key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    def pad(b):
        return b + bytes(-len(b) % 16)
    return poly1305(chacha20(key, 0, nonce, bytes(32)), pad(aad) + pad(ct) + struct.pack('<QQ', len(aad), len(ct)))


def _py_encrypt(key: bytes, nonce: bytes, aad: bytes, data: bytes) -> bytes:
    ct = chacha20(key, 1, nonce, data)
    return ct + _tag(key, nonce, aad, ct)


def _py_decrypt(key: bytes, nonce: bytes, aad: bytes, data: bytes) -> bytes:
    ct, tag = data[:-TAG_LEN], data[-TAG_LEN:]
    if not hmac.compare_digest(tag, _tag(key, nonce, aad, ct)):
        raise BadTag('not made with this key, or changed since')
    return chacha20(key, 1, nonce, ct)


# -- OpenSSL ---------------------------------------------------------------------

_GET_TAG, _SET_TAG = 0x10, 0x11


def _path() -> str:
    """On macOS and Windows the one Python came with: macOS ends a program that loads the system's own."""
    if sys.platform not in ('darwin', 'win32'):
        return ctypes.util.find_library('crypto') or 'libcrypto.so.3'
    import _hashlib             # on macOS its functions are found through this module
    if sys.platform == 'darwin':
        return _hashlib.__file__
    return glob.glob(os.path.join(os.path.dirname(_hashlib.__file__), 'libcrypto-3*.dll'))[0]


def _load():
    try:
        lib = ctypes.CDLL(_path())
        p, i, b = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        for name, res, args in (('EVP_CIPHER_CTX_new', p, []), ('EVP_CIPHER_CTX_free', None, [p]),
                                ('EVP_chacha20_poly1305', p, []), ('EVP_CipherInit_ex', i, [p, p, p, b, b, i]),
                                ('EVP_CipherUpdate', i, [p, p, ctypes.POINTER(i), b, i]),
                                ('EVP_CipherFinal_ex', i, [p, p, ctypes.POINTER(i)]),
                                ('EVP_CIPHER_CTX_ctrl', i, [p, i, i, p])):
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = res, args
        return lib if lib.EVP_chacha20_poly1305() else None
    except (OSError, AttributeError, TypeError, ImportError, IndexError):
        return None


_ssl = _load()


def _ssl_run(key: bytes, nonce: bytes, aad: bytes, data: bytes, encrypting: bool, tag: bytes = None) -> bytes:
    ctx = _ssl.EVP_CIPHER_CTX_new()
    if not ctx:
        raise MemoryError('EVP_CIPHER_CTX_new')
    try:
        out, n = ctypes.create_string_buffer(len(data) + 64), ctypes.c_int(0)

        def must(ok):
            if ok != 1:
                raise RuntimeError('OpenSSL failed')
        must(_ssl.EVP_CipherInit_ex(ctx, _ssl.EVP_chacha20_poly1305(), None, key, nonce, int(encrypting)))
        if aad:
            must(_ssl.EVP_CipherUpdate(ctx, None, ctypes.byref(n), aad, len(aad)))
        n.value = 0
        if data:
            must(_ssl.EVP_CipherUpdate(ctx, out, ctypes.byref(n), data, len(data)))
        if n.value != len(data):
            raise RuntimeError('OpenSSL failed')
        if not encrypting:
            must(_ssl.EVP_CIPHER_CTX_ctrl(ctx, _SET_TAG, TAG_LEN, ctypes.create_string_buffer(tag, TAG_LEN)))
        end = ctypes.create_string_buffer(64)
        if _ssl.EVP_CipherFinal_ex(ctx, end, ctypes.byref(n)) != 1:
            if encrypting:
                raise RuntimeError('OpenSSL failed')
            raise BadTag('not made with this key, or changed since')
        result = out.raw[:len(data)]
        if encrypting:
            t = ctypes.create_string_buffer(TAG_LEN)
            must(_ssl.EVP_CIPHER_CTX_ctrl(ctx, _GET_TAG, TAG_LEN, t))
            result += t.raw
        return result
    finally:
        _ssl.EVP_CIPHER_CTX_free(ctx)


def _check(key, nonce):
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError('a 32-byte key and a 12-byte nonce')


def encrypt(key: bytes, nonce: bytes, aad: bytes, data: bytes) -> bytes:
    """The ciphertext with its 16-byte tag."""
    _check(key, nonce)
    return _ssl_run(key, nonce, aad, data, True) if _ssl else _py_encrypt(key, nonce, aad, data)


def decrypt(key: bytes, nonce: bytes, aad: bytes, data: bytes) -> bytes:
    """The plaintext, or BadTag."""
    _check(key, nonce)
    if len(data) < TAG_LEN:
        raise BadTag('too short')
    if _ssl:
        return _ssl_run(key, nonce, aad, data[:-TAG_LEN], False, data[-TAG_LEN:])
    return _py_decrypt(key, nonce, aad, data)
