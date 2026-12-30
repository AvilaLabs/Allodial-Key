"""ECDSA on NIST's P-256 with SHA-256, for passkeys that a seed on this computer makes (docs/PASSKEYS.md).  Sites take no
other curve from everybody.  Nothing else in this program uses it.

OpenSSL does all of it, whose time does not depend on the key.  Without it there are no such passkeys: a plain Python
version would say something about the key by how long it takes."""

import ctypes

from . import aead

ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
SPKI = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')     # what stands before x and y of a public key


class NoP256(RuntimeError):
    pass


def _load():
    p, i, n = ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t
    try:
        lib = ctypes.CDLL(aead._path())
        for name, res, args in (('d2i_AutoPrivateKey', p, [p, p, ctypes.c_long]), ('i2d_PUBKEY', i, [p, p]), ('EVP_PKEY_free', None, [p]),
                                ('EVP_MD_CTX_new', p, []), ('EVP_MD_CTX_free', None, [p]), ('EVP_sha256', p, []),
                                ('EVP_DigestSignInit', i, [p, p, p, p, p]), ('EVP_DigestSign', i, [p, p, p, ctypes.c_char_p, n]),
                                ('EVP_DigestVerifyInit', i, [p, p, p, p, p]),
                                ('EVP_DigestVerify', i, [p, ctypes.c_char_p, n, ctypes.c_char_p, n])):
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = res, args
        return lib
    except (OSError, AttributeError, TypeError, ImportError, IndexError):
        return None


class _Key:
    def __init__(self, secret: int):
        if not 0 < secret < ORDER:
            raise ValueError('bad key')
        self.lib = _load()
        if not self.lib:
            raise NoP256('OpenSSL is missing')
        # an ECPrivateKey as SEC 1 writes it, with the curve and without the public key
        der = bytearray(bytes.fromhex('30310201010420') + secret.to_bytes(32, 'big') + bytes.fromhex('a00a06082a8648ce3d030107'))
        raw = (ctypes.c_ubyte * len(der)).from_buffer(der)
        at = ctypes.c_void_p(ctypes.addressof(raw))
        self.key = self.lib.d2i_AutoPrivateKey(None, ctypes.byref(at), len(der))
        ctypes.memset(raw, 0, len(der))
        if not self.key:
            raise NoP256('OpenSSL failed')

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.lib.EVP_PKEY_free(self.key)

    def public(self) -> bytes:
        size = self.lib.i2d_PUBKEY(self.key, None)
        if size != len(SPKI) + 64:
            raise NoP256('OpenSSL failed')
        out = ctypes.create_string_buffer(size)
        at = ctypes.c_void_p(ctypes.addressof(out))
        if self.lib.i2d_PUBKEY(self.key, ctypes.byref(at)) != size or not out.raw.startswith(SPKI):
            raise NoP256('OpenSSL failed')
        return out.raw[len(SPKI):]

    def _with(self, begin, act):
        ctx = self.lib.EVP_MD_CTX_new()
        try:
            if not ctx or begin(ctx, None, self.lib.EVP_sha256(), None, self.key) != 1 or act(ctx) != 1:
                raise NoP256('OpenSSL failed')
        finally:
            self.lib.EVP_MD_CTX_free(ctx)

    def sign(self, message: bytes) -> bytes:
        out, size = ctypes.create_string_buffer(80), ctypes.c_size_t(80)
        self._with(self.lib.EVP_DigestSignInit, lambda c: self.lib.EVP_DigestSign(c, out, ctypes.byref(size), message, len(message)))
        signature = out.raw[:size.value]
        # one that a fault has spoiled could give the key away, so it goes nowhere
        self._with(self.lib.EVP_DigestVerifyInit, lambda c: self.lib.EVP_DigestVerify(c, signature, len(signature), message, len(message)))
        return signature


def public(secret: int) -> bytes:
    """x || y"""
    with _Key(secret) as k:
        return k.public()


def sign(secret: int, message: bytes) -> bytes:
    """A signature over the SHA-256 of the message, in DER as sites expect it."""
    with _Key(secret) as k:
        return k.sign(message)
