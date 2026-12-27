"""NIST's P-256, slow and only to check the device by: a public key from a private one, and a signature."""

import hashlib

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def add(p, q):
    if p is None or q is None:
        return p or q
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        m = (3 * p[0] * p[0] - 3) * pow(2 * p[1], -1, P)
    else:
        m = (q[1] - p[1]) * pow(q[0] - p[0], -1, P)
    x = (m * m - p[0] - q[0]) % P
    return x, (m * (p[0] - x) - p[1]) % P


def mul(k, p=G):
    out = None
    while k:
        if k & 1:
            out = add(out, p)
        p, k = add(p, p), k >> 1
    return out


def public(d: int) -> bytes:
    x, y = mul(d)
    return x.to_bytes(32, 'big') + y.to_bytes(32, 'big')


def der(sig: bytes) -> tuple:
    """(r, s), and only as DER writes them."""
    def number(raw):
        n = raw[1]
        v = raw[2:2 + n]
        if raw[0] != 2 or len(v) != n or not n or v[0] & 0x80 or (n > 1 and not v[0] and not v[1] & 0x80):
            raise ValueError('not DER')
        return int.from_bytes(v, 'big'), raw[2 + n:]
    if sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError('not DER')
    r, rest = number(sig[2:])
    s, rest = number(rest)
    if rest:
        raise ValueError('not DER')
    return r, s


def verify(public_key: bytes, digest: bytes, sig: bytes) -> bool:
    q = int.from_bytes(public_key[:32], 'big'), int.from_bytes(public_key[32:], 'big')
    r, s = der(sig)
    if (q[1] ** 2 - q[0] ** 3 + 3 * q[0] - B) % P or not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    point = add(mul(int.from_bytes(digest, 'big') * w % N), mul(r * w % N, q))
    return point is not None and point[0] % N == r


def sign(d: int, digest: bytes) -> bytes:
    """As DER.  For a made up device: the number that must be secret is not chosen with care."""
    k = int.from_bytes(hashlib.sha256(d.to_bytes(32, 'big') + digest).digest(), 'big') % N
    r = mul(k)[0] % N
    s = pow(k, -1, N) * (int.from_bytes(digest, 'big') + r * d) % N
    parts = b''.join(b'\x02' + bytes([len(v)]) + v for v in (n.to_bytes(n.bit_length() // 8 + 1, 'big') for n in (r, s)))
    return b'\x30' + bytes([len(parts)]) + parts
