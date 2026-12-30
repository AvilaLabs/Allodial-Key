"""What the device makes when it signs with ECDSA (docs/PUBLIC.md section 3), for the tests: libsecp256k1's own derivation of
the nonce, RFC 6979 with the computer's commitment as additional data, and the computer's entropy added to it."""

import hmac

from authority.secp import ECDSA_POINT_TAG, G, N, ecdsa_host_commit, int_from, point_mul, ser_compressed, tagged_hash


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, 'sha256')


def nonce(key: bytes, msg: bytes, more: bytes) -> int:
    """RFC 6979 section 3.2 with `more` as the additional data of section 3.6"""
    data = key + (int_from(msg) % N).to_bytes(32, 'big') + more
    k, v = bytes(32), b'\x01' * 32
    for part in (b'\x00', b'\x01'):
        k = _hmac(k, v + part + data)
        v = _hmac(k, v)
    while True:
        v = _hmac(k, v)
        if 0 < int_from(v) < N:
            return int_from(v)
        k = _hmac(k, v + b'\x00')
        v = _hmac(k, v)


def sign(key: bytes, msg: bytes, rho: bytes) -> tuple:
    """(what the device commits to, the signature)"""
    k0 = nonce(key, msg, ecdsa_host_commit(rho))
    r0 = ser_compressed(point_mul(G, k0))
    k = (k0 + int_from(tagged_hash(ECDSA_POINT_TAG, r0 + rho))) % N
    r = point_mul(G, k)[0] % N
    s = pow(k, -1, N) * (int_from(msg) + r * int_from(key)) % N
    return r0, r.to_bytes(32, 'big') + min(s, N - s).to_bytes(32, 'big')
