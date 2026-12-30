"""Hash-based signatures: SLH-DSA-SHA2-128f, which NIST published as FIPS 205.

An owner key has one of these beside its key on the curve, for the day somebody breaks the curve.  Any program that knows the
standard can check the signatures: they are the pure kind with an empty context, over the 32 bytes that the BIP340 signature is
over too.

Two things here are ours, and neither shows in a signature.  The three seeds of a key come from its 32-byte secret by tagged
hashes, where the standard draws them at random.  And with a device the randomizer R is made by the device and the computer
together (device_part, randomizer), where the standard has the signer make it alone.  The rest of a signature follows from the
key, the message and R, so the computer can check that the device hid nothing in it.  sign() makes R as the standard says.

  N = 16          bytes of a hash value
  H = 66          height of all the trees together
  D = 22          layers, each with a tree of 2^3 one-time keys
  K = 33, A = 6   few-time layer: 33 trees of 64 secrets
  W = 16          steps of a chain, 35 chains in a one-time key

A public key has 32 bytes and a signature 17,088.  The numbers of the algorithms below are those of the standard.
"""

import hashlib
import hmac
import os
import struct

N, H, D, K, A, W = 16, 66, 22, 33, 6, 16
HP = H // D                     # height of each layer's tree
LOGW = 4
L1 = 8 * N // LOGW              # 32 chains for the message
L2 = 3                          # and 3 for the checksum
L = L1 + L2
FORS_LEN = K * (A + 1) * N
LAYER_LEN = (L + HP) * N
SIG_LEN = N + FORS_LEN + D * LAYER_LEN
PK_LEN = 2 * N
MD_LEN, TREE_LEN, LEAF_LEN = 25, 8, 1       # the message digest in pieces: K*A bits, H-HP bits and HP bits, in whole bytes

TAG = 'authority/v0/slh-dsa/'
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)      # kinds of address

assert HP * D == H and SIG_LEN == 17088 and MD_LEN * 8 >= K * A and TREE_LEN * 8 >= H - HP


def _tagged(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256((TAG + tag).encode()).digest()
    return hashlib.sha256(t + t + data).digest()


# -- hashes (section 11.2.1) ------------------------------------------------------

def _start(pk_seed: bytes):
    """SHA-256 after the first block, which is the same in every hash of a key."""
    return hashlib.sha256(pk_seed.ljust(64, b'\0'))


_adrs = struct.Struct('>BQBIII').pack       # layer, tree, kind, key pair, chain or height, hash or index


def _t(start, ad: bytes, data: bytes) -> bytes:
    """F, H, T and PRF, which are one and the same with SHA-256."""
    h = start.copy()
    h.update(ad + data)
    return h.digest()[:N]


def _h_msg(r: bytes, pk: bytes, m: bytes):
    """The digest for the few-time layer, and the tree and the leaf at the bottom that sign it."""
    seed = r + pk[:N] + hashlib.sha256(r + pk + m).digest()
    out = b''.join(hashlib.sha256(seed + i.to_bytes(4, 'big')).digest() for i in range(2))     # MGF1
    tree = int.from_bytes(out[MD_LEN:MD_LEN + TREE_LEN], 'big') & ((1 << (H - HP)) - 1)
    return out[:MD_LEN], tree, out[MD_LEN + TREE_LEN] & ((1 << HP) - 1)


def prf_msg(sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
    return hmac.digest(sk_prf, opt_rand + m, 'sha256')[:N]


# -- keys -------------------------------------------------------------------------

class Key:
    """A key from 32 secret bytes (a hardened BIP32 private key)."""

    def __init__(self, secret32: bytes):
        if len(secret32) != 32:
            raise ValueError('bad secret')
        self._set(*(_tagged(what, secret32)[:N] for what in ('sk-seed', 'sk-prf', 'pk-seed')))

    @classmethod
    def from_seeds(cls, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> 'Key':
        """Algorithm 18, for the tests."""
        key = cls.__new__(cls)
        key._set(sk_seed, sk_prf, pk_seed)
        return key

    def _set(self, sk_seed, sk_prf, pk_seed):
        self.sk_seed, self.sk_prf, self.pk_seed = sk_seed, sk_prf, pk_seed
        self.root = _tree(_start(pk_seed), sk_seed, D - 1, 0, 0)[1]

    @property
    def public(self) -> bytes:
        return self.pk_seed + self.root


# -- one-time keys (algorithms 5 to 8) -----------------------------------------------

def _digits(node: bytes) -> list:
    d = [x for b in node for x in (b >> 4, b & 15)]
    csum = sum(W - 1 - x for x in d)
    return d + [csum >> 8, csum >> 4 & 15, csum & 15]


def _chain(st, x, first, end, layer, tree, kp, c):
    for s in range(first, end):
        x = _t(st, _adrs(layer, tree, WOTS_HASH, kp, c, s), x)
    return x


def _wots_secret(st, sk_seed, layer, tree, kp, c):
    return _t(st, _adrs(layer, tree, WOTS_PRF, kp, c, 0), sk_seed)


def _wots_pk(st, sk_seed, layer, tree, kp):
    ends = b''.join(_chain(st, _wots_secret(st, sk_seed, layer, tree, kp, c), 0, W - 1, layer, tree, kp, c) for c in range(L))
    return _t(st, _adrs(layer, tree, WOTS_PK, kp, 0, 0), ends)


def _wots_sign(st, sk_seed, node, layer, tree, kp):
    return b''.join(_chain(st, _wots_secret(st, sk_seed, layer, tree, kp, c), 0, d, layer, tree, kp, c)
                    for c, d in enumerate(_digits(node)))


def _wots_pk_from_sig(st, sig, node, layer, tree, kp):
    ends = b''.join(_chain(st, sig[N * c:N * (c + 1)], d, W - 1, layer, tree, kp, c) for c, d in enumerate(_digits(node)))
    return _t(st, _adrs(layer, tree, WOTS_PK, kp, 0, 0), ends)


# -- trees (algorithms 9 to 11, 15 to 17) ----------------------------------------------

def _climb(st, nodes: list, leaf: int, at) -> tuple:
    """The path of one leaf and the root, from all the leaves.  at(height, index) is the address of a node."""
    path, height = b'', 0
    while len(nodes) > 1:
        path += nodes[leaf ^ 1]
        height, leaf = height + 1, leaf >> 1
        nodes = [_t(st, at(height, i), nodes[2 * i] + nodes[2 * i + 1]) for i in range(len(nodes) // 2)]
    return path, nodes[0]


def _root(st, node: bytes, path: bytes, leaf: int, at) -> bytes:
    """The root from one leaf and its path."""
    for h in range(len(path) // N):
        other = path[N * h:N * (h + 1)]
        node = _t(st, at(h + 1, leaf >> h + 1), other + node if leaf >> h & 1 else node + other)
    return node


def _tree(st, sk_seed, layer, tree, leaf):
    """The path of a one-time key in a tree of the layer, and the root of that tree."""
    return _climb(st, [_wots_pk(st, sk_seed, layer, tree, i) for i in range(1 << HP)], leaf,
                  lambda height, i: _adrs(layer, tree, TREE, 0, height, i))


def _fors_indices(md: bytes) -> list:
    v = int.from_bytes(md, 'big') >> (8 * MD_LEN - K * A)
    return [v >> A * (K - 1 - i) & (1 << A) - 1 for i in range(K)]


def _fors(tree, kp, t):
    """The addresses of the nodes in few-time tree number t.  The trees are counted through."""
    return lambda height, i: _adrs(0, tree, FORS_TREE, kp, height, (t << A - height) + i)


def _fors_sign(st, sk_seed, md, tree, kp):
    """The few-time signature, and the roots of its trees."""
    sig = roots = b''
    for t, leaf in enumerate(_fors_indices(md)):
        at = _fors(tree, kp, t)
        secrets = [_t(st, _adrs(0, tree, FORS_PRF, kp, 0, (t << A) + i), sk_seed) for i in range(1 << A)]
        path, root = _climb(st, [_t(st, at(0, i), s) for i, s in enumerate(secrets)], leaf, at)
        sig += secrets[leaf] + path
        roots += root
    return sig, roots


def _fors_roots(st, sig, md, tree, kp):
    roots = b''
    for t, leaf in enumerate(_fors_indices(md)):
        part = sig[t * (A + 1) * N:(t + 1) * (A + 1) * N]
        at = _fors(tree, kp, t)
        roots += _root(st, _t(st, at(0, leaf), part[:N]), part[N:], leaf, at)
    return roots


# -- signatures (algorithms 19, 20, 22 and 24) --------------------------------------------

def pure(msg: bytes, context: bytes = b'') -> bytes:
    """What is really signed for a message.  Allodial Key always has the empty context."""
    if len(context) > 255:
        raise ValueError('context too long')
    return bytes([0, len(context)]) + context + msg


def sign_internal(key: Key, m: bytes, r: bytes) -> bytes:
    if len(r) != N:
        raise ValueError('bad randomizer')
    md, tree, leaf = _h_msg(r, key.public, m)
    st = _start(key.pk_seed)
    few, roots = _fors_sign(st, key.sk_seed, md, tree, leaf)
    node, sig = _t(st, _adrs(0, tree, FORS_ROOTS, leaf, 0, 0), roots), [r, few]
    for layer in range(D):
        path, root = _tree(st, key.sk_seed, layer, tree, leaf)
        sig += [_wots_sign(st, key.sk_seed, node, layer, tree, leaf), path]
        node, leaf, tree = root, tree & ((1 << HP) - 1), tree >> HP
    return b''.join(sig)


def verify_internal(pk: bytes, m: bytes, sig: bytes) -> bool:
    if len(pk) != PK_LEN or len(sig) != SIG_LEN:
        return False
    md, tree, leaf = _h_msg(sig[:N], pk, m)
    st, pos = _start(pk[:N]), N + FORS_LEN
    node = _t(st, _adrs(0, tree, FORS_ROOTS, leaf, 0, 0), _fors_roots(st, sig[N:pos], md, tree, leaf))
    for layer in range(D):
        one, path = sig[pos:pos + L * N], sig[pos + L * N:pos + LAYER_LEN]
        node = _root(st, _wots_pk_from_sig(st, one, node, layer, tree, leaf), path, leaf,
                     lambda height, i: _adrs(layer, tree, TREE, 0, height, i))
        pos, leaf, tree = pos + LAYER_LEN, tree & ((1 << HP) - 1), tree >> HP
    return node == pk[N:]


WRONG = "The signature didn't come out right. Try again."


class Faulty(ValueError):
    pass


def _signed(key: Key, m: bytes, r: bytes) -> bytes:
    """A wrong bit in the computer's memory while a tree is computed has a one-time key sign a wrong root, and beside a good
    signature by the same key that gives away enough to forge others.  So nothing is given out before it was checked.  That
    misses a wrong bit on the side of the tree that goes into the signature as its path, so it is made twice and compared."""
    sig = sign_internal(key, m, r)
    if not verify_internal(key.public, m, sig) or sign_internal(key, m, r) != sig:
        raise Faulty(WRONG)
    return sig


def sign(key: Key, msg: bytes, opt_rand: bytes = None) -> bytes:
    """A signature made without a device, just as the standard says: with 16 new random bytes each time."""
    m = pure(msg)
    return _signed(key, m, prf_msg(key.sk_prf, os.urandom(N) if opt_rand is None else opt_rand, m))


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if not all(isinstance(v, (bytes, bytearray)) for v in (pk, msg, sig)):
        return False
    return verify_internal(bytes(pk), pure(bytes(msg)), bytes(sig))


# -- with a device (docs/DESIGN.md section 8) ------------------------------------------------

def device_part(key: Key, msg: bytes, host_commitment: bytes) -> bytes:
    """The device's part of R, which it sends before it sees the computer's random bytes."""
    return _tagged('device-part', key.sk_prf + host_commitment + msg)[:N]


def randomizer(rdev: bytes, host_entropy: bytes) -> bytes:
    return _tagged('randomizer', rdev + host_entropy)[:N]


def sign_with(key: Key, msg: bytes, r: bytes) -> bytes:
    """The device's signature, with an R that both have made."""
    return _signed(key, pure(msg), r)
