package org.avilalabs.allodialkey.core;

/** native/native.c: libsecp256k1, and the device's own QR reader and hash-based signatures, from this repository's sources. */
public final class Native {
    static { System.loadLibrary("allodialkey"); }

    private Native() { }

    /** key = key + tweak, modulo the curve's order.  False, and the key wiped, if either is out of range or the sum 0.
     * */
    static native boolean tweakAdd(byte[] key, byte[] tweak);

    /** The public key, compressed.  Null if it cannot be made. */
    static native byte[] point(byte[] key, byte[] random);

    /** SHA-256 of the key times another public key, compressed.  Null if that is none. */
    static native byte[] shared(byte[] key, byte[] other, byte[] random);

    /** A compressed public key plus the one of `tweak`.  Null if there is no such point. */
    static native byte[] added(byte[] point, byte[] tweak);

    /** Whether it is BIP340's signature of a 32-byte hash. */
    static native boolean verify(byte[] key, byte[] hash, byte[] signature);

    /** The public key and BIP340's signature of a 32-byte hash, one after the other.  Null if it cannot be made. */
    static native byte[] sign(byte[] key, byte[] hash, byte[] random);

    /** The hash-based public key that 32 secret bytes give (main/authority_hashsig.c).  Null if they are not 32. */
    static native byte[] hashKey(byte[] secret);

    /** That key and its signature of a 32-byte hash, one after the other.  `random`: 16 bytes, other ones each time.  It is made
     *  twice and compared.  Null if that did not come out right. */
    static native byte[] hashSign(byte[] secret, byte[] hash, byte[] random);

    static native boolean hashVerify(byte[] key, byte[] hash, byte[] signature);

    /** What the first readable QR code in a picture says, or null.  One byte for each pixel, at most 1280 a side.  It
     * ends with no picture (null, 0, 0): then the last one is wiped. */
    public static synchronized native byte[] readCode(byte[] gray, int width, int height);
}
