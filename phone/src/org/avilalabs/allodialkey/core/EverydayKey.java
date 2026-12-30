package org.avilalabs.allodialkey.core;

import java.util.List;

import org.avilalabs.allodialkey.core.Trouble.What;

/** Both halves of the everyday key for a site, a program or a contact (docs/DESIGN.md section 3; host/authority/keys.py).
 * Neither remembers what it signed, so a phone and a computer can use the same one. */
final class EverydayKey implements AutoCloseable {
    private static final String TAG = "authority/v0/";
    /** The private key on the curve, and what the hash-based one is made from. */
    final byte[] curve, secret;

    private EverydayKey(byte[] curve, byte[] secret) {
        this.curve = curve;
        this.secret = secret;
    }

    /** From every seed's branch. */
    static EverydayKey of(List<Branch> branches, String context) {
        int[] path = Branch.words(TAG + "context", context);
        byte[][] keys = new byte[branches.size()][], both = new byte[2 * keys.length][];
        for (int i = 0; i < keys.length; i++) {
            Branch end = branches.get(i).at(path);
            both[2 * i] = keys[i] = end.key;
            both[2 * i + 1] = end.chain;
        }
        byte[] secret = Bytes.tagged(TAG + "everyday-hash", both);
        byte[] curve = keys.length == 1 ? keys[0].clone() : Bytes.tagged(TAG + "everyday-multi", keys);
        Bytes.wipe(both);
        return new EverydayKey(curve, secret);
    }

    /** The two public keys, one after the other. */
    byte[] both() throws Trouble {
        byte[] point = Native.point(curve, Branch.random()), hash = Native.hashKey(secret);
        if (point == null || hash == null) throw new Trouble(What.INSIDE, "key");
        return Bytes.join(java.util.Arrays.copyOfRange(point, 1, 33), hash);
    }

    /** What both keys sign, with what is needed to check it. */
    static final class Signed {
        final byte[] curveKey, signature, hashKey, hashSignature;

        private Signed(byte[] curve, byte[] hash) {
            curveKey = java.util.Arrays.copyOf(curve, 32);
            signature = java.util.Arrays.copyOfRange(curve, 32, curve.length);
            hashKey = java.util.Arrays.copyOf(hash, 32);
            hashSignature = java.util.Arrays.copyOfRange(hash, 32, hash.length);
        }
    }

    Signed sign(byte[] hash) throws Trouble { return sign(curve, secret, hash); }

    /** Also for an owner's two keys, which are of the same kinds. */
    static Signed sign(byte[] curve, byte[] secret, byte[] hash) throws Trouble {
        byte[] random = Branch.random(), one = Native.sign(curve, hash, random);
        byte[] two = one == null ? null : Native.hashSign(secret, hash, java.util.Arrays.copyOf(Branch.random(), 16));
        Bytes.wipe(random);
        if (one == null) throw new Trouble(What.INSIDE, "sign");
        if (two == null) throw new Trouble(What.SIGNED_WRONG);     // and the one on the curve goes nowhere either
        return new Signed(one, two);
    }

    @Override public void close() { Bytes.wipe(curve, secret); }
}
