package org.avilalabs.allodialkey.core;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;

/** The everyday branch of one seed, m/P'/w'/1'/g' (docs/DESIGN.md section 3), or any other of BIP32's, and the steps below
 * it. */
public final class Branch {
    final byte[] chain, key;

    public Branch(byte[] chain, byte[] key) {
        if (chain.length != 32 || key.length != 32) throw new IllegalArgumentException("branch");
        this.chain = chain;
        this.key = key;
    }

    static byte[] random() {
        byte[] r = new byte[32];
        new SecureRandom().nextBytes(r);
        return r;
    }

    /** One step, a hardened one if its highest bit is set. */
    Branch step(int i) {
        byte[] from = i < 0 ? Bytes.join(new byte[1], key) : Native.point(key, random()), k = key.clone();
        byte[] data = ByteBuffer.allocate(37).put(from).putInt(i).array();
        byte[] out = Bytes.hmacSha512(chain, data), tweak = Arrays.copyOf(out, 32);
        boolean ok = Native.tweakAdd(k, tweak);
        Branch next = new Branch(Arrays.copyOfRange(out, 32, 64), k);
        Bytes.wipe(from, data, out, tweak);
        if (!ok) throw new IllegalArgumentException("invalid key");
        return next;
    }

    /** The private key at a path of hardened steps. */
    byte[] below(int... path) {
        Branch b = at(path);
        Bytes.wipe(b.chain);
        return b.key;
    }

    /** What is at a path of hardened steps. */
    Branch at(int... path) {
        Branch b = new Branch(chain.clone(), key.clone());
        for (int i : path) {
            Branch next = b.step(i | 0x80000000);
            b.wipe();
            b = next;
        }
        return b;
    }

    /** Four path steps from a name. */
    static int[] words(String tag, String name) {
        ByteBuffer h = ByteBuffer.wrap(Bytes.tagged(tag, Bytes.ascii(name)));
        return new int[] {h.getInt() & 0x7fffffff, h.getInt() & 0x7fffffff, h.getInt() & 0x7fffffff,
            h.getInt() & 0x7fffffff};
    }

    void wipe() { Bytes.wipe(chain, key); }
}
