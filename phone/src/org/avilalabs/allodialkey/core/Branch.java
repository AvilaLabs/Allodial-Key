package org.avilalabs.allodialkey.core;

import java.nio.ByteBuffer;
import java.util.Arrays;

/** The everyday branch of one seed, m/P'/w'/1'/g' (docs/DESIGN.md section 3), and hardened BIP32 steps below it. */
public final class Branch {
    final byte[] chain, key;

    public Branch(byte[] chain, byte[] key) {
        if (chain.length != 32 || key.length != 32) throw new IllegalArgumentException("branch");
        this.chain = chain;
        this.key = key;
    }

    /** The private key at a path of hardened steps. */
    byte[] below(int... path) {
        byte[] k = key.clone(), c = chain.clone();
        for (int i : path) {
            byte[] data = ByteBuffer.allocate(37).put((byte) 0).put(k).putInt(i | 0x80000000).array();
            byte[] out = Bytes.hmacSha512(c, data), tweak = Arrays.copyOf(out, 32);
            boolean ok = Native.tweakAdd(k, tweak);
            System.arraycopy(out, 32, c, 0, 32);
            Bytes.wipe(data, out, tweak);
            if (!ok) throw new IllegalArgumentException("invalid key");
        }
        Bytes.wipe(c);
        return k;
    }

    /** Four path steps from a name. */
    static int[] words(String tag, String name) {
        ByteBuffer h = ByteBuffer.wrap(Bytes.tagged(tag, Bytes.ascii(name)));
        return new int[] {h.getInt() & 0x7fffffff, h.getInt() & 0x7fffffff, h.getInt() & 0x7fffffff,
            h.getInt() & 0x7fffffff};
    }

    void wipe() { Bytes.wipe(chain, key); }
}
