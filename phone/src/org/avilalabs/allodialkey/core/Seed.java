package org.avilalabs.allodialkey.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.avilalabs.allodialkey.core.Trouble.What;

/** A seed whose words were entered on this phone.  It gives the everyday key as a device would, and is wiped after that:
 * nothing here is ever written down. */
public final class Seed implements Giver, AutoCloseable {
    /** The first everyday key of a seed, and the one to go on with when nobody knows how far another computer had got
     * (host/desktop/replace.py). */
    public static final int FIRST = 0, AFTER_LOSS = 16;
    private static final int PURPOSE = 75698983, OWNER = 0, EVERYDAY = 1, HASH = 2, HASH_ALL = 7, HARD = 0x80000000;
    private static final String MARK = "allodial-key.mark";     // the device's own (main/process/authority_rpc.c)
    private final byte[] seed;

    private Seed(byte[] seed) { this.seed = seed; }

    /** The 2048 words, from the file that comes with the app. */
    public static List<String> list(byte[] file) {
        List<String> all = Arrays.asList(new String(file, StandardCharsets.US_ASCII).trim().split("\\s+"));
        if (all.size() != 2048) throw new IllegalArgumentException("words");
        return all;
    }

    /** How many words a seed may have. */
    public static boolean isLength(int n) { return n >= 12 && n <= 24 && n % 3 == 0; }

    /** Whether they belong together: the last word holds a few bits of a hash over the others. */
    static boolean fit(int[] words) {
        int bits = words.length * 11, check = words.length / 3;
        byte[] all = new byte[bits / 8 + 1];
        for (int i = 0; i < bits; i++) if ((words[i / 11] >> (10 - i % 11) & 1) != 0) all[i / 8] |= (byte) (128 >> i % 8);
        byte[] entropy = Arrays.copyOf(all, (bits - check) / 8), hash = Bytes.sha256(entropy);
        int mask = 0xff << (8 - check) & 0xff;
        boolean ok = (all[entropy.length] & mask) == (hash[0] & mask);
        Bytes.wipe(all, entropy, hash);
        return ok;
    }

    /** `words`: their places in the list. */
    public static Seed of(int[] words, List<String> list) throws Trouble {
        if (!isLength(words.length)) throw new Trouble(What.WORDS_MISSING);
        if (!fit(words)) throw new Trouble(What.WORDS_WRONG);
        char[] all = new char[words.length * 9];        // no word has more than 8 letters
        int n = 0;
        for (int w : words) {
            if (n > 0) all[n++] = ' ';
            for (char c : list.get(w).toCharArray()) all[n++] = c;
        }
        char[] text = Arrays.copyOf(all, n);
        Arrays.fill(all, ' ');
        try {
            return new Seed(stretch(text, Bytes.ascii("mnemonic"), 2048, 64));
        } finally {
            Arrays.fill(text, ' ');
        }
    }

    /** PBKDF2-HMAC-SHA512 of a text in ASCII. */
    static byte[] stretch(char[] text, byte[] salt, int rounds, int length) {
        PBEKeySpec what = new PBEKeySpec(text, salt, rounds, 8 * length);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(what).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            what.clearPassword();
        }
    }

    private Branch at(int... path) {
        byte[] m = Bytes.hmacSha512(Bytes.ascii("Bitcoin seed"), seed);     // BIP32's own constant
        Branch b = new Branch(Arrays.copyOfRange(m, 32, 64), Arrays.copyOf(m, 32));
        Bytes.wipe(m);
        for (int i : path) {
            Branch next = b.step(i);
            b.wipe();
            b = next;
        }
        return b;
    }

    Seed copy() { return new Seed(seed.clone()); }

    /** What this seed has for one contact (docs/PROTOCOL.md section 15): the chain code and point of the watch-only key, the
     * public half of the wallet's hash-based key, and both private keys. */
    byte[][] contact(long wallet, String context) throws Trouble {
        int[] n = Branch.words("authority/v0/context", context);
        int w = (int) wallet | HARD;
        Branch watch = at(PURPOSE | HARD, w, OWNER | HARD), curve = watch.step(n[0]), hash = at(PURPOSE | HARD, w, HASH_ALL | HARD);
        for (int i = 1; i < 4; i++) {
            Branch next = curve.step(n[i]);
            curve.wipe();
            curve = next;
        }
        byte[] point = Native.point(watch.key, Branch.random()), other = Native.hashKey(hash.key);
        byte[][] out = {watch.chain.clone(), point, other, curve.key, hash.key};
        watch.wipe();
        Bytes.wipe(curve.chain, hash.chain);
        if (point == null || other == null) throw new Trouble(What.INSIDE, "key");
        return out;
    }

    @Override public Device.Marks marks() {
        int[] name = Branch.words("authority/v0/context", MARK);
        Branch b = at(PURPOSE | HARD, HARD, OWNER | HARD, name[0], name[1], name[2], name[3]);
        Device.Marks out = new Device.Marks();
        out.now.add(Arrays.copyOfRange(Native.point(b.key, Branch.random()), 1, 9));
        out.origins = new byte[] {Errand.ON_A_COMPUTER};
        b.wipe();
        return out;
    }

    /** The owner's part of a new account, which no more than one seed has. */
    SignIn.Owner owner() {
        return new SignIn.Owner() {
            @Override public int threshold() { return 1; }

            @Override public SignIn.Approved sign(SignIn what, byte[] everyday, int generation) throws Trouble {
                int[] n = Branch.words("authority/v0/context", what.context);
                Branch curve = at(PURPOSE | HARD, HARD, OWNER | HARD, n[0], n[1], n[2], n[3]);
                Branch hash = at(PURPOSE | HARD, HARD, HASH | HARD, n[0] | HARD, n[1] | HARD, n[2] | HARD, n[3] | HARD);
                try {
                    byte[] point = Native.point(curve.key, Branch.random()), other = Native.hashKey(hash.key);
                    if (point == null || other == null) throw new Trouble(What.INSIDE, "key");
                    List<byte[][]> keys = new ArrayList<>();
                    keys.add(new byte[][] {Arrays.copyOfRange(point, 1, 33), other});
                    EverydayKey.Signed s = EverydayKey.sign(curve.key, hash.key, what.statement(SignIn.keySet(1, keys), everyday, generation));
                    return new SignIn.Approved(keys, new int[] {1}, List.of(s.signature), List.of(s.hashSignature));
                } finally {
                    curve.wipe();
                    hash.wipe();
                }
            }
        };
    }

    @Override public List<Branch> everyday(int generation) {
        return new ArrayList<>(List.of(at(PURPOSE | HARD, HARD, EVERYDAY | HARD, generation | HARD)));
    }

    @Override public boolean isStopped() { return false; }

    @Override public void close() { Bytes.wipe(seed); }
}
