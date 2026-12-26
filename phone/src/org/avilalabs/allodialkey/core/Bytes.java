package org.avilalabs.allodialkey.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Hashes, and small things done to byte arrays. */
public final class Bytes {
    private Bytes() { }

    public static byte[] ascii(String s) { return s.getBytes(StandardCharsets.US_ASCII); }

    public static byte[] join(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        n = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, n, p.length);
            n += p.length;
        }
        return out;
    }

    public static void wipe(byte[]... all) {
        for (byte[] b : all) if (b != null) Arrays.fill(b, (byte) 0);
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) d.update(p);
            return d.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** BIP340's tagged hash. */
    public static byte[] tagged(String tag, byte[]... parts) {
        byte[] t = sha256(ascii(tag));
        byte[][] all = new byte[parts.length + 2][];
        all[0] = all[1] = t;
        System.arraycopy(parts, 0, all, 2, parts.length);
        return sha256(all);
    }

    static byte[] hmacSha512(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA512");
            m.init(new SecretKeySpec(key, "HmacSHA512"));
            return m.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(Character.forDigit(x >> 4 & 15, 16)).append(Character.forDigit(x & 15, 16));
        return s.toString();
    }

    /** Null if it is not hex of exactly n bytes. */
    public static byte[] unhex(String s, int n) {
        if (s == null || s.length() != 2 * n) return null;
        byte[] out = new byte[n];
        for (int i = 0; i < 2 * n; i++) {
            char c = s.charAt(i);
            int d = c < 128 ? Character.digit(c, 16) : -1;
            if (d < 0) return null;
            out[i / 2] |= (byte) (i % 2 == 0 ? d << 4 : d);
        }
        return out;
    }
}
