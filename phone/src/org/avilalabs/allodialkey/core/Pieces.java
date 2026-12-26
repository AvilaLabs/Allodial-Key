package org.avilalabs.allodialkey.core;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A text shown as QR codes in a loop, each AK1:<i>/<n>:<first 8 hex digits of its SHA-256>:<piece>, put together
 * again. */
public final class Pieces {
    public enum Heard { NOT_OURS, NEW, KNOWN, DAMAGED, WHOLE }

    static final int PIECE_MAX = 700, PIECES_MAX = 2000;
    private static final Pattern CODE = Pattern.compile(
        "AK1:([1-9][0-9]{0,3})/([1-9][0-9]{0,3}):([0-9a-f]{8}):([\\x20-\\x7e\\r\\n\\t]{1," + PIECE_MAX + "})");

    private String name = "";
    private String[] parts = {};
    private int found;
    private byte[] whole;

    /** Take what a code says, in any order.  One of another text, or that counts otherwise, starts over. */
    public Heard take(String code) {
        Matcher m = CODE.matcher(code);
        if (!m.matches()) return Heard.NOT_OURS;
        int i = Integer.parseInt(m.group(1)), n = Integer.parseInt(m.group(2));
        if (i > n || n > PIECES_MAX) return Heard.NOT_OURS;
        if (!m.group(3).equals(name) || n != parts.length) {
            name = m.group(3);
            parts = new String[n];
            found = 0;
            whole = null;
        }
        if (whole != null) return Heard.WHOLE;
        if (parts[i - 1] != null) return Heard.KNOWN;
        parts[i - 1] = m.group(4);
        if (++found < n) return Heard.NEW;
        byte[] all = Bytes.ascii(String.join("", parts));
        if (Bytes.hex(Bytes.sha256(all)).startsWith(name)) {
            whole = all;
            return Heard.WHOLE;
        }
        parts = new String[0];
        name = "";
        found = 0;
        return Heard.DAMAGED;
    }

    public int count() { return parts.length; }

    public int found() { return found; }

    public boolean has(int i) { return parts[i] != null; }

    /** The text, once it is whole. */
    public byte[] whole() { return whole; }
}
