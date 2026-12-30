package org.avilalabs.allodialkey.core;

import java.net.IDN;
import java.text.Normalizer;
import java.util.List;
import java.util.Locale;

/** Passwords for sites, made from the everyday key or on the device (docs/PASSWORDS.md; host/authority/passwords.py).
 * */
public final class Passwords {
    static final int NUMBER_MAX = 1023, SEEDS_MAX = 15, ID = 6;
    private static final String TAG = "authority/v0/password/";
    private static final String LETTERS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /** A style never changes: every password made with it would change. */
    public enum Style {
        LONG(18), PLAIN(16), SYMBOL(15);

        final int digits;

        Style(int digits) { this.digits = digits; }

        public String key() { return name().toLowerCase(Locale.ROOT); }

        static Style of(Object key) {
            for (Style s : values()) if (s.key().equals(key)) return s;
            return null;
        }
    }

    private Passwords() { }

    /** 1 to 64 characters that the device takes for a name. */
    static boolean nameValid(String s) { return s != null && s.matches("[a-z0-9._:/@-]{1,64}"); }

    /** The site in what a person typed or pasted: "https://www.Shop.example/login" is "shop.example". */
    public static String siteName(String typed) throws Trouble {
        String text = typed;
        while (!text.isEmpty() && space(text.charAt(0))) text = text.substring(1);
        while (!text.isEmpty() && space(text.charAt(text.length() - 1))) text = text.substring(0, text.length() - 1);
        // nor the four letters that browsers keep apart, and that the older way to write a name takes for others
        for (char c : text.toCharArray()) if (space(c) || "\u00df\u1e9e\u03c2\u200c\u200d".indexOf(c) >= 0)
            throw new Trouble(Trouble.What.NOT_A_SITE);
        try {
            String host = host(text).replaceAll("\\.+$", "");
            if (!ascii(host)) host = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
            if (host.startsWith("www.") && host.indexOf('.', 4) >= 0) host = host.substring(4);
            if (nameValid(host) && host.matches("[a-z0-9_-]+(\\.[a-z0-9_-]+)*")) return host;
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {      // both from IDN
        }
        throw new Trouble(Trouble.What.NOT_A_SITE);
    }

    private static boolean space(char c) { return Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85; }

    private static boolean ascii(String s) { return s.chars().allMatch(c -> c < 128); }

    /** The host in an address, in small letters, as Python's urlsplit finds it.  Empty if there is none. */
    private static String host(String text) {
        if (!text.contains("://")) {
            text = "//" + text;
        } else {
            text = text.replaceFirst("^[\\x00-\\x20]+", "").replaceFirst("^[a-zA-Z][a-zA-Z0-9+.-]*:", "");
        }
        if (!text.startsWith("//")) return "";
        String net = text.substring(2).split("[/?#]", 2)[0];
        if (net.indexOf('[') >= 0 || net.indexOf(']') >= 0) return "";      // IPv6: no name for a site
        // a sign that stands for "a/c" must not become one later
        if (!ascii(net) && Normalizer.normalize(net.replaceAll("[@:#?]", ""),
            Normalizer.Form.NFKC).matches("(?s).*[/?#@:].*")) {
            return "";
        }
        String host = net.substring(net.lastIndexOf('@') + 1).split(":", 2)[0];
        return host.indexOf('%') >= 0 ? "" : host.toLowerCase(Locale.ROOT);
    }

    /** A mark of an everyday key, for the list to name it by. */
    static String keyId(List<Branch> branches) {
        byte[] key = listKey(branches);
        String id = Bytes.hex(Bytes.sha256(key)).substring(0, 2 * ID);
        Bytes.wipe(key);
        return id;
    }

    /** The same of the device's seeds, from the marks it gives of each. */
    static String seedsId(List<byte[]> marks) {
        return Bytes.hex(Bytes.sha256(Bytes.join(marks.toArray(new byte[0][])))).substring(0, 2 * ID);
    }

    // -- the secret behind a password

    /** What an everyday password is written from.  Every seed's branch is needed. */
    static byte[] everydayKey(List<Branch> branches, String site, int number) {
        if (!nameValid(site) || number < 0 || number > NUMBER_MAX) throw new IllegalArgumentException("site or number");
        int[] w = Branch.words(TAG + "site", site);
        return combined(TAG + "multi", branches, w[0], w[1], w[2], w[3], number);
    }

    /** What the list of sites is sealed with. */
    static byte[] listKey(List<Branch> branches) { return combined(TAG + "multi", branches, Branch.words(TAG + "list", "")); }

    /** What is at a path below the branches of all seeds, put together with this tag. */
    static byte[] combined(String tag, List<Branch> branches, int... path) {
        if (branches.isEmpty() || branches.size() > SEEDS_MAX) throw new IllegalArgumentException("1 to 15 seeds");
        byte[][] keys = new byte[branches.size()][];
        for (int i = 0; i < keys.length; i++) keys[i] = branches.get(i).below(path);
        if (keys.length == 1) return keys[0];
        byte[] out = Bytes.tagged(tag, keys);
        Bytes.wipe(keys);
        return out;
    }

    // -- the text

    /** The last digits of a hash in base 58, taken again until there is a capital, a small letter and a digit. */
    public static String write(byte[] key, Style style) {
        if (key.length != 32) throw new IllegalArgumentException("key");
        for (int attempt = 0; attempt < 256; attempt++) {
            byte[] v = Bytes.tagged(TAG + "text", key, new byte[] {(byte) style.ordinal(), (byte) attempt});
            char[] out = new char[style.digits];
            for (int i = out.length - 1; i >= 0; i--) {
                int rest = 0;
                for (int j = 0; j < v.length; j++) {        // v, rest = divmod(v, 58)
                    rest = rest << 8 | (v[j] & 0xff);
                    v[j] = (byte) (rest / 58);
                    rest %= 58;
                }
                out[i] = LETTERS.charAt(rest);
            }
            String s = new String(out);
            if (!s.matches("(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9]).*")) continue;
            return style == Style.LONG ? s.substring(0, 6) + '-' + s.substring(6, 12) + '-' + s.substring(12)
                : style == Style.SYMBOL ? s + '!' : s;
        }
        throw new IllegalArgumentException("key");
    }
}
