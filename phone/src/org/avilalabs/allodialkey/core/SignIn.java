package org.avilalabs.allodialkey.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.avilalabs.allodialkey.core.Trouble.What;

/** A site's link that asks the key to sign in, and the answer to it (docs/PROTOCOL.md section 9;
 * host/authority/app.py). */
public final class SignIn {
    private static final String LINK = "allodialkey://authorize?", BACK = "/authority/v0/return/signin",
        TAG = "authority/v0/";
    private static final int LINK_MAX = 1000;

    /** The site: its host, and its port if it names one. */
    public final String context;
    private final String challenge;

    private SignIn(String context, String challenge) {
        this.context = context;
        this.challenge = challenge;
    }

    /** ELSEWHERE if it asks for something that takes the device and a computer, NOT_A_LINK if it may not ask at all. */
    public static SignIn read(String link) throws Trouble {
        if (link == null || link.length() > LINK_MAX || !link.startsWith(LINK)) throw new Trouble(What.NOT_A_LINK);
        Map<String, String> q = new HashMap<>();
        for (String part : link.substring(LINK.length()).split("&", -1)) {
            int at = part.indexOf('=');
            if (at < 0 || q.put(plain(part.substring(0, at)), plain(part.substring(at + 1))) != null)
                throw new Trouble(What.NOT_A_LINK);
        }
        String context = q.get("context"), action = q.get("action"), challenge = q.get("challenge");
        if (context == null || context.length() > 64 || !context.matches("[a-z0-9_-]+(\\.[a-z0-9_-]+)*(:[0-9]{1,5})?")
            || challenge == null || !challenge.matches("[0-9a-f]{32}") || action == null)
            throw new Trouble(What.NOT_A_LINK);
        if (action.equals("signup") || action.equals("contact")) throw new Trouble(What.ELSEWHERE);
        SignIn s = new SignIn(context, challenge);
        if (!action.equals("signin") || !s.back().equals(q.get("return"))) throw new Trouble(What.NOT_A_LINK);
        return s;
    }

    /** What stands for the characters of an address, which here are all plain ones. */
    private static String plain(String s) throws Trouble {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i);
            if (c == '%') {
                byte[] b = i + 3 > s.length() ? null : Bytes.unhex(s.substring(i + 1, i + 3), 1);
                if (b == null) throw new Trouble(What.NOT_A_LINK);
                c = b[0];
                i += 2;
            }
            if (c <= 0x20 || c >= 0x7f) throw new Trouble(What.NOT_A_LINK);
            out.write(c);
        }
        return new String(out.toByteArray(), StandardCharsets.US_ASCII);
    }

    /** The only address an answer goes to: the site's own.  http is for a site on this phone itself. */
    private String back() {
        String host = context.split(":")[0];
        return (host.equals("127.0.0.1") || host.equals("localhost") ? "http" : "https") + "://" + context + BACK;
    }

    /** The address to open in the browser that asked, with the answer in it. */
    String answer(List<Branch> branches) throws Trouble {
        byte[] key = key(branches, context), random = new byte[32];
        new SecureRandom().nextBytes(random);
        try {
            byte[] c = Bytes.ascii(context), said = Bytes.ascii("sign in challenge " + challenge);
            byte[] out = Native.sign(key, Bytes.tagged(TAG + "message", new byte[] {(byte) c.length}, c, said), random);
            if (out == null) throw new Trouble(What.INSIDE, "sign");
            String hex = Bytes.hex(out);
            // {"everyday": ..., "challenge": ..., "sig": ...}
            return back() + "?body=%7B%22everyday%22%3A%22" + hex.substring(0, 64) + "%22%2C%22challenge%22%3A%22"
                + challenge + "%22%2C%22sig%22%3A%22" + hex.substring(64) + "%22%7D";
        } finally {
            Bytes.wipe(key, random);
        }
    }

    /** What belongs to that key but not to the curve (docs/DESIGN.md section 3), so nobody has it who only broke the curve. */
    static byte[] secret(List<Branch> branches, String context) {
        int[] path = Branch.words(TAG + "context", context);
        byte[][] ends = new byte[2 * branches.size()][];
        for (int i = 0; i < branches.size(); i++) {
            Branch end = branches.get(i).at(path);
            ends[2 * i] = end.key;
            ends[2 * i + 1] = end.chain;
        }
        byte[] out = Bytes.tagged(TAG + "everyday-hash", ends);
        Bytes.wipe(ends);
        return out;
    }

    /** The everyday key for a site or a program, from every seed's branch. */
    static byte[] key(List<Branch> branches, String context) {
        int[] path = Branch.words(TAG + "context", context);
        byte[][] keys = new byte[branches.size()][];
        for (int i = 0; i < keys.length; i++) keys[i] = branches.get(i).below(path);
        if (keys.length == 1) return keys[0];
        byte[] out = Bytes.tagged(TAG + "everyday-multi", keys);
        Bytes.wipe(keys);
        return out;
    }
}
