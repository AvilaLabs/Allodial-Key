package org.avilalabs.allodialkey.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.avilalabs.allodialkey.core.Trouble.What;

/** A site's link that asks the key to sign in or to make an account, and the answer to it (docs/PROTOCOL.md section 9;
 * host/authority/app.py). */
public final class SignIn {
    private static final String LINK = "allodialkey://authorize?", BACK = "/authority/v0/return/",
        TAG = "authority/v0/";
    private static final int LINK_MAX = 1000;
    /** Of the address with the answer in it.  Android gives Chrome addresses of up to 300,000 characters without trouble. */
    static final int ANSWER_MAX = 200_000;

    /** The site: its host, and its port if it names one. */
    public final String context;
    /** Whether it is to make an account, which the owner keys sign. */
    public final boolean isNew;
    final byte[] challenge;

    private SignIn(String context, boolean isNew, byte[] challenge) {
        this.context = context;
        this.isNew = isNew;
        this.challenge = challenge;
    }

    /** ELSEWHERE if it asks for something that takes a computer, NOT_A_LINK if it may not ask at all. */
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
        if (action.equals("contact")) throw new Trouble(What.ELSEWHERE);
        SignIn s = new SignIn(context, action.equals("signup"), Bytes.unhex(challenge, 16));
        if (!s.isNew && !action.equals("signin") || !s.back().equals(q.get("return"))) throw new Trouble(What.NOT_A_LINK);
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
        return (host.equals("127.0.0.1") || host.equals("localhost") ? "http" : "https") + "://" + context + BACK + (isNew ? "signup" : "signin");
    }

    /** The owner keys for a site: of every seed, the one on the curve and the hash-based one. */
    interface Owner {
        /** How many seeds have to sign. */
        int threshold();

        /** What came back holds what the statement for these keys says. */
        Approved sign(SignIn what, byte[] everyday, int generation) throws java.io.IOException, Trouble, Device.Refusal;
    }

    static final class Approved {
        final List<byte[][]> keys;
        /** The seeds that signed, by their places from 1, and both signatures of each. */
        final int[] slots;
        final List<byte[]> signatures, hashSignatures;

        Approved(List<byte[][]> keys, int[] slots, List<byte[]> signatures, List<byte[]> hashSignatures) {
            this.keys = keys;
            this.slots = slots;
            this.signatures = signatures;
            this.hashSignatures = hashSignatures;
        }
    }

    /** What stands for these keys in the statement: how many have to sign, and all of them. */
    static byte[] keySet(int threshold, List<byte[][]> keys) {
        byte[] all = {(byte) threshold, (byte) keys.size()};
        for (byte[][] k : keys) all = Bytes.join(all, k[0], k[1]);
        return Bytes.tagged(TAG + "keyset", all);
    }

    private byte[] message(String text) {
        byte[] c = Bytes.ascii(context);
        return Bytes.tagged(TAG + "message", new byte[] {(byte) c.length}, c, Bytes.ascii(text));
    }

    /** What the owner keys sign for an account. */
    byte[] statement(byte[] keySet, byte[] everyday, int generation) {
        return message("sign up keys " + Bytes.hex(keySet) + " everyday " + Bytes.hex(Arrays.copyOf(everyday, 32)) + " hash "
            + Bytes.hex(Arrays.copyOfRange(everyday, 32, 64)) + " generation " + generation + " challenge " + Bytes.hex(challenge));
    }

    /** The address to open in the browser that asked, with the answer in it. */
    String answer(List<Branch> branches) throws Trouble {
        try (EverydayKey key = EverydayKey.of(branches, context)) {
            EverydayKey.Signed s = key.sign(message("sign in challenge " + Bytes.hex(challenge)));
            return address("{" + text("everyday", s.curveKey) + "," + text("challenge", challenge) + "," + text("sig", s.signature) + ","
                + text("hash_sig", s.hashSignature) + "}");
        }
    }

    /** The same for a new account. */
    String answer(Owner owner, List<Branch> branches, int generation) throws java.io.IOException, Trouble, Device.Refusal {
        try (EverydayKey key = EverydayKey.of(branches, context)) {
            byte[] everyday = key.both();
            Approved a = owner.sign(this, everyday, generation);
            byte[] set = keySet(owner.threshold(), a.keys), said = statement(set, everyday, generation);
            // that this phone has the everyday key too
            EverydayKey.Signed proof = key.sign(Bytes.tagged(TAG + "everyday-proof", set, said));
            StringBuilder keys = new StringBuilder(), sigs = new StringBuilder();
            for (byte[][] k : a.keys)
                keys.append(keys.length() == 0 ? "" : ",").append("{").append(text("curve", k[0])).append(",").append(text("hash", k[1])).append("}");
            for (int i = 0; i < a.slots.length; i++)
                sigs.append(i == 0 ? "" : ",").append("{\"slot\":").append(a.slots[i]).append(",").append(text("sig", a.signatures.get(i))).append(",")
                    .append(text("hash_sig", a.hashSignatures.get(i))).append("}");
            return address("{\"keys\":[" + keys + "],\"threshold\":" + owner.threshold() + "," + text("everyday", proof.curveKey) + ","
                + text("everyday_hash", proof.hashKey) + ",\"generation\":" + generation + "," + text("challenge", challenge) + ",\"sigs\":[" + sigs + "],"
                + text("everyday_sig", proof.signature) + "," + text("everyday_hash_sig", proof.hashSignature) + "}");
        }
    }

    private static String text(String name, byte[] value) { return "\"" + name + "\":\"" + Bytes.hex(value) + "\""; }

    /** Behind the "#": a browser sends that part to no server, so none on the way limits it or writes it down. */
    private String address(String json) throws Trouble {
        StringBuilder out = new StringBuilder(back()).append("#body=");
        for (char c : json.toCharArray()) {
            if (c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '_') out.append(c);
            else out.append('%').append(Bytes.hex(new byte[] {(byte) c}));
        }
        if (out.length() > ANSWER_MAX) throw new Trouble(What.LONG_ANSWER);
        return out.toString();
    }
}
