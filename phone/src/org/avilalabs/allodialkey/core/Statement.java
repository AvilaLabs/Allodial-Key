package org.avilalabs.allodialkey.core;

import java.nio.ByteBuffer;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.avilalabs.allodialkey.core.Trouble.What;

/** What the owner key signs for one contact of Messages.  There are two kinds.  Each is taken apart here and written again
 * from its parts, so that the device never gets a text that this app did not understand and show. */
public final class Statement {
    // the names that Messages makes: what the contact is called, if that has letters or digits, and 8 random signs
    private static final Pattern CONTEXT = Pattern.compile("chat/(?:([a-z0-9]+(?:-[a-z0-9]+)*)/)?([a-hjkmnp-z02-9]{8})");
    private static final Pattern PROOF = Pattern.compile(
        "Prove that it is you\\. About: \"([ !#-~]*)\"\\. Code ([2-9A-HJ-NP-Z]{4}(?:-[2-9A-HJ-NP-Z]{4}){2})");
    private static final int NAME_MAX = 30, ABOUT_MAX = 200;

    public final String context;
    /** The contact's name as it is in the context, or the whole context if there is none in it. */
    public final String contact;
    /** Of a proof that it is you; null in a replacement. */
    public final String about, code;
    /** Of the new everyday key; -1 in a proof. */
    public final int generation;

    private Statement(String context, String about, String code, int generation) throws Trouble {
        Matcher m = CONTEXT.matcher(context);
        if (!m.matches() || m.group(1) != null && m.group(1).length() > NAME_MAX) throw new Trouble(What.NOT_FOR_THIS);
        this.context = "chat/" + (m.group(1) == null ? "" : m.group(1) + "/") + m.group(2);
        this.contact = m.group(1) == null ? this.context : m.group(1);
        this.about = about;
        this.code = code;
        this.generation = generation;
    }

    static Statement proof(String context, String message) throws Trouble {
        Matcher m = PROOF.matcher(message);
        if (!m.matches() || m.group(1).length() > ABOUT_MAX) throw new Trouble(What.NOT_FOR_THIS);
        Statement s = new Statement(context, m.group(1).trim().replaceAll(" +", " "), m.group(2), -1);
        if (!s.message().equals(message)) throw new Trouble(What.NOT_FOR_THIS);
        return s;
    }

    static Statement replace(String context, long generation) throws Trouble {
        if (generation < 0 || generation > Sites.GENERATION_MAX) throw new Trouble(What.NOT_FOR_THIS);
        return new Statement(context, null, null, (int) generation);
    }

    /** Whom it tells of which new everyday key. */
    Map<String, Integer> replaced() { return isReplace() ? Map.of(context, generation) : Map.of(); }

    public boolean isReplace() { return about == null; }

    String message() { return "Prove that it is you. About: \"" + about + "\". Code " + code; }

    /** What is signed (docs/DESIGN.md section 6).  `everyday`: both halves of the new key, for a replacement. */
    byte[] hash(byte[] everyday) {
        byte[] name = Bytes.ascii(context), length = {(byte) name.length};
        if (!isReplace()) return Bytes.tagged("authority/v0/message", length, name, Bytes.ascii(message()));
        return Bytes.tagged("authority/v0/replace", length, name, ByteBuffer.allocate(4).putInt(generation).array(), everyday);
    }
}
