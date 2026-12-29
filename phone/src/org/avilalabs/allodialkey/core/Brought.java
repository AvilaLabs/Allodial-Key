package org.avilalabs.allodialkey.core;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.avilalabs.allodialkey.core.Trouble.What;

/** The code of a computer that keeps its seed itself (host/desktop/phone.py).  There is no device to give this phone the
 * everyday key, so the code holds it, sealed with characters that the computer shows once the code is gone from its
 * screen. */
public final class Brought {
    static final String KIND = "allodial-key phone 1", LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    static final int LENGTH = 12, ROUNDS_MIN = 100_000, ROUNDS_MAX = 5_000_000, KEYS_MAX = 100;
    private final byte[] salt, nonce, sealed, list;
    private final int rounds;

    private Brought(byte[] salt, int rounds, byte[] nonce, byte[] sealed, byte[] list) {
        this.salt = salt;
        this.rounds = rounds;
        this.nonce = nonce;
        this.sealed = sealed;
        this.list = list;
    }

    /** Null if it is a code of another kind. */
    public static Brought read(byte[] raw) throws Trouble {
        try {
            Map<?, ?> d = Sites.map(Json.read(raw));
            if (!KIND.equals(d.get("kind"))) return null;
            byte[] salt = Bytes.unhex(Sites.text(d.get("salt")), 16), nonce = Bytes.unhex(Sites.text(d.get("nonce")), 12);
            int rounds = (int) Sites.number(d.get("rounds"), ROUNDS_MAX);
            if (salt == null || nonce == null || rounds < ROUNDS_MIN) throw new Json.Bad("head");
            return new Brought(salt, rounds, nonce, Base64.getDecoder().decode(Sites.text(d.get("sealed"))),
                Base64.getDecoder().decode(Sites.text(d.get("list"))));
        } catch (Json.Bad | IllegalArgumentException e) {
            throw new Trouble(What.NOT_A_PAIRING);
        }
    }

    /** The characters as they were shown, however they were typed.  Null if they cannot be the ones. */
    static char[] clean(String typed) {
        String s = typed.replaceAll("[\\s-]+", "").toUpperCase(Locale.ROOT);
        if (s.length() != LENGTH) return null;
        for (char c : s.toCharArray()) if (LETTERS.indexOf(c) < 0) return null;
        return s.toCharArray();
    }

    /** What was in it. */
    public static final class Inside {
        final int generation;
        final List<Integer> numbers = new ArrayList<>();        // of the keys, the one in use first
        final List<List<Branch>> keys = new ArrayList<>();
        final List<byte[]> seeds = new ArrayList<>();
        final byte[] list;      // as a device would carry it, or empty

        private Inside(Map<?, ?> d, byte[] list) throws Json.Bad {
            for (Object o : some(d.get("keys"), KEYS_MAX)) {
                List<?> one = some(o, 2);
                numbers.add((int) Sites.number(one.get(0), Sites.GENERATION_MAX));
                List<Branch> key = new ArrayList<>();
                for (Object b : some(one.get(1), Passwords.SEEDS_MAX)) key.add(new Branch(hex(some(b, 2).get(0), 32),
                    hex(some(b, 2).get(1), 32)));
                keys.add(key);
            }
            for (Object m : some(d.get("seeds"), Passwords.SEEDS_MAX)) seeds.add(hex(m, 8));
            generation = numbers.get(0);
            this.list = list;
        }

        private static List<?> some(Object o, int most) throws Json.Bad {
            if (!(o instanceof List) || ((List<?>) o).isEmpty() || ((List<?>) o).size() > most) throw new Json.Bad("list");
            return (List<?>) o;
        }

        private static byte[] hex(Object o, int n) throws Json.Bad {
            byte[] b = Bytes.unhex(Sites.text(o), n);
            if (b == null) throw new Json.Bad("hex");
            return b;
        }
    }

    /** Takes about a second. */
    public Inside open(String typed) throws Trouble {
        char[] text = clean(typed);
        if (text == null) throw new Trouble(What.CHARACTERS);
        byte[] key = Seed.stretch(text, salt, rounds, 32);
        String head = String.join("|", KIND, Bytes.hex(salt), "" + rounds, Bytes.hex(nonce), Bytes.hex(Bytes.sha256(list)));
        byte[] plain = Aead.open(key, nonce, Bytes.ascii(head), sealed);
        Bytes.wipe(key);
        if (plain == null) throw new Trouble(What.CHARACTERS);
        try {
            return new Inside(Sites.map(Json.read(plain)), list);
        } catch (Json.Bad | IndexOutOfBoundsException e) {
            throw new Trouble(What.NEWER_CODE);
        } finally {
            Bytes.wipe(plain);
        }
    }
}
