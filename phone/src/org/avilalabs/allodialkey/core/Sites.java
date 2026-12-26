package org.avilalabs.allodialkey.core;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.avilalabs.allodialkey.core.Passwords.Style;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The list of sites, in the same sealed file as on a computer (host/authority/sites.py). */
public final class Sites {
    static final String KIND = "allodial-key sites 1";
    public static final int SIZE_MAX = 4_000_000;
    static final int SITES_MAX = 5000, LOGIN_MAX = 100, GENERATION_MAX = 1023, IDENTITY = 0;

    /** How a password is made. */
    public static final class How {
        public final boolean device, old;
        public final Style style;
        public final int generation, number;

        How(boolean device, Style style, int generation, int number, boolean old) {
            this.device = device;
            this.style = style;
            this.generation = generation;
            this.number = number;
            this.old = old;
        }

        static How read(Object o) throws Json.Bad {
            Map<?, ?> d = map(o, "kind", "style", "generation", "number", "old");
            boolean device = "device".equals(d.get("kind"));
            Style style = Style.of(d.get("style"));
            if (!device && !"everyday".equals(d.get("kind")) || style == null) throw new Json.Bad("how");
            return new How(device, style, (int) number(d.get("generation"), GENERATION_MAX),
                (int) number(d.get("number"), Passwords.NUMBER_MAX), bool(d.get("old")));
        }

        Object json() {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("kind", device ? "device" : "everyday");
            d.put("style", style.key());
            d.put("generation", generation);
            d.put("number", number);
            d.put("old", old);
            return d;
        }

        /** As it is once a seed was replaced. */
        How since(int first) { return new How(device, style, generation, number, old || device && generation < first); }

        @Override public boolean equals(Object o) { return o instanceof How && json().equals(((How) o).json()); }

        @Override public int hashCode() { return json().hashCode(); }
    }

    /** A site.  `before` is how to make the password it still has, while it is being given a new one. */
    public static final class Entry {
        public final String id, site, login;
        public final How now, before;
        final long changed;
        final boolean gone;

        Entry(String id, String site, String login, How now, How before, long changed, boolean gone) {
            this.id = id;
            this.site = site;
            this.login = login;
            this.now = now;
            this.before = before;
            this.changed = changed;
            this.gone = gone;
        }

        static Entry read(Object o) throws Json.Bad {
            Map<?, ?> d = map(o, "id", "site", "login", "now", "before", "changed", "gone");
            String id = text(d.get("id")), site = text(d.get("site")), login = text(d.get("login"));
            if (id.codePointCount(0, id.length()) != 16 || !Passwords.nameValid(site)
                || !login.equals(cleanLogin(login))) {
                throw new Json.Bad("entry");
            }
            return new Entry(id, site, login, How.read(d.get("now")), d.get("before") == null ? null
                : How.read(d.get("before")),
                number(d.get("changed"), 1L << 53), bool(d.get("gone")));
        }

        Object json() {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("id", id);
            d.put("site", site);
            d.put("login", login);
            d.put("now", now.json());
            d.put("before", before == null ? null : before.json());
            d.put("gone", gone);
            d.put("changed", changed);
            return d;
        }

        boolean sameAs(Entry e) { return site.equals(e.site) && login.equals(e.login) && now.equals(e.now); }

        /** Whether its password comes from a key that was replaced since. */
        public boolean isOld(int generation) { return now.old || !now.device && now.generation < generation; }
    }

    private final Map<String, Entry> entries = new LinkedHashMap<>();
    private int since;      // the first everyday key made from the seeds held now: the device cannot give earlier ones

    // -- what is in it

    public List<Entry> shown() {
        List<Entry> out = new ArrayList<>();
        for (Entry e : entries.values()) if (!e.gone) out.add(e);
        out.sort(Comparator.comparing((Entry e) -> e.site).thenComparing(e -> e.login));
        return out;
    }

    public Entry get(String id) {
        Entry e = entries.get(id);
        return e == null || e.gone ? null : e;
    }

    int since() { return since; }

    // -- changing it

    private Entry need(String id) throws Trouble {
        Entry e = get(id);
        if (e == null) throw new Trouble(What.GONE);
        return e;
    }

    private Entry put(Entry e, String login, How now, How before, boolean gone) {
        // later than what it replaces, whatever the clock
        long at = Math.max(System.currentTimeMillis() / 1000, e.changed + 1);
        e = new Entry(e.id, e.site, login, now, before, at, gone);
        entries.put(e.id, e);
        return e;
    }

    /** The lowest number never used at this site, whatever it was used for. */
    private int nextNumber(String site) throws Trouble {
        int n = 0;
        for (Entry e : entries.values()) {
            for (How h : new How[] {e.now, e.before}) if (e.site.equals(site) && h != null)
                n = Math.max(n, h.number + 1);
        }
        if (n > Passwords.NUMBER_MAX) throw new Trouble(What.TOO_MANY);
        return n;
    }

    public Entry add(String site, int generation, String login, boolean device) throws Trouble {
        login = cleanLogin(login);
        if (login == null) throw new Trouble(What.LOGIN_LONG);
        for (Entry e : shown()) if (e.site.equals(site) && e.login.equals(login)) throw new Trouble(What.IN_LIST);
        if (entries.size() >= SITES_MAX) throw new Trouble(What.LIST_FULL);
        if (!Passwords.nameValid(site)) throw new Trouble(What.NOT_A_SITE);
        How how = new How(device, Style.LONG, generation, nextNumber(site), false);
        byte[] id = new byte[8];
        new SecureRandom().nextBytes(id);
        return put(new Entry(Bytes.hex(id), site, login, how, null, 0, false), login, how, null, false);
    }

    /** Give a site a new password, and keep how to make the one it has until done() or undo(). */
    public Entry change(String id, int generation, boolean device, Style style) throws Trouble {
        Entry e = need(id);
        if (e.before != null) throw new Trouble(What.CHANGING);
        return put(e, e.login, new How(device, style, generation, nextNumber(e.site), false), e.now, false);
    }

    public Entry done(String id) throws Trouble {
        Entry e = need(id);
        return put(e, e.login, e.now, null, false);
    }

    public Entry undo(String id) throws Trouble {
        Entry e = need(id);
        return e.before == null ? e : put(e, e.login, e.before, null, false);
    }

    /** It stays as a number that is never given out again. */
    public void remove(String id) throws Trouble {
        Entry e = need(id);
        put(e, "", e.now, null, true);
    }

    /** A seed was replaced on the device, and this is the first everyday key since. */
    void seedReplaced(int generation) {
        since = generation;
        entries.replaceAll((id, e) -> marked(e));
    }

    /** With what an old seed made marked so.  That follows from the numbers, wherever the entry comes from, and is no
     * change of the person's: one made on a computer meanwhile must not lose to it. */
    private Entry marked(Entry e) {
        return new Entry(e.id, e.site, e.login, e.now.since(since), e.before == null ? null : e.before.since(since),
            e.changed, e.gone);
    }

    /** Take what the other list has that this one has not, or has older.  How many sites that adds or changes. */
    int merge(Sites other) {
        int n = 0;
        seedReplaced(Math.max(since, other.since));
        List<Entry> have = shown();
        for (Entry theirs : other.entries.values()) {
            Entry e = marked(theirs), mine = entries.get(e.id);
            if (mine == null && !e.gone && have.stream().anyMatch(e::sameAs)) continue;     // added here and there
            if (mine != null && e.changed <= mine.changed) continue;
            entries.put(e.id, e);
            if (!e.gone || mine != null && !mine.gone) n++;
        }
        return n;
    }

    /** The everyday keys that a password in the list needs. */
    Set<Integer> generations() {
        Set<Integer> out = new HashSet<>();
        for (Entry e : shown()) for (How h : new How[] {e.now, e.before}) if (h != null && !h.device)
            out.add(h.generation);
        return out;
    }

    // -- the file

    byte[] seal(List<Branch> branches, int generation) {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        return seal(branches, generation, nonce);
    }

    byte[] seal(List<Branch> branches, int generation, byte[] nonce) {
        List<Object> all = new ArrayList<>();
        for (Entry e : entries.values()) all.add(e.json());
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("since", since);
        d.put("sites", all);
        byte[] text = Bytes.ascii(Json.write(d));
        // the size says little about how many
        byte[] inside = Arrays.copyOf(text, (text.length + 4095) / 4096 * 4096);
        Arrays.fill(inside, text.length, inside.length, (byte) ' ');
        byte[] key = Passwords.listKey(branches), sealed = Aead.seal(key, nonce, aad(IDENTITY, generation), inside);
        Bytes.wipe(key, text, inside);
        return Bytes.ascii("{\n \"kind\": \"" + KIND + "\",\n \"identity\": " + IDENTITY + ",\n \"generation\": "
            + generation
            + ",\n \"nonce\": \"" + Bytes.hex(nonce) + "\",\n \"sealed\": \""
                + Base64.getEncoder().encodeToString(sealed) + "\"\n}\n");
    }

    private static byte[] aad(int identity, int generation) { return Bytes.ascii(KIND + '|' + identity + '|'
        + generation); }

    /** The part anyone can read. */
    public static final class Head {
        public final int generation;
        final byte[] nonce, sealed;

        private Head(int generation, byte[] nonce, byte[] sealed) {
            this.generation = generation;
            this.nonce = nonce;
            this.sealed = sealed;
        }

        public static Head read(byte[] raw) throws Trouble {
            try {
                if (raw.length > SIZE_MAX) throw new Json.Bad("size");
                Map<?, ?> d = map(Json.read(raw), "kind", "identity", "generation", "nonce", "sealed");
                byte[] nonce = Bytes.unhex(text(d.get("nonce")), 12);
                if (!KIND.equals(d.get("kind")) || nonce == null) throw new Json.Bad("kind");
                long identity = number(d.get("identity"), Integer.MAX_VALUE);
                Head h = new Head((int) number(d.get("generation"), GENERATION_MAX), nonce,
                    Base64.getDecoder().decode(text(d.get("sealed")).getBytes(StandardCharsets.UTF_8)));
                if (identity != IDENTITY) throw new Trouble(What.OTHER_IDENTITY);
                return h;
            } catch (Json.Bad | IllegalArgumentException e) {
                throw new Trouble(What.NOT_A_LIST);
            }
        }
    }

    static Sites open(Head h, List<Branch> branches) throws Trouble {
        byte[] key = Passwords.listKey(branches), inside = Aead.open(key, h.nonce, aad(IDENTITY, h.generation),
            h.sealed);
        Bytes.wipe(key);
        if (inside == null) throw new Trouble(What.SEALED_OTHERWISE);
        Sites out = new Sites();
        try {
            Map<?, ?> d = map(Json.read(inside));
            if (!(d.get("sites") instanceof List)) throw new Json.Bad("sites");
            Collection<?> all = (List<?>) d.get("sites");
            for (Object o : all) {
                Entry e = Entry.read(o);
                out.entries.put(e.id, e);
            }
            out.since = d.containsKey("since") ? (int) number(d.get("since"), GENERATION_MAX) : 0;
            if (all.size() > SITES_MAX || out.entries.size() != all.size()) throw new Json.Bad("entries");
        } catch (Json.Bad e) {
            throw new Trouble(What.NEWER_LIST);
        } finally {
            Bytes.wipe(inside);
        }
        return out;
    }

    // -- reading it strictly

    /** Null if it is too long, or has characters that do not print. */
    static String cleanLogin(String text) {
        String t = text.replaceAll("[\\s\\p{Z}\\x1c-\\x1f\\x85]+", " ").replaceAll("^ | $", "");
        boolean prints = t.codePoints().allMatch(c -> {
            int type = Character.getType(c);        // one this phone does not know yet may be new on the computer
            return type != Character.CONTROL && type != Character.FORMAT && type != Character.SURROGATE
                && type != Character.PRIVATE_USE;
        });
        return prints && t.codePointCount(0, t.length()) <= LOGIN_MAX ? t : null;
    }

    /** A map with these keys and no others, or with any if none are given. */
    static Map<?, ?> map(Object o, String... keys) throws Json.Bad {
        if (!(o instanceof Map) || keys.length > 0
            && !((Map<?, ?>) o).keySet().equals(new HashSet<>(Arrays.asList(keys)))) {
            throw new Json.Bad("keys");
        }
        return (Map<?, ?>) o;
    }

    static long number(Object o, long top) throws Json.Bad {
        if (!(o instanceof Long) || (Long) o < 0 || (Long) o > top) throw new Json.Bad("number");
        return (Long) o;
    }

    static String text(Object o) throws Json.Bad {
        if (!(o instanceof String)) throw new Json.Bad("text");
        return (String) o;
    }

    private static boolean bool(Object o) throws Json.Bad {
        if (!(o instanceof Boolean)) throw new Json.Bad("yes or no");
        return (Boolean) o;
    }
}
