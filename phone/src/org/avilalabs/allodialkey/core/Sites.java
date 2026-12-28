package org.avilalabs.allodialkey.core;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

import org.avilalabs.allodialkey.core.Passwords.Style;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The list of sites, in the same sealed file as on a computer (host/authority/sites.py). */
public final class Sites {
    static final String KIND = "allodial-key sites 1";
    public static final int SIZE_MAX = 4_000_000;
    private static final byte[] CARRIED = Bytes.ascii("AKL1");
    static final int PASSKEYS_MAX = 1000, USER_MAX = 64, PASSKEY_ID = 32;
    static final int SITES_MAX = 5000, LOGIN_MAX = 100, GENERATION_MAX = 1023, IDENTITY = 0;
    static final long YEAR = 366 * 86400L, CLOCK = 1_798_000_000L;      // December 2026: a clock that shows less is wrong
    private static final int EARLIER_NUMBER_MAX = 100;      // what a list from an earlier key may take of a site's numbers

    /** How a password is made. */
    public static final class How {
        public final boolean device, old;
        public final Style style;
        public final int generation, number;
        /** From how many seeds, the first ones.  The device may have got more since. */
        public final int seeds;

        How(boolean device, Style style, int generation, int number, boolean old, int seeds) {
            this.device = device;
            this.style = style;
            this.generation = generation;
            this.number = number;
            this.old = old;
            this.seeds = seeds;
        }

        static How read(Object o) throws Json.Bad {
            // `seeds` was not written before it was a part: there was one
            Map<?, ?> d = o instanceof Map && !((Map<?, ?>) o).containsKey("seeds")
                ? map(o, "kind", "style", "generation", "number", "old")
                : map(o, "kind", "style", "generation", "number", "old", "seeds");
            int seeds = d.containsKey("seeds") ? (int) number(d.get("seeds"), Passwords.SEEDS_MAX) : 1;
            boolean device = "device".equals(d.get("kind"));
            Style style = Style.of(d.get("style"));
            if (!device && !"everyday".equals(d.get("kind")) || style == null || seeds == 0) throw new Json.Bad("how");
            return new How(device, style, (int) number(d.get("generation"), GENERATION_MAX),
                (int) number(d.get("number"), Passwords.NUMBER_MAX), bool(d.get("old")), seeds);
        }

        Map<String, Object> json() {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("kind", device ? "device" : "everyday");
            d.put("style", style.key());
            d.put("generation", generation);
            d.put("number", number);
            d.put("old", old);
            d.put("seeds", seeds);
            return d;
        }

        How marked(boolean gone) { return new How(device, style, generation, number, old || device && gone, seeds); }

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
                : How.read(d.get("before")), when(d.get("changed")), bool(d.get("gone")));
        }

        Map<String, Object> json() {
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

        Entry named(String id) { return new Entry(id, site, login, now, before, changed, gone); }

        List<Object> what() { return Arrays.asList(site, login, now); }

        /** Of two versions the later counts.  Of two made in the same second, one that is still there, and else either,
         * as long as everyone picks the same (_rank in sites.py). */
        private boolean after(Entry e) {
            if (changed != e.changed) return changed > e.changed;
            if (gone != e.gone) return e.gone;
            return new BigInteger(1, rank()).compareTo(new BigInteger(1, e.rank())) > 0;
        }

        byte[] rank() {
            StringBuilder t = new StringBuilder(site + '\n' + login);
            for (How h : new How[] {now, before}) t.append('\n').append(h == null ? "-" : (h.device ? "device|"
                : "everyday|") + h.style.key() + '|' + h.generation + '|' + h.number + '|' + (h.old ? 1 : 0) + '|' + h.seeds);
            return Bytes.sha256(t.toString().getBytes(StandardCharsets.UTF_8));
        }

        /** Whether a list from an earlier key may add this one.  A made-up one could use up all the numbers of its site. */
        private boolean isAddable() {
            return !gone && Math.max(now.number, before == null ? 0 : before.number) <= EARLIER_NUMBER_MAX;
        }

        /** Whether its password comes from a key that was replaced since. */
        public boolean isOld(int generation) { return now.old || !now.device && now.generation < generation; }
    }

    /** A passkey (docs/PASSKEYS.md).  The phone uses none yet: it keeps them for the computer. */
    static final class Passkey {
        final String id, site, user, login;
        final int generation, seeds;
        final long changed;
        final boolean gone;

        Passkey(Object o) throws Json.Bad {
            Map<?, ?> d = map(o, "id", "site", "user", "login", "generation", "seeds", "changed", "gone");
            id = text(d.get("id"));
            site = text(d.get("site"));
            user = text(d.get("user"));
            login = text(d.get("login"));
            generation = (int) number(d.get("generation"), GENERATION_MAX);
            seeds = (int) number(d.get("seeds"), Passwords.SEEDS_MAX);
            changed = when(d.get("changed"));
            gone = bool(d.get("gone"));
            if (!id.matches("[0-9a-f]{" + 2 * PASSKEY_ID + "}") || !user.matches("([0-9a-f]{2}){0," + USER_MAX + "}")
                || !Passwords.nameValid(site) || !login.equals(cleanLogin(login)) || seeds == 0) {
                throw new Json.Bad("passkey");
            }
        }

        Map<String, Object> json() {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("id", id);
            d.put("site", site);
            d.put("user", user);
            d.put("login", login);
            d.put("generation", generation);
            d.put("seeds", seeds);
            d.put("changed", changed);
            d.put("gone", gone);
            return d;
        }

        private boolean after(Passkey e) {      // _passkey_rank in sites.py
            if (changed != e.changed) return changed > e.changed;
            if (gone != e.gone) return e.gone;
            return new BigInteger(1, rank()).compareTo(new BigInteger(1, e.rank())) > 0;
        }

        private byte[] rank() {
            return Bytes.sha256((site + '\n' + user + '\n' + login + '\n' + generation + '|' + seeds)
                .getBytes(StandardCharsets.UTF_8));
        }
    }

    private final Map<String, Entry> entries = new LinkedHashMap<>();
    private final TreeMap<String, Passkey> passkeys = new TreeMap<>();
    /** Slot -> the everyday keys before this one are from a seed it had. */
    private final TreeMap<Integer, Integer> replaced = new TreeMap<>();

    Sites copy() {
        Sites out = new Sites();
        out.entries.putAll(entries);
        out.replaced.putAll(replaced);
        out.passkeys.putAll(passkeys);
        return out;
    }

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

    private static String newId() {
        byte[] id = new byte[8];
        new SecureRandom().nextBytes(id);
        return Bytes.hex(id);
    }

    /** `generation`, `seeds`: the newest everyday key here, and from how many seeds it is. */
    Entry add(String site, int generation, int seeds, String login, boolean device) throws Trouble {
        login = cleanLogin(login);
        if (login == null) throw new Trouble(What.LOGIN_LONG);
        for (Entry e : shown()) if (e.site.equals(site) && e.login.equals(login)) throw new Trouble(What.IN_LIST);
        if (entries.size() >= SITES_MAX) throw new Trouble(What.LIST_FULL);
        if (!Passwords.nameValid(site)) throw new Trouble(What.NOT_A_SITE);
        How how = new How(device, Style.LONG, generation, nextNumber(site), false, seeds);
        return put(new Entry(newId(), site, login, how, null, 0, false), login, how, null, false);
    }

    /** Give a site a new password, and keep how to make the one it has until done() or undo(). */
    Entry change(String id, int generation, int seeds, boolean device, Style style) throws Trouble {
        Entry e = need(id);
        if (e.before != null) throw new Trouble(What.CHANGING);
        return put(e, e.login, new How(device, style, generation, nextNumber(e.site), false, seeds), e.now, false);
    }

    public Entry done(String id) throws Trouble {
        Entry e = need(id);
        return put(e, e.login, e.now, null, false);
    }

    public Entry undo(String id) throws Trouble {
        Entry e = need(id);
        if (e.before == null) return e;
        // somebody may have seen the new one, so its number stays used up
        if (e.now.number > e.before.number && entries.size() < SITES_MAX) put(e.named(newId()), "", e.now, null, true);
        return put(e, e.login, e.before, null, false);
    }

    /** It stays as a number that is never given out again. */
    public void remove(String id) throws Trouble {
        Entry e = need(id);
        put(e, "", e.now, null, true);
    }

    /** The seed in this slot was replaced on the device, and no everyday key before this one is from the new seed.  Whoever
     * has the list says it of the last key they had from the old one, and the latest of them is right. */
    void seedReplaced(int generation, int slot) {
        replaced.merge(slot, generation, Math::max);
        entries.replaceAll((id, e) -> marked(e));
    }

    /** The slots, of the first so many, whose seed was replaced since this everyday key. */
    Set<Long> gone(int generation, int seeds) {
        Set<Long> out = new HashSet<>();
        replaced.headMap(seeds, true).forEach((slot, g) -> { if (generation < g) out.add((long) slot); });
        return out;
    }

    /** With what an old seed made marked so.  That follows from the numbers, wherever the entry comes from, and is no
     * change of the person's: one made on a computer meanwhile must not lose to it. */
    private Entry marked(Entry e) {
        return new Entry(e.id, e.site, e.login, e.now.marked(!gone(e.now.generation, e.now.seeds).isEmpty()), e.before == null ? null
            : e.before.marked(!gone(e.before.generation, e.before.seeds).isEmpty()), e.changed, e.gone);
    }

    /** Take what the other list has that this one has not, or has older.  How many sites that adds or changes.
     * `earlier`: it was sealed with an earlier everyday key.  That one was replaced perhaps because somebody else has
     * it, so such a list may add sites, and changes nothing about one that is here already. */
    int merge(Sites other, boolean earlier) {
        int n = 0;
        Map<String, Integer> used = numbers(Passwords.NUMBER_MAX);
        other.numbers(earlier ? EARLIER_NUMBER_MAX : Passwords.NUMBER_MAX).forEach((site, most) -> used.merge(site, most, Math::max));
        if (!earlier) other.replaced.forEach((slot, generation) -> seedReplaced(generation, slot));
        Map<List<Object>, String> same = new HashMap<>();
        for (Entry e : shown()) same.put(e.what(), e.id);
        for (Entry theirs : other.entries.values()) {
            Entry e = marked(theirs), mine = entries.get(e.id);
            if (earlier && (mine != null || !e.isAddable() || same.containsKey(e.what()))) continue;
            String twin = e.gone ? null : same.get(e.what());
            if (mine == null && twin != null && !other.entries.containsKey(twin)) {
                // the same site, added here and there.  Both settle on one name for it, or they would never agree
                Entry m = entries.remove(twin);
                boolean later = e.changed > m.changed || e.changed == m.changed && e.id.compareTo(twin) > 0;
                String id = e.id.compareTo(twin) < 0 ? e.id : twin;
                entries.put(id, (later ? e : m).named(id));
                same.put(e.what(), id);
                continue;
            }
            if (mine == null ? entries.size() >= SITES_MAX : !e.after(mine)) continue;
            entries.put(e.id, e);
            if (!e.gone || mine != null && !mine.gone) n++;
        }
        for (Passkey e : other.passkeys.values()) {
            Passkey mine = passkeys.get(e.id);
            // the one change there is takes it away, which an earlier key may not
            if (earlier && (mine != null || e.gone)) continue;
            if (mine == null ? passkeys.size() >= 2 * PASSKEYS_MAX : !e.after(mine)) continue;
            passkeys.put(e.id, e);
            if (!e.gone || mine != null && !mine.gone) n++;
        }
        Map<String, Integer> left = numbers(Passwords.NUMBER_MAX);
        used.forEach((site, most) -> {
            if (most <= left.getOrDefault(site, -1) || entries.size() >= SITES_MAX) return;
            Entry e = used(site, most);     // it was in a version that has lost to another
            entries.put(e.id, e);
        });
        return n;
    }

    /** Site -> the highest number used there, of those up to `most`. */
    private Map<String, Integer> numbers(int most) {
        Map<String, Integer> out = new HashMap<>();
        for (Entry e : entries.values()) for (How h : new How[] {e.now, e.before})
            if (h != null && h.number <= most) out.merge(e.site, h.number, Math::max);
        return out;
    }

    /** An entry that only keeps this number from being given out again, the same on every computer (_used in sites.py). */
    private static Entry used(String site, int number) {
        byte[] hash = Bytes.sha256(("used " + site + ' ' + number).getBytes(StandardCharsets.UTF_8));
        return new Entry(Bytes.hex(hash).substring(0, 16), site, "", new How(false, Style.LONG, 0, number, false, 1), null, 1, true);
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

    /** All of it.  Two lists that say the same are the same text, in whatever order they came to it. */
    byte[] text() {
        List<Entry> in = new ArrayList<>(entries.values());
        in.sort(Comparator.comparing(e -> e.id));
        List<Object> all = new ArrayList<>();
        for (Entry e : in) all.add(e.json());
        Map<String, Object> d = new LinkedHashMap<>();
        if (!replaced.isEmpty()) {
            List<Object> slots = new ArrayList<>();
            replaced.forEach((slot, generation) -> slots.add(Arrays.asList(slot, generation)));
            d.put("replaced", slots);
        }
        d.put("sites", all);
        if (!passkeys.isEmpty()) {
            List<Object> keys = new ArrayList<>();
            for (Passkey e : passkeys.values()) keys.add(e.json());
            d.put("passkeys", keys);
        }
        return Bytes.ascii(Json.write(d));
    }

    boolean isEmpty() { return entries.isEmpty() && passkeys.isEmpty(); }

    byte[] seal(List<Branch> branches, int generation, byte[] nonce) {
        byte[] text = text();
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
        return read(inside, h.generation);
    }

    private static Sites read(byte[] inside, int generation) throws Trouble {
        Sites out = new Sites();
        int latest;
        try {
            Map<?, ?> d = map(Json.read(inside));
            if (!(d.get("sites") instanceof List)) throw new Json.Bad("sites");
            Collection<?> all = (List<?>) d.get("sites");
            for (Object o : all) {
                Entry e = Entry.read(o);
                out.entries.put(e.id, e);
            }
            if (all.size() > SITES_MAX || out.entries.size() != all.size()) throw new Json.Bad("entries");
            latest = 0;
            if (d.containsKey("replaced")) {
                if (!(d.get("replaced") instanceof List)) throw new Json.Bad("replaced");
                for (Object o : (List<?>) d.get("replaced")) {
                    if (!(o instanceof List) || ((List<?>) o).size() != 2) throw new Json.Bad("replaced");
                    int slot = (int) number(((List<?>) o).get(0), Passwords.SEEDS_MAX);
                    int g = (int) number(((List<?>) o).get(1), GENERATION_MAX);
                    if (g == 0 || slot <= (out.replaced.isEmpty() ? 0 : out.replaced.lastKey())) throw new Json.Bad("replaced");
                    out.replaced.put(slot, g);
                    latest = Math.max(latest, g);
                }
            }
            if (d.containsKey("passkeys")) {
                if (!(d.get("passkeys") instanceof List)) throw new Json.Bad("passkeys");
                List<?> keys = (List<?>) d.get("passkeys");
                for (Object o : keys) {
                    Passkey e = new Passkey(o);
                    out.passkeys.put(e.id, e);
                    latest = Math.max(latest, e.generation);
                }
                if (keys.size() > 2 * PASSKEYS_MAX || out.passkeys.size() != keys.size()) throw new Json.Bad("passkeys");
            }
            for (Entry e : out.entries.values()) latest = Math.max(latest, Math.max(e.now.generation, e.before == null
                ? 0 : e.before.generation));
        } catch (Json.Bad e) {
            throw new Trouble(What.NEWER_LIST);
        } finally {
            Bytes.wipe(inside);
        }
        // nothing in a list comes from a later key than the one it is sealed with
        if (latest > generation) throw new Trouble(What.LIST_DAMAGED);
        return out;
    }

    // -- as the device carries it, which has little room: the same, packed (carry() and carried() in sites.py)

    byte[] carry(List<Branch> branches, int generation) {
        byte[] nonce = new byte[12], text = text();
        new SecureRandom().nextBytes(nonce);
        byte[] packed = new byte[text.length + text.length / 1000 + 1024];      // never less than deflate can need
        Deflater z = new Deflater(9);
        z.setInput(text);
        z.finish();
        int n = z.deflate(packed);
        z.end();
        byte[] plain = Arrays.copyOf(packed, (n + 511) / 512 * 512), key = Passwords.listKey(branches);
        byte[] head = ByteBuffer.allocate(8).put(CARRIED).putInt(generation).array();
        byte[] out = Bytes.join(head, nonce, Aead.seal(key, nonce, carriedAad(generation), plain));
        Bytes.wipe(key, text, packed, plain);
        return out;
    }

    /** Of the everyday key it is sealed with; -1 if it is no such list. */
    static int carriedGeneration(byte[] raw) {
        if (raw.length < 36 || raw.length > Device.LIST_MAX || !Arrays.equals(Arrays.copyOf(raw, 4), CARRIED))
            return -1;
        int g = ByteBuffer.wrap(raw).getInt(4);
        return g >= 0 && g <= GENERATION_MAX ? g : -1;
    }

    /** SEALED_OTHERWISE if this key does not open it, LIST_DAMAGED if it cannot be, NEWER_LIST if what is in it cannot
     * be understood. */
    static Sites carried(byte[] raw, List<Branch> branches) throws Trouble {
        byte[] key = Passwords.listKey(branches), plain = Aead.open(key, Arrays.copyOfRange(raw, 8, 20),
            carriedAad(carriedGeneration(raw)), Arrays.copyOfRange(raw, 20, raw.length));
        Bytes.wipe(key);
        if (plain == null) throw new Trouble(What.SEALED_OTHERWISE);
        Inflater z = new Inflater();
        z.setInput(plain);
        byte[] out = new byte[65536];
        int n = 0;
        try {
            for (int got; !z.finished(); n += got) {
                if (n == out.length) {
                    if (n >= SIZE_MAX) throw new DataFormatException("too large");
                    byte[] more = Arrays.copyOf(out, Math.min(SIZE_MAX, 4 * n));
                    Bytes.wipe(out);
                    out = more;
                }
                got = z.inflate(out, n, out.length - n);
                if (got == 0 && !z.finished()) throw new DataFormatException("cut short");
            }
            for (int i = plain.length - z.getRemaining(); i < plain.length; i++)
                if (plain[i] != 0) throw new DataFormatException("more behind it");
            return read(Arrays.copyOf(out, n), carriedGeneration(raw));
        } catch (DataFormatException e) {
            throw new Trouble(What.NEWER_LIST);
        } finally {
            z.end();
            Bytes.wipe(plain, out);
        }
    }

    private static byte[] carriedAad(int generation) {
        return Bytes.ascii("allodial-key carried list 1|0|" + generation);
    }

    // -- reading it strictly

    /** Null if it is too long, or has characters that do not print. */
    static String cleanLogin(String text) {
        String t = oneLine(text);
        return t.codePoints().allMatch(Sites::prints) && t.codePointCount(0, t.length()) <= LOGIN_MAX ? t : null;
    }

    private static String oneLine(String text) {
        return text.replaceAll("[\\s\\p{Z}\\x1c-\\x1f\\x85]+", " ").replaceAll("^ | $", "");
    }

    private static boolean prints(int c) {
        int type = Character.getType(c);        // one this phone does not know yet may be new on the computer
        return type != Character.CONTROL && type != Character.FORMAT && type != Character.SURROGATE
            && type != Character.PRIVATE_USE;
    }

    /** What somebody else wrote, fit to be shown: one line of its first characters, without those that do not print or
     * that turn the others round. */
    public static String plain(String text, int most) {
        int[] c = oneLine(text).codePoints().filter(Sites::prints).limit(most).toArray();
        return oneLine(new String(c, 0, c.length));
    }

    /** A map with these keys and no others, or with any if none are given. */
    static Map<?, ?> map(Object o, String... keys) throws Json.Bad {
        if (!(o instanceof Map) || keys.length > 0
            && !((Map<?, ?>) o).keySet().equals(new HashSet<>(Arrays.asList(keys)))) {
            throw new Json.Bad("keys");
        }
        return (Map<?, ?>) o;
    }

    /** A time more than a year from now counts as the earliest: no change could come after it for that long.  A clock may
     * be wrong by less, and what is changed next is later all the same. */
    private static long when(Object o) throws Json.Bad {
        long at = number(o, 1L << 53);
        return at > Math.max(System.currentTimeMillis() / 1000, CLOCK) + YEAR ? 1 : at;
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
