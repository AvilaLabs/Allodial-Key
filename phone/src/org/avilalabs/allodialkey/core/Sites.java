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
    static final int CARRIED_MAX = 44_000;      // from a computer.  The device carries less (Device.LIST_MAX)
    static final int PASSKEYS_MAX = 1000, USER_MAX = 64, PASSKEY_ID = 32;
    static final int SITES_MAX = 5000, LOGIN_MAX = 100, GENERATION_MAX = 1023, IDENTITY = 0;
    static final int CLOCK = 43;
    static final long ENDLESS = (1L << CLOCK) - 1;      // the seconds in `changed`, and the last one there is
    private static final String UNKNOWN = "00".repeat(Passwords.ID);    // in the place of `of`, where only the number counts (used)
    private static final int EARLIER_NUMBER_MAX = 100;      // what a list from an earlier key may take of a site's numbers

    /** How a password is made. */
    public static final class How {
        public final boolean device;
        public final Style style;
        public final int generation, number;
        /** From how many seeds, the first ones.  The device may have got more since. */
        public final int seeds;
        /** A mark of the very key, or of those seeds: a number may have been given to two keys (sites.py). */
        final String of;

        How(boolean device, Style style, int generation, int number, int seeds, String of) {
            this.device = device;
            this.style = style;
            this.generation = generation;
            this.number = number;
            this.seeds = seeds;
            this.of = of;
        }

        static How read(Object o) throws Json.Bad {
            Map<?, ?> d = map(o, "kind", "style", "generation", "number", "seeds", "of");
            int seeds = (int) number(d.get("seeds"), Passwords.SEEDS_MAX);
            boolean device = "device".equals(d.get("kind"));
            Style style = Style.of(d.get("style"));
            if (!device && !"everyday".equals(d.get("kind")) || style == null || seeds == 0) throw new Json.Bad("how");
            return new How(device, style, (int) number(d.get("generation"), GENERATION_MAX),
                (int) number(d.get("number"), Passwords.NUMBER_MAX), seeds, mark(d.get("of")));
        }

        Map<String, Object> json() {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("kind", device ? "device" : "everyday");
            d.put("style", style.key());
            d.put("generation", generation);
            d.put("number", number);
            d.put("seeds", seeds);
            d.put("of", of);
            return d;
        }

        /** Whether one of these is the same password.  The number of the everyday key tells nothing of that which `of` does not. */
        boolean isIn(Collection<How> some) {
            for (How h : some)
                if (device == h.device && style == h.style && number == h.number && seeds == h.seeds && of.equals(h.of)) return true;
            return false;
        }

        /** Another password made with the same key. */
        How with(Style style, int number) { return new How(device, style, generation, number, seeds, of); }

        @Override public boolean equals(Object o) { return o instanceof How && json().equals(((How) o).json()); }

        @Override public int hashCode() { return json().hashCode(); }
    }

    /** What a password would be made with at this moment. */
    public static final class Now {
        final int generation;
        private final List<Branch> branches;
        private final List<byte[]> marks;
        private final Map<Integer, String> keys = new HashMap<>(), seeds = new HashMap<>();

        /** The everyday key in use, and the marks of the seeds it is made from. */
        Now(int generation, List<Branch> branches, List<byte[]> marks) {
            this.generation = generation;
            this.branches = branches;
            this.marks = marks;
        }

        /** Empty if it is not known. */
        private String of(boolean device, int n) {
            if (n > (device ? marks.size() : branches.size())) return "";
            return device ? seeds.computeIfAbsent(n, x -> Passwords.seedsId(marks.subList(0, x)))
                : keys.computeIfAbsent(n, x -> Passwords.keyId(branches.subList(0, x)));
        }

        boolean has(boolean device) { return !(device ? marks : branches).isEmpty(); }

        How how(boolean device, Style style, int number) {
            int n = device ? marks.size() : branches.size();
            return new How(device, style, generation, number, n, of(device, n));
        }

        /** Whether it was made with a key or a seed that has been replaced since. */
        boolean isOld(How h) {
            // one from more seeds than there were when the key here came, and from before that, is of a device that had others
            if (h.generation < generation && (!h.device || !marks.isEmpty() && marks.size() < h.seeds)) return true;
            String of = of(h.device, h.seeds);
            return !of.isEmpty() && !of.equals(h.of);
        }
    }

    /** A site.  `before` is how to make the password it still has, while it is being given a new one. */
    public static final class Entry {
        public final String id, site, login;
        public final How now, before;
        final long changed;     // the number of the everyday key it was done with, and in the lower bits the clock (sites.py)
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
            if (!id.matches("[0-9a-f]{16}") || !Passwords.nameValid(site)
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
            return Bytes.sha256((site + '\n' + login + '\n' + line(now) + '\n' + line(before)).getBytes(StandardCharsets.UTF_8));
        }

        private static String line(How h) {
            return h == null ? "-" : (h.device ? "device|" : "everyday|") + h.style.key() + '|' + h.generation + '|'
                + h.number + '|' + h.seeds + '|' + h.of;
        }

        /** The one or two passwords that the site may have by this version. */
        List<How> hows() { return before == null ? List.of(now) : List.of(now, before); }

        /** Of an entry that belongs to this one and this password, the same on every computer (_id in sites.py). */
        String idOf(String what, How how) {
            return Bytes.hex(Bytes.sha256((what + ' ' + id + ' ' + line(how)).getBytes(StandardCharsets.UTF_8))).substring(0, 16);
        }

        /** The same as a second entry for the site (_beside in sites.py). */
        Entry beside() {
            return new Entry(idOf("beside", now), site, asSecond(), now, before, (changed & ENDLESS) == ENDLESS ? changed - 1 : changed, gone);
        }

        private String asSecond() {
            int n = login.codePointCount(0, login.length());
            return (login.substring(0, login.offsetByCodePoints(0, Math.min(n, LOGIN_MAX - 4))).trim() + " (2)").trim();
        }

        /** The name for the site's own form: without the mark of one that stands beside another. */
        public String signsIn(List<Entry> others) {
            for (Entry o : others) if (!id.equals(o.id) && site.equals(o.site) && login.equals(o.asSecond())) return o.login;
            return login;
        }

        /** An entry that says of this version that the site does not have this password (_answer in sites.py). */
        Entry answer(How how) { return new Entry(idOf("answer", how), site, "", how, null, changed, true); }

        /** The passwords that the site may have by this version, which has lost to the other, and that the other tells nothing
         * of (_untold in sites.py). */
        private List<How> untoldBy(Entry won, Set<String> answers) {
            List<How> out = new ArrayList<>();
            if (gone) return out;
            for (How h : hows()) if (answers.contains(idOf("answer", h) + ' ' + changed)) return out;
            boolean newerKey = won.changed >> CLOCK > changed >> CLOCK;
            long after = (changed & ENDLESS) - (won.changed & ENDLESS);
            // one that was removed is later than all that was known of then (put)
            if (won.gone) return newerKey && (after > 0 || after == 0 && (won.changed & ENDLESS) != ENDLESS) ? hows() : out;
            boolean later = newerKey && after > 0 || after(won);    // the second only for one with an earlier key (merge)
            int had = (won.before == null ? won.now : won.before).number;
            for (How h : hows()) if (!h.isIn(won.hows()) && (h.number >= had || later && h == now)) out.add(h);
            return out;
        }

        /** This version, which has won, as one whose password is being changed: the site has the later or the earlier one, and
         * only the person can say which.  Null if there are more than two (_both in sites.py). */
        private Entry both(List<How> untold) {
            List<How> all = new ArrayList<>(hows());
            all.addAll(untold);
            if (all.size() > 2) return null;
            all.sort(Comparator.comparingInt((How h) -> h.number).thenComparingInt(h -> h.generation).thenComparing(Entry::line).reversed());
            return new Entry(id, site, login, all.get(0), all.get(1), Math.min(changed + 1, changed | ENDLESS), gone);
        }

        /** Whether a list from an earlier key may add this one.  A made-up one could use up all the numbers of its site. */
        private boolean isAddable() {
            return !gone && Math.max(now.number, before == null ? 0 : before.number) <= EARLIER_NUMBER_MAX;
        }

        /** Whether its password comes from a key or a seed that was replaced since. */
        public boolean isOld(Now n) { return n.isOld(now); }
    }

    /** A passkey (docs/PASSKEYS.md). */
    public static final class Passkey {
        public final String id, site, login;
        final String user, of;
        final int generation, seeds;
        final long changed;
        final boolean gone;
        /** Whether the device made it, or the phone from the everyday key. */
        public final boolean device;

        private Passkey(String id, String site, String user, String login, How how, long changed, boolean gone) {
            this.id = id;
            this.site = site;
            this.user = user;
            this.login = login;
            this.generation = how.generation;
            this.seeds = how.seeds;
            this.of = how.of;
            this.device = how.device;
            this.changed = changed;
            this.gone = gone;
        }

        /** What it was made with, as for a password. */
        How how() { return new How(device, Style.LONG, generation, 0, seeds, of); }

        /** Whether that seed or key was replaced since. */
        public boolean isOld(Now n) { return n.isOld(how()); }

        Passkey(Object o) throws Json.Bad {
            device = !(o instanceof Map && ((Map<?, ?>) o).containsKey("kind"));
            Map<?, ?> d = device ? map(o, "id", "site", "user", "login", "generation", "seeds", "of", "changed", "gone")
                : map(o, "id", "site", "user", "login", "generation", "seeds", "of", "changed", "gone", "kind");
            if (!device && !"everyday".equals(d.get("kind"))) throw new Json.Bad("passkey");
            id = text(d.get("id"));
            site = text(d.get("site"));
            user = text(d.get("user"));
            login = text(d.get("login"));
            generation = (int) number(d.get("generation"), GENERATION_MAX);
            seeds = (int) number(d.get("seeds"), Passwords.SEEDS_MAX);
            of = mark(d.get("of"));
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
            d.put("of", of);
            d.put("changed", changed);
            d.put("gone", gone);
            if (!device) d.put("kind", "everyday");
            return d;
        }

        private boolean after(Passkey e) {      // _passkey_rank in sites.py
            if (changed != e.changed) return changed > e.changed;
            if (gone != e.gone) return e.gone;
            return new BigInteger(1, rank()).compareTo(new BigInteger(1, e.rank())) > 0;
        }

        private byte[] rank() {
            return Bytes.sha256((site + '\n' + user + '\n' + login + '\n' + generation + '|' + seeds + '|' + of
                + (device ? "" : "|everyday")).getBytes(StandardCharsets.UTF_8));
        }
    }

    private final Map<String, Entry> entries = new LinkedHashMap<>();
    private final TreeMap<String, Passkey> passkeys = new TreeMap<>();
    int generation;     // the number of the everyday key that whoever changes it now has

    Sites copy() {
        Sites out = new Sites();
        out.entries.putAll(entries);
        out.passkeys.putAll(passkeys);
        out.generation = generation;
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
        e = new Entry(e.id, e.site, login, now, before, later(e.changed, gone), gone);
        entries.put(e.id, e);
        return e;
    }

    /** The date of a change: later than what it replaces, whatever the clock.  When something is removed the seconds are later
     * too, also with a newer key: the clock may have been ahead before, and untoldBy() would bring it back each time.  Not
     * otherwise, or a date from the end of time would outlast the key. */
    private long later(long changed, boolean gone) {
        long key = (long) generation << CLOCK, clock = Math.max(System.currentTimeMillis() / 1000, gone ? (changed & ENDLESS) + 1 : 0);
        clock = Math.min(clock, ENDLESS);
        return Math.min(Math.max(key | clock, changed + 1), Math.max(key, changed) | ENDLESS);
    }

    public List<Passkey> shownPasskeys() {
        List<Passkey> out = new ArrayList<>();
        for (Passkey e : passkeys.values()) if (!e.gone) out.add(e);
        out.sort(Comparator.comparing((Passkey e) -> e.site).thenComparing(e -> e.login).thenComparing(e -> e.id));
        return out;
    }

    public List<Passkey> passkeysAt(String site) {
        List<Passkey> out = shownPasskeys();
        out.removeIf(e -> !e.site.equals(site));
        return out;
    }

    /** One that was just made.  An earlier one of the same account and kind is of no more use in the list: a site asks for it by
     * its id if it wants it, and that is enough. */
    Passkey addPasskey(byte[] id, PasskeyRequest asked, Now now, boolean device) throws Trouble {
        String user = Bytes.hex(asked.user);
        if (shownPasskeys().size() >= PASSKEYS_MAX || passkeys.size() >= 2 * PASSKEYS_MAX) throw new Trouble(What.LIST_FULL);
        for (Passkey e : passkeysAt(asked.site)) if (e.user.equals(user) && e.device == device) removePasskey(e.id);
        generation = Math.max(generation, now.generation);
        Passkey e = new Passkey(Bytes.hex(id), asked.site, user, asked.login, now.how(device, Style.LONG, 0), later(0, false), false);
        passkeys.put(e.id, e);
        return e;
    }

    public void removePasskey(String id) {
        Passkey e = passkeys.get(id);
        if (e == null || e.gone) return;
        passkeys.put(id, new Passkey(id, e.site, "", "", e.how(), later(e.changed, true), true));
    }

    /** The lowest number never used at this site, whatever it was used for.  Nobody changes a password so often that the last
     * one is reached, but somebody with the everyday key could write it into the list.  Then it is any free one of the
     * upper half: those that the list tells of no more were low. */
    private int nextNumber(String site) throws Trouble {
        int n = 0;
        List<Integer> free = new ArrayList<>();
        for (int i = 0; i < Passwords.NUMBER_MAX; i++) free.add(i);
        for (Entry e : entries.values()) {
            for (How h : new How[] {e.now, e.before}) if (e.site.equals(site) && h != null) {
                n = Math.max(n, h.number + 1);
                free.remove((Integer) h.number);
            }
        }
        if (n <= Passwords.NUMBER_MAX) return n;
        if (free.isEmpty()) throw new Trouble(What.TOO_MANY);
        List<Integer> upper = new ArrayList<>();
        for (int i : free) if (i > Passwords.NUMBER_MAX / 2) upper.add(i);
        if (!upper.isEmpty()) free = upper;
        return free.get(new SecureRandom().nextInt(free.size()));
    }

    /** The site has the password `left` and not `how`.  That is written down unless the numbers say it (untoldBy), also so that
     * the number is not given out again. */
    private void givenUp(Entry e, How how, How left) {
        if (how.number < left.number && numbers(Passwords.NUMBER_MAX).getOrDefault(e.site, -1) != Passwords.NUMBER_MAX
            || entries.size() >= SITES_MAX) return;
        Entry answer = e.answer(how);
        entries.put(answer.id, answer);
    }

    private static String newId() {
        byte[] id = new byte[8];
        new SecureRandom().nextBytes(id);
        return Bytes.hex(id);
    }

    Entry add(String site, Now now, String login, boolean device) throws Trouble {
        generation = Math.max(generation, now.generation);
        login = cleanLogin(login);
        if (login == null) throw new Trouble(What.LOGIN_LONG);
        for (Entry e : shown()) if (e.site.equals(site) && e.login.equals(login)) throw new Trouble(What.IN_LIST);
        if (entries.size() >= SITES_MAX) throw new Trouble(What.LIST_FULL);
        if (!Passwords.nameValid(site)) throw new Trouble(What.NOT_A_SITE);
        How how = now.how(device, Style.LONG, nextNumber(site));
        return put(new Entry(newId(), site, login, how, null, 0, false), login, how, null, false);
    }

    /** Give a site a new password, and keep how to make the one it has until done() or undo(). */
    Entry change(String id, Now now, boolean device, Style style) throws Trouble {
        Entry e = need(id);
        if (e.before != null) throw new Trouble(What.CHANGING);
        generation = Math.max(generation, now.generation);
        return put(e, e.login, now.how(device, style, nextNumber(e.site)), e.now, false);
    }

    public Entry done(String id) throws Trouble {
        Entry e = need(id);
        if (e.before != null) givenUp(e, e.before, e.now);
        return put(e, e.login, e.now, null, false);
    }

    public Entry undo(String id) throws Trouble {
        Entry e = need(id);
        if (e.before == null) return e;
        givenUp(e, e.now, e.before);
        return put(e, e.login, e.before, null, false);
    }

    /** How each password is made that the site could have, the likeliest first and no more than `most` (could_be in sites.py).
     * `more`: other everyday keys that this phone has. */
    List<How> couldBe(String id, Now now, List<How> more, int most) throws Trouble {
        Entry e = need(id);
        List<How> there = new ArrayList<>(), told = new ArrayList<>(), all = new ArrayList<>(e.hows()), out = new ArrayList<>(e.hows());
        for (Entry x : entries.values()) if (x.site.equals(e.site)) there.addAll(x.hows());
        for (How h : there) if (!h.of.equals(UNKNOWN)) told.add(h);
        told.sort(Comparator.comparingInt((How h) -> h.number).reversed());
        for (How h : told) if (!h.isIn(out)) out.add(h);
        all.addAll(there);
        for (boolean device : new boolean[] {false, true}) if (now.has(device)) all.add(now.how(device, Style.LONG, 0));
        all.addAll(more);
        for (Entry x : entries.values()) all.addAll(x.hows());
        Map<String, How> keys = new LinkedHashMap<>();
        for (How h : all) if (!h.of.equals(UNKNOWN)) keys.putIfAbsent(h.of, h);
        List<How> order = new ArrayList<>(keys.values());
        order.sort(Comparator.comparing(h -> h.device != e.now.device));
        List<Style> styles = new ArrayList<>(Arrays.asList(Style.values()));
        styles.sort(Comparator.comparing(s -> s != e.now.style));
        int top = 0;
        for (How h : there) top = Math.max(top, h.number);
        List<How> given = new ArrayList<>(out);
        for (How key : order) for (Style s : styles) for (int i = top; i >= 0 && out.size() < most; i--) {
            How h = key.with(s, i);
            if (!h.isIn(given)) out.add(h);
        }
        for (int i = top + 1; i <= Passwords.NUMBER_MAX && out.size() < most; i++)      // for a list that was lost and begun anew
            for (How key : order) for (Style s : styles) out.add(key.with(s, i));
        return out.size() > most ? out.subList(0, most) : out;
    }

    /** The site has this password, whatever the list said. */
    public Entry settle(String id, How how) throws Trouble {
        Entry e = need(id);
        for (How h : e.hows()) if (!h.isIn(List.of(how))) givenUp(e, h, how);
        e = put(e, e.login, how, null, false);
        tidy();
        return e;
    }

    /** What was put beside an entry for safety is of no more use while the entry itself has it.  It is not marked as removed: on
     * another computer the entry may have another password, and there it still is.  The ids of what went. */
    private List<String> tidy() {
        List<String> out = new ArrayList<>();
        for (Entry e : shown()) for (How h : e.hows()) {
            Entry b = entries.get(e.idOf("beside", h));
            if (b == null || b.gone) continue;
            entries.remove(b.id);
            out.add(b.id);
        }
        return out;
    }

    /** It stays as a number that is never given out again. */
    public void remove(String id) throws Trouble {
        Entry e = need(id);
        put(e, "", e.now, null, true);
        for (Entry o : shown())     // one that stood beside it stands alone now
            if (!o.login.equals(e.login) && o.signsIn(Arrays.asList(e)).equals(e.login)) put(o, e.login, o.now, o.before, false);
    }

    /** Take what the other list has that this one has not, or has older.  How many sites that adds or changes.
     * `earlier`: it was sealed with an earlier everyday key.  That one was replaced perhaps because somebody else has
     * it, so such a list may add sites, and changes nothing about one that is here already.  If it says that one got
     * another password, that may be so, and it is added beside the one here.  So is one that was set on a computer
     * before it had the newer key, or it would be lost.  Of two that were set with the same key both are kept in the one
     * entry, until the person says which one the site has. */
    int merge(Sites other, boolean earlier) {
        int n = 0;
        // of a site that is neither here nor added, an earlier key tells nothing: it could fill the list unseen
        Set<String> sites = new HashSet<>();
        for (Entry e : entries.values()) sites.add(e.site);
        for (Entry e : other.entries.values()) if (e.isAddable()) sites.add(e.site);
        Map<String, Integer> used = numbers(Passwords.NUMBER_MAX);
        other.numbers(earlier ? EARLIER_NUMBER_MAX : Passwords.NUMBER_MAX).forEach((site, most) -> {
            if (!earlier || sites.contains(site)) used.merge(site, most, Math::max);
        });
        Map<List<Object>, String> same = new HashMap<>();
        for (Entry e : shown()) same.put(e.what(), e.id);
        List<Entry> beside = new ArrayList<>();
        Set<String> answers = new HashSet<>(), had = new HashSet<>(entries.keySet());
        for (Sites s : List.of(this, other)) for (Entry e : s.entries.values()) if (e.gone) answers.add(e.id + ' ' + e.changed);
        for (Entry e : other.entries.values()) {
            Entry mine = entries.get(e.id), both = null;
            if (mine != null && !(earlier && mine.gone)) {
                Entry won = !earlier && e.after(mine) ? e : mine, lost = won == e ? mine : e;
                List<How> untold = lost.untoldBy(won, answers);
                if (!untold.isEmpty()) {
                    if (!earlier && !won.gone && won.changed >> CLOCK == lost.changed >> CLOCK) both = won.both(untold);
                    Entry second = (untold.contains(lost.now) ? lost
                        : new Entry(lost.id, lost.site, lost.login, untold.get(0), null, lost.changed, lost.gone)).beside();
                    if (both != null) {
                        e = both;
                    } else if (earlier) {
                        e = second;
                        mine = entries.get(e.id);
                    } else {
                        beside.add(second);
                    }
                }
            }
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
            // at the end of time no date is later
            if (mine == null ? entries.size() >= SITES_MAX
                : !e.after(mine) && (both == null || e.json().equals(mine.json()))) continue;
            entries.put(e.id, e);
            if (!e.gone || mine != null && !mine.gone) n++;
        }
        for (Entry e : beside) if (entries.size() < SITES_MAX && entries.putIfAbsent(e.id, e) == null) n++;
        for (String id : tidy()) if (!had.contains(id)) n--;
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

    /** merge() with the list on the device.  Whoever has an earlier key could fill this one until the device can carry it
     * no more, so past half of that nothing sealed with one is taken (take() in sites.py). */
    int take(Sites carried, boolean earlier) {
        Sites had = copy();
        int n = merge(carried, earlier);
        if (!earlier || packed(text()).length <= Device.LIST_MAX / 2) return n;
        entries.clear();
        entries.putAll(had.entries);
        passkeys.clear();
        passkeys.putAll(had.passkeys);
        return 0;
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
        return new Entry(Bytes.hex(hash).substring(0, 16), site, "", new How(false, Style.LONG, 0, number, 1, UNKNOWN), null, 1, true);
    }

    /** What the everyday passwords and passkeys in the list are made with. */
    Set<How> everyday() {
        Set<How> out = new HashSet<>();
        for (Entry e : shown()) for (How h : new How[] {e.now, e.before}) if (h != null && !h.device) out.add(h);
        for (Passkey e : shownPasskeys()) if (!e.device) out.add(e.how());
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
        out.generation = generation;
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
            if (d.containsKey("passkeys")) {
                if (!(d.get("passkeys") instanceof List)) throw new Json.Bad("passkeys");
                List<?> keys = (List<?>) d.get("passkeys");
                for (Object o : keys) {
                    Passkey e = new Passkey(o);
                    out.passkeys.put(e.id, e);
                    latest = Math.max(latest, Math.max(e.generation, (int) (e.changed >> CLOCK)));
                }
                if (keys.size() > 2 * PASSKEYS_MAX || out.passkeys.size() != keys.size()) throw new Json.Bad("passkeys");
            }
            for (Entry e : out.entries.values()) latest = Math.max(Math.max(latest, (int) (e.changed >> CLOCK)),
                Math.max(e.now.generation, e.before == null ? 0 : e.before.generation));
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
        byte[] nonce = new byte[12], text = text(), packed = packed(text);
        new SecureRandom().nextBytes(nonce);
        byte[] plain = Arrays.copyOf(packed, (packed.length + 511) / 512 * 512), key = Passwords.listKey(branches);
        byte[] head = ByteBuffer.allocate(8).put(CARRIED).putInt(generation).array();
        byte[] out = Bytes.join(head, nonce, Aead.seal(key, nonce, carriedAad(generation), plain));
        Bytes.wipe(key, text, packed, plain);
        return out;
    }

    private static byte[] packed(byte[] text) {
        byte[] room = new byte[text.length + text.length / 1000 + 1024];      // never less than deflate can need
        Deflater z = new Deflater(9);
        z.setInput(text);
        z.finish();
        int n = z.deflate(room);
        byte[] out = Arrays.copyOf(room, n);
        z.end();
        Bytes.wipe(room);
        return out;
    }

    /** Of the everyday key it is sealed with; -1 if it is no such list. */
    static int carriedGeneration(byte[] raw) {
        if (raw.length < 36 || raw.length > CARRIED_MAX || !Arrays.equals(Arrays.copyOf(raw, 4), CARRIED))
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

    /** Control and format characters, surrogates, and those for private use, written out as in sites.py: Python and Java learn
     * of new ones at different times, and then one could not read the other's list. */
    private static final int[] HIDDEN = {0, 0x1f, 0x7f, 0x9f, 0xad, 0xad, 0x600, 0x605, 0x61c, 0x61c, 0x6dd, 0x6dd, 0x70f, 0x70f,
        0x890, 0x891, 0x8e2, 0x8e2, 0x180e, 0x180e, 0x200b, 0x200f, 0x202a, 0x202e, 0x2060, 0x206f, 0xd800, 0xf8ff, 0xfeff, 0xfeff,
        0xfff9, 0xfffb, 0x110bd, 0x110bd, 0x110cd, 0x110cd, 0x13430, 0x1345f, 0x1bca0, 0x1bca3, 0x1d173, 0x1d17a, 0xe0000, 0x10ffff};

    private static boolean prints(int c) {
        for (int i = 0; i < HIDDEN.length; i += 2) if (c >= HIDDEN[i] && c <= HIDDEN[i + 1]) return false;
        return true;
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

    private static long when(Object o) throws Json.Bad { return number(o, (long) GENERATION_MAX << CLOCK | ENDLESS); }

    static long number(Object o, long top) throws Json.Bad {
        if (!(o instanceof Long) || (Long) o < 0 || (Long) o > top) throw new Json.Bad("number");
        return (Long) o;
    }

    static String text(Object o) throws Json.Bad {
        if (!(o instanceof String)) throw new Json.Bad("text");
        return (String) o;
    }

    private static String mark(Object o) throws Json.Bad {
        if (!text(o).matches("[0-9a-f]{" + 2 * Passwords.ID + "}")) throw new Json.Bad("mark");
        return (String) o;
    }

    private static boolean bool(Object o) throws Json.Bad {
        if (!(o instanceof Boolean)) throw new Json.Bad("yes or no");
        return (Boolean) o;
    }
}
