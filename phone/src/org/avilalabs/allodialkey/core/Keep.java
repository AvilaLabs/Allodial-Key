package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.avilalabs.allodialkey.core.Trouble.What;

/** What this phone keeps: the unlock secret, the everyday keys and the list of sites, and what is done with them. */
public final class Keep {
    private static final int STEP = 64;     // no everyday key is further ahead of the one before (protocol.py)

    private enum Seeds { SAME, NEW, MORE, OTHER }     // MORE: the same, and others after them

    private byte[] id = {}, secret = {};        // empty without a device
    private int wanted, generation = -1;        // the everyday key to ask for at first, and the one in use
    // earlier ones too, while a password needs them.  Two of one number are possible: computers give the numbers out, and
    // may not have heard of each other.  The one in use is the first of its number
    private final Map<Integer, List<List<Branch>>> keys = new TreeMap<>();
    private List<byte[]> seeds = new ArrayList<>();         // the marks of the device's seeds when the key came
    private byte[] origins = {};        // and where each comes from, as far as it is known
    private final List<Errand.Key> given = new ArrayList<>();       // to Allodial Drive.  They outlast the keys they are made from
    private Object givenBefore;     // those of the kind before, which nobody gets any more.  They stay as they are
    private Sites.Now now;
    private final Map<String, String> apps = new TreeMap<>();       // an app and its certificate: the site it is of
    private Sites sites;
    private byte[] file, text;      // the list as it was last sealed, and what was in it
    private String fileKey = "";    // which key it was sealed with
    private Sites good;             // a copy of the list as it was then
    private Synced synced = Synced.NEVER;
    private boolean unkept;

    private Keep() { }

    public static Keep of(Pairing p) {
        Keep k = new Keep();
        k.take(p);
        return k;
    }

    /** For somebody without a device, from the words of the seed. */
    public static Keep of(Seed s, int g) throws Trouble {
        Keep k = new Keep();
        k.take(new Given(g, s.everyday(g), s.marks()), s);
        k.wanted = g;
        return k;
    }

    /** The same from the code of a computer that keeps the seed itself. */
    public static Keep of(Brought.Inside c) throws Trouble {
        Keep k = new Keep();
        k.bring(c);
        return k;
    }

    /** Take in such a code, on a phone that may have a key already.  How many sites its list added or changed. */
    public int bring(Brought.Inside c) throws Trouble {
        if (hasKey()) {
            if (c.seeds.size() != seeds.size()) throw new Trouble(What.OTHER_CODE);
            for (int i = 0; i < seeds.size(); i++)
                if (!Arrays.equals(seeds.get(i), c.seeds.get(i))) throw new Trouble(What.OTHER_CODE);
            if (c.generation < generation) throw new Trouble(What.OLD_CODE);
            if (c.generation > generation + STEP) throw new Trouble(What.TOO_FAR);
        }
        Sites theirs = c.list.length == 0 ? null : Sites.carried(c.list, c.keys.get(0));
        for (int i = c.keys.size() - 1; i >= 0; i--) {      // the one in use last, so that it comes first of its number
            List<List<Branch>> some = keys.computeIfAbsent(c.numbers.get(i), g -> new ArrayList<>());
            String id = Passwords.keyId(c.keys.get(i));
            some.removeIf(key -> Passwords.keyId(key).equals(id));
            some.add(0, c.keys.get(i));
        }
        seeds = new ArrayList<>(c.seeds);
        origins = new byte[seeds.size()];
        generation = wanted = c.generation;
        now = null;
        unkept = true;
        startEmpty();
        return theirs == null ? 0 : sites.merge(theirs, false);
    }

    /** Whether this phone has the secret that unlocks a device. */
    public boolean hasDevice() { return id.length > 0; }

    /** Connect again, as after the device was set up anew. */
    public void pair(Pairing p) throws Trouble {
        if (hasKey() && p.generation > generation + STEP) throw new Trouble(What.TOO_FAR);
        take(p);
    }

    private void take(Pairing p) {
        id = p.id;
        secret = p.secret;
        wanted = p.generation;
    }

    public boolean hasKey() { return generation >= 0; }

    public int generation() { return generation; }

    private List<List<Branch>> keys(int g) { return keys.getOrDefault(g, List.of()); }

    /** The everyday key in use. */
    private List<Branch> key() { return keys.get(generation).get(0); }

    /** What a password made now is made with. */
    public Sites.Now now() {
        if (now == null) now = new Sites.Now(generation, key(), seeds);
        return now;
    }

    /** Whether the key is still missing that a password, or this saved copy, was said to need. */
    public boolean lacks(Trouble.NeedsKey need, byte[] copy) {
        return need.how != null ? keyOf(need.how) == null : !opens(copy);
    }

    /** The everyday key the computer told of, if this phone has none so new.  -1 if it has. */
    public int missing() { return wanted > generation ? wanted : -1; }

    public Sites sites() {
        if (sites != null) sites.generation = Math.max(sites.generation, generation);
        return sites;
    }

    public Map<String, String> apps() { return apps; }

    public void wipe() {
        Bytes.wipe(id, secret);
        for (List<List<Branch>> g : keys.values()) for (List<Branch> b : g) for (Branch x : b) x.wipe();
        Bytes.wipe(text);
        for (Errand.Key k : given) Bytes.wipe(k.key);
        keys.clear();
        given.clear();
        sites = good = null;
    }

    // -- the secrets as bytes

    public byte[] secrets() {
        if (sites != null) prune();
        Map<String, Object> d = new LinkedHashMap<>();
        List<Object> all = new ArrayList<>();
        keys.forEach((g, some) -> {
            for (List<Branch> key : some) {
                List<Object> one = new ArrayList<>();
                one.add(g);
                for (Branch b : key) one.add(Arrays.asList(b.chain, b.key));
                all.add(one);
            }
        });
        d.put("version", 1);
        d.put("id", id);
        d.put("secret", secret);
        d.put("wanted", wanted);
        d.put("generation", generation);
        d.put("keys", all);
        d.put("seeds", seeds);
        d.put("origins", origins);
        d.put("apps", apps);
        List<Object> out = new ArrayList<>();
        for (Errand.Key k : given) out.add(Arrays.asList(k.generation, k.key));
        d.put("issued", out);
        if (givenBefore != null) d.put("given", givenBefore);
        return Cbor.encode(d);
    }

    /** What secrets() gave: it was sealed, so this checks no more than its version. */
    public static Keep read(byte[] raw) throws Trouble {
        try {
            Map<?, ?> d = (Map<?, ?>) Cbor.decode(raw);
            if (!Long.valueOf(1).equals(d.get("version"))) throw new Trouble(What.NEWER_LIST);
            Keep k = new Keep();
            k.id = (byte[]) d.get("id");
            k.secret = (byte[]) d.get("secret");
            k.wanted = ((Long) d.get("wanted")).intValue();
            k.generation = ((Long) d.get("generation")).intValue();
            for (Object o : (List<?>) d.get("keys")) {
                List<?> one = (List<?>) o;
                List<Branch> branches = new ArrayList<>();
                for (Object b : one.subList(1, one.size())) {
                    branches.add(new Branch((byte[]) ((List<?>) b).get(0), (byte[]) ((List<?>) b).get(1)));
                }
                k.keys.computeIfAbsent(((Long) one.get(0)).intValue(), g -> new ArrayList<>()).add(branches);
            }
            for (Object m : (List<?>) d.get("seeds")) k.seeds.add((byte[]) m);
            if (d.containsKey("origins")) k.origins = (byte[]) d.get("origins");
            for (Map.Entry<?, ?> e : ((Map<?, ?>) d.get("apps")).entrySet())
                k.apps.put((String) e.getKey(), (String) e.getValue());
            k.givenBefore = d.get("given");
            if (d.containsKey("issued")) for (Object g : (List<?>) d.get("issued"))
                k.given.add(new Errand.Key(((Long) ((List<?>) g).get(0)).intValue(), (byte[]) ((List<?>) g).get(1)));
            return k;
        } catch (Cbor.Bad | ClassCastException | NullPointerException | IndexOutOfBoundsException e) {
            throw new Trouble(What.INSIDE, "secrets");
        }
    }

    // -- the list

    /** The everyday key that made a password, or null if it is not here. */
    private List<Branch> keyOf(Sites.How how) {
        for (List<Branch> key : keys(how.generation)) if (made(key, how)) return key.subList(0, how.seeds);
        return null;
    }

    private static boolean made(List<Branch> key, Sites.How how) {
        return key.size() >= how.seeds && Passwords.keyId(key.subList(0, how.seeds)).equals(how.of);
    }

    private static boolean made(Sites.How how, List<byte[]> seeds) {
        return seeds.size() >= how.seeds && Passwords.seedsId(seeds.subList(0, how.seeds)).equals(how.of);
    }

    /** Forget the earlier keys that no password needs. */
    private void prune() {
        Set<Sites.How> needed = sites.everyday();
        keys.forEach((g, some) -> some.removeIf(key -> !(g == generation && key == some.get(0))
            && needed.stream().noneMatch(how -> how.generation == g && made(key, how))));
        keys.values().removeIf(List::isEmpty);
    }

    public Sites.Entry add(String site, String login, boolean device) throws Trouble {
        return sites.add(site, now(), login, device);
    }

    public Sites.Entry change(String id, boolean device, Passwords.Style style) throws Trouble {
        return sites.change(id, now(), device, style);
    }

    /** Open this phone's own list. */
    public void load(byte[] raw) throws Trouble {
        Sites.Head h = Sites.Head.read(raw);
        sites = opened(keys(h.generation), key -> Sites.open(h, key));
        good = sites.copy();
        file = raw;
        text = sites.text();
        fileKey = isOfNow(raw) ? Passwords.keyId(key()) : "";
    }

    /** To the list as it is kept, or null if none is. */
    public void goBack(byte[] raw) throws Trouble {
        if (raw != null) {
            load(raw);
            return;
        }
        sites = new Sites();
        good = null;
        file = text = null;
        fileKey = "";
    }

    /** Whether a key this phone has opens this list. */
    public boolean opens(byte[] raw) {
        try {
            Sites.Head h = Sites.Head.read(raw);
            return fits(keys(h.generation), key -> Sites.open(h, key));
        } catch (Trouble e) {
            return false;
        }
    }

    /** Whether the one in use does. */
    public boolean isOfNow(byte[] raw) {
        try {
            Sites.Head h = Sites.Head.read(raw);
            return h.generation == generation && fits(List.of(key()), key -> Sites.open(h, key));
        } catch (Trouble e) {
            return false;
        }
    }

    /** Whatever is in it: the key was right. */
    private static boolean fits(List<List<Branch>> some, Opener list) {
        try {
            opened(some, list);
        } catch (Trouble t) {
            return t.what != What.SEALED_OTHERWISE;
        }
        return true;
    }

    public void startEmpty() { if (sites == null) sites = new Sites(); }

    /** Take in a saved copy.  How many sites it added or changed. */
    public int merge(byte[] raw) throws Trouble {
        Sites.Head h = Sites.Head.read(raw);
        if (h.generation > generation + STEP) throw new Trouble(What.LIST_DAMAGED);
        if (!opens(raw)) throw new Trouble.NeedsKey(h.generation, null);
        Sites other = opened(keys(h.generation), key -> Sites.open(h, key));
        startEmpty();
        return sites.merge(other, h.generation < generation);
    }

    /** The list as a file: the one there is, if nothing in it changed since.  A new one is read back first.  If that
     * cannot be done, the list is again as it was. */
    public byte[] sealedList() throws Trouble {
        byte[] now = sites.text();
        List<Branch> key = key();
        String id = Passwords.keyId(key);
        if (file != null && fileKey.equals(id) && Arrays.equals(now, text)) return file;
        try {
            byte[] raw = sites.seal(key, generation);
            if (raw.length > Sites.SIZE_MAX) throw new Trouble(What.LIST_FULL);
            check(now, () -> Sites.open(Sites.Head.read(raw), key));
            file = raw;
        } catch (Trouble t) {
            sites = good == null ? new Sites() : good.copy();
            throw t;
        }
        good = sites.copy();
        text = now;
        fileKey = id;
        return file;
    }

    private interface Reader { Sites read() throws Trouble; }

    private interface Opener { Sites open(List<Branch> key) throws Trouble; }

    /** The device gives an everyday key made from all the seeds it has now, and a list from before some were added was
     * sealed with the one from the first of them (fitted() in sites.py). */
    private static Sites opened(List<List<Branch>> some, Opener list) throws Trouble {
        for (List<Branch> key : some) {
            for (int n = key.size(); n > 0; n--) {
                try {
                    return list.open(key.subList(0, n));
                } catch (Trouble t) {
                    if (t.what != What.SEALED_OTHERWISE) throw t;
                }
            }
        }
        throw new Trouble(What.SEALED_OTHERWISE);
    }

    private static void check(byte[] text, Reader sealed) throws Trouble {
        try {
            if (Arrays.equals(sealed.read().text(), text)) return;
        } catch (Trouble t) {       // of any kind
        }
        throw new Trouble(What.UNREADABLE);
    }

    /** An everyday password.  NeedsKey if it takes a key that only the device can give. */
    public String password(Sites.Entry e, boolean before) throws Trouble { return password(e.site, before ? e.before : e.now); }

    public String password(String site, Sites.How how) throws Trouble {
        if (how.device) throw new IllegalArgumentException("device only");
        List<Branch> from = keyOf(how);
        if (from == null) throw new Trouble.NeedsKey(how.generation, how);
        byte[] key = Passwords.everydayKey(from, site, how.number);
        try {
            return Passwords.write(key, how.style);
        } finally {
            Bytes.wipe(key);
        }
    }

    /** How the other passwords are made that the site could have, the likeliest first: not the one or two that the list says. */
    public List<Sites.How> couldBe(String id, int most) throws Trouble {
        List<Sites.How> more = new ArrayList<>();
        keys.forEach((g, some) -> {
            for (List<Branch> key : some) more.add(0, new Sites.Now(g, key, List.of()).how(false, Passwords.Style.LONG, 0));
        });
        Sites.Entry e = sites().get(id);
        if (e == null) throw new Trouble(What.GONE);
        int known = e.hows().size();
        List<Sites.How> all = sites.couldBe(id, now(), more, known + most);
        return new ArrayList<>(all.subList(known, all.size()));
    }

    /** The address that takes the answer back to the site. */
    public String signIn(SignIn asked) throws Trouble { return asked.answer(key()); }

    /** The same for a new account, which the owner approves on the device. */
    public String signUp(Device d, SignIn asked) throws IOException, Trouble, Device.Refusal {
        if (compare(d.marks()) != Seeds.SAME) throw new Trouble(What.SEED_REPLACED);
        return asked.answer(d.owner(), key(), generation);
    }

    /** And with the words of the seed. */
    public String signUp(Seed s, SignIn asked) throws Trouble {
        if (seeds.size() != 1) throw new Trouble(What.SEVERAL_SEEDS);
        String[] out = {null};
        ofWords(() -> {
            if (compare(s.marks()) != Seeds.SAME) throw new Trouble(What.SEED_REPLACED);
            out[0] = asked.answer(s.owner(), key(), generation);
        });
        return out[0];
    }

    /** Whether the words of a seed are enough to do that here. */
    public boolean hasOneSeed() { return seeds.size() == 1; }

    // -- the key that Allodial Drive encrypts with (docs/PROTOCOL.md sections 12 and 14)

    private List<Errand.Key> made(int g) {
        List<Errand.Key> out = new ArrayList<>();
        for (List<Branch> key : keys(g)) out.addAll(Errand.keys(g, key));
        return out;
    }

    /** The earlier ones it asks for that nothing new is here of.  If it asks although it has all that are here, it means
     * another one with the same number, from another computer. */
    private List<Integer> lacking(Errand e) {
        List<Integer> out = new ArrayList<>();
        for (int g : e.earlier) if (g < generation && made(g).stream().allMatch(k -> k.isIn(given))) out.add(g);
        return out;
    }

    public boolean lacks(Errand e) { return !lacking(e).isEmpty(); }

    private void give(List<Errand.Key> some) {
        for (Errand.Key k : some) {
            if (k.isIn(given)) continue;
            given.add(k);
            unkept = true;
        }
    }

    /** Get the earlier ones, from the device or the words of the seed.  Only what Drive gets is kept of them. */
    void fetchGiven(Giver d, Errand e) throws IOException, Trouble, Device.Refusal {
        for (int g : lacking(e)) {
            Seeds seen = compare(d.marks());
            if (seen != Seeds.SAME && seen != Seeds.MORE) throw new Trouble(What.SEED_REPLACED);
            List<Branch> key = d.everyday(g);
            synchronized (this) {
                if (d.isStopped()) throw new Trouble(What.CANCELLED);
                give(Errand.keys(g, key));
            }
            for (Branch b : key) b.wipe();
        }
    }

    public void fetchGiven(Device d, Errand e, boolean asked) throws IOException, Trouble, Device.Refusal { fetchGiven(d, e); }

    public void fetchGiven(Seed s, Errand e) throws Trouble { ofWords(() -> fetchGiven((Giver) s, e)); }

    /** What Drive gets: the key to encrypt with first, and then every other one that it asked for or got before.  If there is
     * a new one among them, this has to be kept before the answer goes out. */
    public byte[] answer(Errand e) throws Trouble {
        for (int g : e.earlier) if (g > generation) throw new Trouble(What.NOT_FOR_THIS);
        List<Errand.Key> first = made(generation), all = new ArrayList<>(first);
        for (int g : e.earlier) for (Errand.Key k : made(g)) if (!k.isIn(all)) all.add(k);
        give(all);
        List<Errand.Key> rest = new ArrayList<>(given);
        rest.removeIf(k -> k.isIn(first.subList(0, 1)));
        rest.sort((a, b) -> b.generation - a.generation);
        rest.add(0, first.get(0));
        byte[] from = origins.clone();
        if (!hasDevice()) Arrays.fill(from = new byte[seeds.size()], Errand.ON_A_COMPUTER);
        return e.seal(Errand.from(from, seeds), rest);
    }

    // -- the device

    public void unlock(Device d, Runnable unlocking) throws IOException, Trouble, Device.Refusal {
        if (!hasDevice()) throw new Trouble(What.NO_DEVICE);
        d.open(id, secret, unlocking);
    }

    /** What the device says now of the first `n` seeds.  That one was typed into this phone the phone knows better. */
    private byte[] learned(Device.Marks m, int n) {
        byte[] out = Arrays.copyOf(m.origins, n);
        for (int i = 0; i < Math.min(n, Math.min(seeds.size(), origins.length)); i++)
            if (origins[i] == Errand.ON_A_COMPUTER && Arrays.equals(seeds.get(i), m.now.get(i))) out[i] = Errand.ON_A_COMPUTER;
        return out;
    }

    private synchronized Seeds compare(Device.Marks m) {
        Seeds out = compared(m);
        if (out == Seeds.SAME || out == Seeds.MORE) origins = learned(m, seeds.size());
        return out;
    }

    private Seeds compared(Device.Marks m) {
        if (seeds.isEmpty()) return Seeds.SAME;
        if (seeds.size() > m.now.size()) return Seeds.OTHER;
        Seeds out = Seeds.SAME;
        for (int i = 0; i < seeds.size(); i++) {
            if (Arrays.equals(seeds.get(i), m.now.get(i))) continue;
            if (!Arrays.equals(seeds.get(i), m.old.get(i + 1L))) return Seeds.OTHER;
            out = Seeds.NEW;
        }
        if (seeds.size() < m.now.size()) return out == Seeds.SAME ? Seeds.MORE : Seeds.OTHER;
        return out;
    }

    /** An everyday key that the device gave, and that is not used yet. */
    private static final class Given {
        final int generation;
        List<Branch> key;
        final Device.Marks marks;

        Given(int generation, List<Branch> key, Device.Marks marks) {
            this.generation = generation;
            this.key = key;
            this.marks = marks;
        }

        /** Whether it opens this list.  One with something in it that this app does not know counts too: the key was
         * right.  The device gives a key made from all the seeds it has now, and a list from before some were added was
         * sealed with the one from the first of them, which is then what is left here. */
        boolean opens(Opener list) {
            for (int n = key.size(); n > 0; n--) {
                try {
                    list.open(key.subList(0, n));
                } catch (Trouble t) {
                    if (t.what != What.NEWER_LIST) continue;
                }
                only(n);
                return true;
            }
            return false;
        }

        void only(int n) {
            for (Branch b : key.subList(Math.min(n, key.size()), key.size())) b.wipe();
            key = new ArrayList<>(key.subList(0, Math.min(n, key.size())));
        }
    }

    /** The key that a list needs, which none here opens.  `otherSeed`: the person knows that the device has other seeds
     * than before.  `asking` hears when the person has to approve it. */
    private Given ask(Giver d, int g, boolean otherSeed, Runnable asking) throws IOException, Trouble, Device.Refusal {
        Device.Marks marks = d.marks();
        Seeds seen = compare(marks);
        if (g < generation && seen != Seeds.SAME && seen != Seeds.MORE) throw new Trouble(What.SEED_REPLACED);
        if (g == generation && seen == Seeds.SAME) throw new Trouble(What.SEALED_OTHERWISE);    // it would be the one here
        if (g >= generation && seen == Seeds.OTHER && !otherSeed) throw new Trouble(What.OTHER_SEED);
        asking.run();
        return new Given(g, d.everyday(g), marks);
    }

    /** From another thread: take nothing more from this device, whatever it still says. */
    public synchronized void stop(Device d) { d.stop(); }

    /** Keep it, and use it from now on, unless it is an earlier one.  One with the number of the key in use is of seeds
     * that the device got since. */
    private synchronized void take(Given k, Giver d) throws Trouble {
        boolean use = k.generation >= generation;
        put(k, d, use);
        if (!use) return;
        generation = k.generation;
        int n = Math.min(k.key.size(), k.marks.now.size());
        origins = learned(k.marks, n);
        seeds = new ArrayList<>(k.marks.now.subList(0, n));
        now = null;
    }

    private synchronized void put(Given k, Giver d, boolean first) throws Trouble {
        if (d.isStopped()) throw new Trouble(What.CANCELLED);
        List<List<Branch>> some = keys.computeIfAbsent(k.generation, g -> new ArrayList<>());
        some.add(first ? 0 : some.size(), k.key);
        unkept = true;
    }

    /** Get the one that a password, or this saved copy, was said to need. */
    public void fetchKey(Device d, Trouble.NeedsKey need, byte[] copy, boolean otherSeed) throws IOException, Trouble,
        Device.Refusal {
        if (need.how != null) fetchKey(d, need.how);
        else fetchKey(d, copy, otherSeed);
    }

    /** The same from the words of the seed. */
    public void fetchKey(Seed s, Trouble.NeedsKey need, byte[] copy) throws Trouble {
        ofWords(() -> {
            if (need.how != null) fetchKey(s, need.how);
            else fetchKey(s, copy, false);
        });
    }

    private interface Words { void use() throws IOException, Trouble, Device.Refusal; }

    private static void ofWords(Words w) throws Trouble {
        try {
            w.use();
        } catch (Trouble t) {
            throw t.what == What.SEED_REPLACED || t.what == What.OTHER_SEED ? new Trouble(What.WORDS_OTHER) : t;
        } catch (IOException | Device.Refusal e) {
            throw new IllegalStateException(e);     // of a device
        }
    }

    /** Get the everyday key from the device that made this password. */
    void fetchKey(Giver d, Sites.How how) throws IOException, Trouble, Device.Refusal {
        if (keyOf(how) != null) throw new Trouble(What.HAVE_KEY);
        Device.Marks marks = d.marks();
        Seeds seen = compare(marks);
        if (seen != Seeds.SAME && seen != Seeds.MORE) throw new Trouble(What.SEED_REPLACED);
        if (seen == Seeds.SAME && how.generation == generation) throw new Trouble(What.KEY_GONE);   // it gives the one here
        Given k = new Given(how.generation, d.everyday(how.generation), marks);
        boolean fits = made(k.key, how);
        k.only(fits ? how.seeds : 0);
        if (!fits) throw new Trouble(What.KEY_GONE);
        put(k, d, false);
    }

    /** Get the one that a saved copy needs, which it has to open: anybody can write a number on a file, and the numbers do
     * not go back. */
    void fetchKey(Giver d, byte[] copy, boolean otherSeed) throws IOException, Trouble, Device.Refusal {
        Sites.Head h = Sites.Head.read(copy);
        if (h.generation > generation + STEP) throw new Trouble(What.LIST_DAMAGED);
        if (opens(copy)) throw new Trouble(What.HAVE_KEY);
        Given k = ask(d, h.generation, otherSeed, () -> { });
        if (!k.opens(key -> Sites.open(h, key))) {
            k.only(0);
            throw new Trouble(What.SEALED_OTHERWISE);
        }
        take(k, d);
    }

    /** Get the one that the computer told of when it connected this phone.  The first one is that of the device's list
     * instead, if that is newer: the computer may have been left behind.  If the device's key does not open its list, a
     * passphrase may have been mistyped just now, and the person has to say `over` to go on without that list. */
    public void fetchPaired(Device d, boolean otherSeed, boolean over) throws IOException, Trouble, Device.Refusal {
        if (!hasKey() && !over) {
            byte[] raw = {};
            try {
                raw = d.getList(null).raw;
            } catch (Trouble t) {
                if (t.what != What.OLD_SOFTWARE) throw t;
            }
            byte[] there = raw;
            int g = Sites.carriedGeneration(raw);
            if (g < 0 && raw.length > 0) throw new Trouble(What.OTHER_LIST);
            if (g >= wanted || g >= 0 && wanted > STEP) {
                Given k = ask(d, g, otherSeed, () -> { });
                if (!k.opens(key -> Sites.carried(there, key))) {
                    k.only(0);
                    throw new Trouble(What.OTHER_LIST);
                }
                take(k, d);
            }
        }
        // from here on the code is believed, but nobody can use up all the numbers with one
        if (wanted > Math.max(generation, 0) + STEP) {
            if (!hasKey()) throw new Trouble(What.TOO_FAR);
            wanted = generation;
        }
        if (missing() >= 0) take(ask(d, wanted, otherSeed, () -> { }), d);
    }

    /** Whether a key came that is not in what was last kept. */
    public boolean unkept() { return unkept; }

    public void kept() { unkept = false; }

    /** What synced() gave, from its file. */
    public void synced(byte[] raw) { synced = Synced.read(raw); }

    public Synced synced() { return synced; }

    /** How this list and the device's stand, as far as this phone knows. */
    public Synced.State state() {
        try {
            return synced.state == Synced.State.SAME && !synced.isOf(sealedList()) ? Synced.State.CHANGED
                : synced.state;
        } catch (Trouble t) {
            return Synced.State.CHANGED;
        }
    }

    /** Make this list and the one the device carries the same.  How many sites here that adds or changes.  `asking`
     * hears when the person has to approve an everyday key that the device's list is sealed with.  One that does not open
     * stays where it is, until the person says with `over` that this phone's should take its place. */
    public int sync(Device d, boolean otherSeed, boolean over, Runnable asking) throws IOException, Trouble, Device.Refusal {
        try {
            int[] n = {0};
            for (int tries = 0; !trySync(d, otherSeed, over, asking, n); tries++)
                if (tries == 1) throw new Trouble(What.BAD_ANSWER);
            return n[0];
        } catch (Trouble t) {
            if (t.what == What.OLD_SOFTWARE) synced = synced.but(Synced.State.OLD_SOFTWARE);
            if (t.what == What.NEWER_APP) synced = synced.but(Synced.State.NEWER_APP);
            if (t.what == What.TOO_LONG) synced = synced.but(Synced.State.TOO_LONG);
            if (t.what == What.OTHER_LIST) synced = synced.but(Synced.State.CHANGED);
            throw t;
        }
    }

    /** False if the device got another list meanwhile. */
    private boolean trySync(Device d, boolean otherSeed, boolean over, Runnable asking, int[] n) throws IOException,
        Trouble, Device.Refusal {
        startEmpty();
        Device.Carried there = d.getList(synced.isOf(sealedList()) ? synced.device : null);
        byte[] hash = there.hash;
        if (there.raw != null) {
            int g = over ? -1 : Sites.carriedGeneration(there.raw);
            if (g > generation + STEP) g = -1;      // no key is so far ahead: somebody wants the numbers used up
            // nothing is in it that is not here
            boolean known = over || there.raw.length == 0 || Arrays.equals(there.hash, synced.device);
            Opener list = key -> Sites.carried(there.raw, key);
            if (g >= 0 && !known && !fits(keys(g), list)) {
                try {
                    Given k = ask(d, g, otherSeed, asking);
                    // anybody the device was unlocked for can have put it there: its number counts if the key opens it
                    if (k.opens(list)) take(k, d);
                    else k.only(0);
                } catch (Trouble t) {       // of a key that nobody has any more, or of none
                    if (t.what != What.SEED_REPLACED && t.what != What.SEALED_OTHERWISE) throw t;
                }
            }
            Sites theirs = null;
            try {
                if (g >= 0) theirs = opened(keys(g), list);
            } catch (Trouble t) {
                if (t.what == What.NEWER_LIST) throw new Trouble(What.NEWER_APP);
            }
            if (theirs == null && !known) throw new Trouble(What.OTHER_LIST);
            if (theirs != null) n[0] += merge(theirs, g < generation, d);
            if (theirs == null ? !sites.isEmpty() || there.raw.length > 0
                : g != generation || !Arrays.equals(sites.text(), theirs.text())) {
                List<Branch> key = key();
                byte[] ours = sites.carry(key, generation);
                if (ours.length > Device.LIST_MAX) throw new Trouble(What.TOO_LONG);
                check(sites.text(), () -> Sites.carried(ours, key));
                hash = d.putList(ours, there.hash);
                if (hash == null) return false;
            }
        }
        synced = new Synced(Synced.State.SAME, hash, Bytes.sha256(sealedList()), System.currentTimeMillis());
        return true;
    }

    private synchronized int merge(Sites theirs, boolean earlier, Device d) throws Trouble {
        if (d.isStopped()) throw new Trouble(What.CANCELLED);
        int came = sites.take(theirs, earlier);
        sealedList();       // which has to work before the device's is replaced
        return came;
    }

    // -- passkeys (docs/PASSKEYS.md)

    /** Whether the list has one that the page's account has too, of the device or not, made with the seeds or the key of now. */
    public boolean hasPasskey(PasskeyRequest asked, boolean device) {
        for (Sites.Passkey e : sites.passkeysAt(asked.site))
            for (byte[] id : asked.ids) if (e.device == device && e.id.equals(Bytes.hex(id)) && now().has(device) && !now().isOld(e.how())) return true;
        return false;
    }

    /** The answer for the page, with the new passkey in the list, which has to be kept before the page hears of it.  Null if
     * the account has one of this device already. */
    public String makePasskey(Device d, PasskeyRequest asked) throws IOException, Trouble, Device.Refusal {
        Device.Marks marks = d.marks();
        Seeds seen = compare(marks);
        if (seen != Seeds.SAME) throw new Trouble(What.SEED_REPLACED);
        byte[][] made = d.newPasskey(asked.site, asked.ids);
        if (made[1] == null) return null;
        synchronized (this) {
            if (d.isStopped()) throw new Trouble(What.CANCELLED);
            startEmpty();
            sites.addPasskey(made[0], asked, new Sites.Now(generation, key(), marks.now), true);
        }
        return asked.made(made[0], made[1]);
    }

    /** The same without the device, from the everyday key.  Whoever has that can sign in with it, so nobody gets here except by
     * choosing it, and the phone's lock was opened for it just now. */
    public String makePasskey(PasskeyRequest asked) throws Trouble {
        if (hasPasskey(asked, false)) return null;
        byte[] b = EverydayPasskeys.secret(key(), asked.site), id, k;
        do {
            id = EverydayPasskeys.id(b, Arrays.copyOf(Branch.random(), EverydayPasskeys.SALT));
            k = EverydayPasskeys.key(b, id);
        } while (k == null);
        try {
            startEmpty();
            sites.addPasskey(id, asked, now(), false);
            return asked.made(id, P256.publicKey(k));
        } finally {
            Bytes.wipe(b, k);
        }
    }

    /** The answer that signs in with one of those.  NeedsKey if it takes an everyday key that only the device can give. */
    public String usePasskey(PasskeyRequest asked, Sites.Passkey e) throws Trouble {
        if (e.device || !e.site.equals(asked.site)) throw new IllegalArgumentException("another one");
        List<Branch> from = keyOf(e.how());
        if (from == null) throw new Trouble.NeedsKey(e.generation, e.how());
        byte[] id = Bytes.unhex(e.id, PasskeyRequest.ID), b = EverydayPasskeys.secret(from, e.site), k = EverydayPasskeys.key(b, id);
        try {
            if (k == null) throw new Trouble(What.NO_PASSKEY);
            return asked.signed(id, P256.sign(k, Bytes.join(PasskeyRequest.data(e.site, PasskeyRequest.FLAGS), asked.hash())),
                Bytes.unhex(e.user, e.user.length() / 2));
        } finally {
            Bytes.wipe(b);
            if (k != null) Bytes.wipe(k);
        }
    }

    /** The answer that signs in, with one of `some`, or one that the page names. */
    public String usePasskey(Device d, PasskeyRequest asked, List<Sites.Passkey> some) throws IOException, Trouble, Device.Refusal {
        List<byte[]> ids = new ArrayList<>();
        for (Sites.Passkey e : some) ids.add(Bytes.unhex(e.id, PasskeyRequest.ID));
        for (byte[] id : asked.ids) if (ids.stream().noneMatch(i -> Arrays.equals(i, id))) ids.add(id);
        if (ids.isEmpty()) throw new Trouble(What.NO_PASSKEY);
        byte[][] used = d.usePasskey(asked.site, ids, asked.hash());
        byte[] user = {};
        for (Sites.Passkey e : some) if (e.id.equals(Bytes.hex(used[0]))) user = Bytes.unhex(e.user, e.user.length() / 2);
        return asked.signed(used[0], used[1], user);
    }

    /** A device-only password.  The device makes it from the seeds it has, or with every old seed it still keeps in its
     * place.  If the password was made from neither, it would be another one. */
    public String devicePassword(Device d, Sites.Entry e, boolean before) throws IOException, Trouble, Device.Refusal {
        return devicePassword(d, e.site, before ? e.before : e.now);
    }

    public String devicePassword(Device d, String site, Sites.How how) throws IOException, Trouble, Device.Refusal {
        Device.Marks marks = d.marks();
        List<byte[]> replaced = new ArrayList<>(marks.now);
        marks.old.forEach((slot, mark) -> { if (slot > 0 && slot <= replaced.size()) replaced.set((int) (slot - 1), mark); });
        boolean old = !made(how, marks.now);
        if (old && !made(how, replaced))
            throw new Trouble(compare(marks) == Seeds.OTHER ? What.SEED_REPLACED : What.KEY_GONE);
        byte[] key = d.passwordKey(site, how.number, old, how.seeds);
        try {
            return Passwords.write(key, how.style);
        } finally {
            Bytes.wipe(key);
        }
    }
}
