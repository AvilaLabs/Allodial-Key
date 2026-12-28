package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.avilalabs.allodialkey.core.Trouble.What;

/** What this phone keeps: the unlock secret, the everyday keys and the list of sites, and what is done with them. */
public final class Keep {
    private static final int STEP = 16;     // no everyday key is further ahead of the one before (protocol.py)

    private enum Seeds { SAME, NEW, MORE, OTHER }     // MORE: the same, and others after them

    private byte[] id, secret;
    private int wanted, generation = -1;        // the everyday key to ask for at first, and the one in use
    // earlier ones too, while a password needs them
    private final Map<Integer, List<Branch>> keys = new TreeMap<>();
    private List<byte[]> seeds = new ArrayList<>();         // the marks of the device's seeds when the key came
    private final Map<String, String> apps = new TreeMap<>();       // an app and its certificate: the site it is of
    private Sites sites;
    private byte[] file, text;      // the list as it was last sealed, and what was in it
    private int fileKey;
    private Sites good;             // a copy of the list as it was then
    private Synced synced = Synced.NEVER;
    private boolean unkept;

    private Keep() { }

    public static Keep of(Pairing p) {
        Keep k = new Keep();
        k.take(p);
        return k;
    }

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

    public boolean lacks(int g) { return !keys.containsKey(g); }

    /** The everyday key the computer told of, if this phone has none so new.  -1 if it has. */
    public int missing() { return wanted > generation ? wanted : -1; }

    public Sites sites() { return sites; }

    public Map<String, String> apps() { return apps; }

    public void wipe() {
        Bytes.wipe(id, secret);
        for (List<Branch> b : keys.values()) for (Branch x : b) x.wipe();
        Bytes.wipe(text);
        keys.clear();
        sites = good = null;
    }

    // -- the secrets as bytes

    public byte[] secrets() {
        if (sites != null) keys.keySet().removeIf(g -> g != generation && !sites.generations().contains(g));
        Map<String, Object> d = new LinkedHashMap<>();
        List<Object> all = new ArrayList<>();
        for (Map.Entry<Integer, List<Branch>> e : keys.entrySet()) {
            List<Object> one = new ArrayList<>();
            one.add(e.getKey());
            for (Branch b : e.getValue()) one.add(Arrays.asList(b.chain, b.key));
            all.add(one);
        }
        d.put("version", 1);
        d.put("id", id);
        d.put("secret", secret);
        d.put("wanted", wanted);
        d.put("generation", generation);
        d.put("keys", all);
        d.put("seeds", seeds);
        d.put("apps", apps);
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
                k.keys.put(((Long) one.get(0)).intValue(), branches);
            }
            for (Object m : (List<?>) d.get("seeds")) k.seeds.add((byte[]) m);
            for (Map.Entry<?, ?> e : ((Map<?, ?>) d.get("apps")).entrySet())
                k.apps.put((String) e.getKey(), (String) e.getValue());
            return k;
        } catch (Cbor.Bad | ClassCastException | NullPointerException | IndexOutOfBoundsException e) {
            throw new Trouble(What.INSIDE, "secrets");
        }
    }

    // -- the list

    /** From the first so many seeds. */
    private List<Branch> branches(int g, int seeds) throws Trouble {
        List<Branch> b = keys.get(g);
        if (b == null) throw new Trouble.NeedsKey(g);
        if (b.size() < seeds) throw new Trouble(What.KEY_GONE);
        return b.subList(0, seeds);
    }

    /** How many seeds the everyday key in use is made from. */
    private int size() { return keys.get(generation).size(); }

    public Sites.Entry add(String site, String login, boolean device) throws Trouble {
        return sites.add(site, generation, size(), login, device);
    }

    public Sites.Entry change(String id, boolean device, Passwords.Style style) throws Trouble {
        return sites.change(id, generation, size(), device, style);
    }

    /** Open this phone's own list. */
    public void load(byte[] raw) throws Trouble {
        Sites.Head h = Sites.Head.read(raw);
        if (lacks(h.generation)) throw new Trouble(What.SEALED_OTHERWISE);
        sites = fitted(keys.get(h.generation), key -> Sites.open(h, key));
        good = sites.copy();
        file = raw;
        text = sites.text();
        fileKey = h.generation;
    }

    /** Whether a list is one for a key this phone has. */
    public boolean opens(byte[] raw) {
        try {
            return keys.containsKey(Sites.Head.read(raw).generation);
        } catch (Trouble e) {
            return false;
        }
    }

    /** Whether it was sealed with the key in use. */
    public boolean isOfNow(byte[] raw) {
        try {
            return Sites.Head.read(raw).generation == generation;
        } catch (Trouble e) {
            return false;
        }
    }

    public void startEmpty() { if (sites == null) sites = new Sites(); }

    /** Take in a saved copy.  How many sites it added or changed. */
    public int merge(byte[] raw) throws Trouble {
        Sites.Head h = Sites.Head.read(raw);
        if (h.generation > generation + STEP) throw new Trouble(What.LIST_DAMAGED);
        Sites other = fitted(branches(h.generation, 1), key -> Sites.open(h, key));
        startEmpty();
        return sites.merge(other, h.generation < generation);
    }

    /** The list as a file: the one there is, if nothing in it changed since.  A new one is read back first.  If that
     * cannot be done, the list is again as it was. */
    public byte[] sealedList() throws Trouble {
        byte[] now = sites.text();
        if (file != null && fileKey == generation && Arrays.equals(now, text)) return file;
        try {
            List<Branch> key = keys.get(generation);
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
        fileKey = generation;
        return file;
    }

    private interface Reader { Sites read() throws Trouble; }

    private interface Opener { Sites open(List<Branch> key) throws Trouble; }

    /** The device gives an everyday key made from all the seeds it has now, and a list from before some were added was
     * sealed with the one from the first of them (fitted() in sites.py). */
    private static Sites fitted(List<Branch> key, Opener list) throws Trouble {
        for (int n = key.size(); n > 1; n--) {
            try {
                return list.open(key.subList(0, n));
            } catch (Trouble t) {
                if (t.what != What.SEALED_OTHERWISE) throw t;
            }
        }
        return list.open(key.subList(0, 1));
    }

    private static void check(byte[] text, Reader sealed) throws Trouble {
        try {
            if (Arrays.equals(sealed.read().text(), text)) return;
        } catch (Trouble t) {       // of any kind
        }
        throw new Trouble(What.UNREADABLE);
    }

    /** An everyday password.  NeedsKey if it takes an earlier key that only the device can give. */
    public String password(Sites.Entry e, boolean before) throws Trouble {
        Sites.How how = before ? e.before : e.now;
        if (how.device) throw new IllegalArgumentException("device only");
        if (!keys.containsKey(how.generation) && !sites.gone(how.generation, how.seeds).isEmpty()) throw new Trouble(What.KEY_GONE);
        byte[] key = Passwords.everydayKey(branches(how.generation, how.seeds), e.site, how.number);
        try {
            return Passwords.write(key, how.style);
        } finally {
            Bytes.wipe(key);
        }
    }

    /** The address that takes the answer back to the site. */
    public String signIn(SignIn asked) throws Trouble { return asked.answer(branches(generation, size())); }

    // -- the device

    public void unlock(Device d, Runnable unlocking) throws IOException, Trouble,
        Device.Refusal { d.open(id, secret, unlocking); }

    private Seeds compare(Device.Marks m) {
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
        final Seeds seen;

        Given(int generation, List<Branch> key, Device.Marks marks, Seeds seen) {
            this.generation = generation;
            this.key = key;
            this.marks = marks;
            this.seen = seen;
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

    /** `otherSeed`: the person knows that the device has other seeds than before. */
    private Given ask(Device d, int g, boolean otherSeed) throws IOException, Trouble, Device.Refusal {
        if (keys.containsKey(g)) throw new Trouble(What.HAVE_KEY);
        Device.Marks marks = d.marks();
        Seeds seen = compare(marks);
        if (g < generation && seen != Seeds.SAME && seen != Seeds.MORE) throw new Trouble(What.KEY_GONE);
        if (g > generation && seen == Seeds.OTHER && !otherSeed) throw new Trouble(What.OTHER_SEED);
        return new Given(g, d.everyday(g), marks, seen);
    }

    /** From another thread: take nothing more from this device, whatever it still says. */
    public synchronized void stop(Device d) { d.stop(); }

    /** Keep it; a newer one is used from now on. */
    private synchronized void take(Given k, Device d) throws Trouble {
        if (d.isStopped()) throw new Trouble(What.CANCELLED);
        keys.put(k.generation, k.key);
        unkept = true;
        if (k.generation < generation) return;
        for (int i = 0; i < seeds.size(); i++) {
            if (i < k.marks.now.size() && Arrays.equals(seeds.get(i), k.marks.now.get(i))) continue;
            for (Sites s : new Sites[] {sites, good}) if (s != null) s.seedReplaced(generation + 1, i + 1);
        }
        generation = k.generation;
        seeds = new ArrayList<>(k.marks.now.subList(0, Math.min(k.key.size(), k.marks.now.size())));
    }

    /** Get the everyday key from the device that a password or a saved copy needs.  A newer one has to open the copy
     * that told of it: anybody can write a number on a file, and the numbers do not go back. */
    public void fetchKey(Device d, int g, boolean otherSeed, byte[] copy) throws IOException, Trouble, Device.Refusal {
        Sites.Head h = copy != null ? Sites.Head.read(copy) : null;
        if (g > generation && (h == null || h.generation != g || g > generation + STEP))
            throw new Trouble(What.LIST_DAMAGED);
        Given k = ask(d, g, otherSeed);
        if (h != null && h.generation == g) {
            if (!k.opens(key -> Sites.open(h, key))) {
                k.only(0);
                throw new Trouble(What.SEALED_OTHERWISE);
            }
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
                Given k = ask(d, g, otherSeed);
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
        if (missing() >= 0) take(ask(d, wanted, otherSeed), d);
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
            if (g > generation || g >= 0 && sites.gone(g, 1).isEmpty() && !keys.containsKey(g)) {
                asking.run();
                try {
                    Given k = ask(d, g, otherSeed);
                    // anybody the device was unlocked for can have put it there: its number counts if the key opens it
                    if (k.opens(key -> Sites.carried(there.raw, key))) take(k, d);
                    else k.only(0);
                } catch (Trouble t) {
                    if (t.what != What.KEY_GONE) throw t;       // of a key that nobody has any more
                }
            }
            Sites theirs = null;
            if (keys.containsKey(g)) {
                try {
                    theirs = fitted(keys.get(g), key -> Sites.carried(there.raw, key));
                } catch (Trouble t) {
                    if (t.what == What.NEWER_LIST) throw new Trouble(What.NEWER_APP);
                }
            }
            if (theirs == null && !known) throw new Trouble(What.OTHER_LIST);
            if (theirs != null) n[0] += merge(theirs, g < generation, d);
            if (theirs == null ? !sites.isEmpty() || there.raw.length > 0
                : g != generation || !Arrays.equals(sites.text(), theirs.text())) {
                List<Branch> key = keys.get(generation);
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
        int came = sites.merge(theirs, earlier);
        sealedList();       // which has to work before the device's is replaced
        return came;
    }

    /** A device-only password. */
    public String devicePassword(Device d, Sites.Entry e, boolean before) throws IOException, Trouble, Device.Refusal {
        Sites.How how = before ? e.before : e.now;
        Device.Marks marks = d.marks();
        Seeds seen = compare(marks);
        if (seen != Seeds.SAME && seen != Seeds.MORE) throw new Trouble(What.SEED_REPLACED);
        // it uses every old seed it has, so they have to be those that were replaced since
        Set<Long> old = new HashSet<>(marks.old.keySet()), gone = sites.gone(how.generation, how.seeds);
        old.removeIf(slot -> slot > how.seeds);
        if (how.old && (old.isEmpty() || !gone.isEmpty() && !old.equals(gone))) throw new Trouble(What.KEY_GONE);
        byte[] key = d.passwordKey(e.site, how.number, how.old, how.seeds);
        try {
            return Passwords.write(key, how.style);
        } finally {
            Bytes.wipe(key);
        }
    }
}
