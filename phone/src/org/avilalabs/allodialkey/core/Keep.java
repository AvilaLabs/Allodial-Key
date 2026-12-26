package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.avilalabs.allodialkey.core.Trouble.What;

/** What this phone keeps: the unlock secret, the everyday keys and the list of sites, and what is done with them. */
public final class Keep {
    private enum Seeds { SAME, NEW, OTHER }

    private byte[] id, secret;
    private int wanted, generation = -1;        // the everyday key to ask for at first, and the one in use
    // earlier ones too, while a password needs them
    private final Map<Integer, List<Branch>> keys = new TreeMap<>();
    private List<byte[]> seeds = new ArrayList<>();         // the marks of the device's seeds when the key came
    private final Map<String, String> apps = new TreeMap<>();       // an app and its certificate: the site it is of
    private Sites sites;

    private Keep() { }

    public static Keep of(Pairing p) {
        Keep k = new Keep();
        k.pair(p);
        return k;
    }

    /** Connect again, as after the device was set up anew. */
    public void pair(Pairing p) {
        id = p.id;
        secret = p.secret;
        wanted = p.generation;
    }

    public boolean hasKey() { return generation >= 0; }

    public int generation() { return generation; }

    /** The everyday key the computer told of, if this phone has none so new.  -1 if it has. */
    public int missing() { return wanted > generation ? wanted : -1; }

    public Sites sites() { return sites; }

    public Map<String, String> apps() { return apps; }

    public void wipe() {
        Bytes.wipe(id, secret);
        for (List<Branch> b : keys.values()) for (Branch x : b) x.wipe();
        keys.clear();
        sites = null;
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

    private List<Branch> branches(int g) throws Trouble.NeedsKey {
        List<Branch> b = keys.get(g);
        if (b == null) throw new Trouble.NeedsKey(g);
        return b;
    }

    /** Open this phone's own list. */
    public void load(byte[] raw) throws Trouble {
        Sites.Head h = Sites.Head.read(raw);
        sites = Sites.open(h, branches(h.generation));
    }

    /** Whether a list is one for a key this phone has. */
    public boolean opens(byte[] raw) {
        try {
            return keys.containsKey(Sites.Head.read(raw).generation);
        } catch (Trouble e) {
            return false;
        }
    }

    public void startEmpty() { if (sites == null) sites = new Sites(); }

    /** Take in a list from a computer or a saved copy.  How many sites it added or changed. */
    public int merge(byte[] raw) throws Trouble {
        if (Pairing.isPairing(raw)) throw new Trouble(What.PAIRING_NOT_LIST);
        Sites.Head h = Sites.Head.read(raw);
        Sites other = Sites.open(h, branches(h.generation));
        startEmpty();
        return sites.merge(other);
    }

    public byte[] sealedList() { return sites.seal(keys.get(generation), generation); }

    /** An everyday password.  NeedsKey if it takes an earlier key that only the device can give. */
    public String password(Sites.Entry e, boolean before) throws Trouble {
        Sites.How how = before ? e.before : e.now;
        if (how.device) throw new IllegalArgumentException("device only");
        if (!keys.containsKey(how.generation) && how.generation < sites.since()) throw new Trouble(What.KEY_GONE);
        byte[] key = Passwords.everydayKey(branches(how.generation), e.site, how.number);
        try {
            return Passwords.write(key, how.style);
        } finally {
            Bytes.wipe(key);
        }
    }

    // -- the device

    public void unlock(Device d, Runnable unlocking) throws IOException, Trouble,
        Device.Refusal { d.open(id, secret, unlocking); }

    private Seeds compare(Device.Marks m) {
        if (seeds.isEmpty()) return Seeds.SAME;
        if (seeds.size() != m.now.size()) return Seeds.OTHER;
        Seeds out = Seeds.SAME;
        for (int i = 0; i < seeds.size(); i++) {
            if (Arrays.equals(seeds.get(i), m.now.get(i))) continue;
            if (!Arrays.equals(seeds.get(i), m.old.get(i + 1L))) return Seeds.OTHER;
            out = Seeds.NEW;
        }
        return out;
    }

    /** Get an everyday key from the device: the newer one another computer has, which is used from now on, or an
     * earlier one.  `otherSeed`: the person knows that the device has other seeds than before. */
    public void fetchKey(Device d, int g, boolean otherSeed) throws IOException, Trouble, Device.Refusal {
        if (keys.containsKey(g)) throw new Trouble(What.HAVE_KEY);
        Device.Marks marks = d.marks();
        Seeds seen = compare(marks);
        if (g < generation && seen != Seeds.SAME) throw new Trouble(What.KEY_GONE);
        if (g > generation && seen == Seeds.OTHER && !otherSeed) throw new Trouble(What.OTHER_SEED);
        keys.put(g, d.everyday(g));
        if (g < generation) return;
        if (sites != null && seen != Seeds.SAME) sites.seedReplaced(g);
        generation = g;
        seeds = marks.now;
    }

    /** A device-only password. */
    public String devicePassword(Device d, Sites.Entry e, boolean before) throws IOException, Trouble, Device.Refusal {
        Sites.How how = before ? e.before : e.now;
        Device.Marks marks = d.marks();
        if (compare(marks) != Seeds.SAME) throw new Trouble(What.SEED_REPLACED);
        if (how.old && marks.old.isEmpty()) throw new Trouble(What.KEY_GONE);
        byte[] key = d.passwordKey(e.site, how.number, how.old);
        try {
            return Passwords.write(key, how.style);
        } finally {
            Bytes.wipe(key);
        }
    }
}
