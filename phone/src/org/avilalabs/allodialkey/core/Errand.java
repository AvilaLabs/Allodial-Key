package org.avilalabs.allodialkey.core;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.avilalabs.allodialkey.core.Trouble.What;

/** What another app from the same maker asks this one (docs/PROTOCOL.md section 14).  Who asks was checked already: here it
 * is only whether that app may ask for this. */
public final class Errand {
    public static final String DRIVE = "org.avilalabs.allodialsuite", MESSAGES = "org.avilalabs.allodialmessages";
    static final String KEY = "key", ASK_DEVICE = "device", LOCK = "lock", GET_LOCK = "authority_get_lock";     // what may be asked for
    static final String NAME = "program:allodial-suite";
    static final int VERSION = 1, EARLIER_MAX = 8, KEYS_MAX = 300;
    static final long CHAT = Many.CHAT, SEAL = 83696576;     // the two wallets of the messages
    private static final String TAG = "authority/v0/";

    /** For Drive: the public key that the answer is sealed for, and the numbers of earlier keys it wants too. */
    final byte[] to;
    final int[] earlier;
    /** For Messages: a request to the device. */
    public final String method;
    final Map<String, Object> params;
    /** For a signature: what is signed, or null, and one random number for each seed that signs. */
    public final Statement statement;
    private final List<?> randoms;
    /** For many contacts at once, or null. */
    public final Many many;

    private Errand(byte[] to, int[] earlier, String method, Map<String, Object> params) {
        this(to, earlier, method, params, null, null, null);
    }

    private Errand(byte[] to, int[] earlier, String method, Map<String, Object> params, Statement statement,
        List<?> randoms, Many many) {
        this.to = to;
        this.earlier = earlier;
        this.method = method;
        this.params = params;
        this.statement = statement;
        this.randoms = randoms;
        this.many = many;
    }

    /** Whether an app is one of ours: it has one of the two names, and exactly those who signed this app have signed it.
     * `ours`, `theirs`: hashes of the certificates, none if Android does not say. */
    public static boolean isKin(String name, Set<String> ours, Set<String> theirs) {
        return (DRIVE.equals(name) || MESSAGES.equals(name)) && !ours.isEmpty() && ours.equals(theirs);
    }

    /** What `app` asks.  NOT_FOR_THIS if it may not ask for that, or not in this way. */
    public static Errand read(String app, int version, String action, byte[] to, int[] earlier, byte[] request) throws Trouble {
        if (version != VERSION) throw new Trouble(What.NEWER_ASK);
        if (DRIVE.equals(app) && KEY.equals(action) && request == null) return key(to, earlier == null ? new int[0] : earlier);
        if ((MESSAGES.equals(app) || DRIVE.equals(app)) && ASK_DEVICE.equals(action) && to == null && earlier == null && request != null)
            return device(MESSAGES.equals(app), request);
        throw new Trouble(What.NOT_FOR_THIS);
    }

    /** The key of one file that Drive locks (docs/LOCKS.md).  `seeds`: 0 for all there are now. */
    public static Errand file(String app, int version, byte[] to, byte[] id, String label, int seeds, boolean old) throws Trouble {
        if (version != VERSION) throw new Trouble(What.NEWER_ASK);
        if (!DRIVE.equals(app) || !isPoint(to) || id == null || id.length != 16 || seeds < 0 || seeds > Passwords.SEEDS_MAX
            || label == null || !label.matches("[!-~]( ?[!-~])*") || label.length() > 60) throw new Trouble(What.NOT_FOR_THIS);
        Map<String, Object> p = new java.util.LinkedHashMap<>();
        p.put("wallet", 0L);
        p.put("name", NAME);
        p.put("id", id.clone());
        p.put("label", label);
        if (seeds > 0) p.put("seeds", (long) seeds);
        if (old) p.put("old", true);
        return new Errand(to.clone(), null, GET_LOCK, p);
    }

    static boolean isPoint(byte[] to) {
        byte[] one = new byte[32];
        one[31] = 1;
        return to != null && to.length == 33 && Native.shared(one, to, Branch.random()) != null;
    }

    private static Errand key(byte[] to, int[] earlier) throws Trouble {
        boolean ok = isPoint(to) && earlier.length <= EARLIER_MAX
            && Arrays.stream(earlier).distinct().count() == earlier.length
            && Arrays.stream(earlier).allMatch(g -> g >= 0 && g <= Sites.GENERATION_MAX);
        if (!ok) throw new Trouble(What.NOT_FOR_THIS);
        return new Errand(to.clone(), earlier.clone(), null, null);
    }

    /** One of the requests of DESIGN.md section 7 that the table in PROTOCOL.md section 14 has, for the wallets with contacts.
     * Nothing else ever gets to the device, and what does is put together here from the parts that were understood. */
    private static Errand device(boolean messages, byte[] request) throws Trouble {
        try {
            Map<?, ?> d = (Map<?, ?>) Cbor.decode(request);
            Map<?, ?> p = (Map<?, ?>) d.get("params");
            String method = (String) d.get("method");
            if (d.size() != 2 || method == null) throw new Cbor.Bad("request");
            if (method.equals("authority_replace_many")) return many(p);
            long wallet = (Long) p.get("wallet");
            Map<String, Object> known = new java.util.LinkedHashMap<>();
            known.put("wallet", wallet);
            Statement s = null;
            boolean ok;
            switch (method) {
                case "authority_get_watchonly":
                    ok = (wallet == CHAT || wallet == Many.PAY || wallet == Many.FILE) && has(p, Set.of("slot"), "wallet")
                        && (!p.containsKey("slot") || places(List.of(p.get("slot"))));
                    if (p.containsKey("slot")) known.put("slot", p.get("slot"));
                    break;
                case "authority_get_everyday":
                    long g = (Long) p.get("generation");
                    // each app has only its own keys that sign
                    ok = (messages ? wallet == CHAT || wallet == SEAL : wallet == Many.PAY || wallet == Many.FILE) && g >= 0 && g <= Sites.GENERATION_MAX
                        && has(p, Set.of(), "wallet", "generation");
                    known.put("generation", g);
                    break;
                // nobody but the owner has a key of the wallet SEAL, so there is nobody to tell of a new one
                case "authority_replace":
                    s = Statement.replace((String) p.get("context"), (Long) p.get("generation"));
                    ok = messages && wallet == CHAT && signers(p)
                        && has(p, SIGNERS, "wallet", "context", "generation", "entropies");
                    known.put("context", s.context);
                    known.put("generation", (long) s.generation);
                    break;
                case "authority_sign":
                    s = Statement.proof((String) p.get("context"), (String) p.get("message"));
                    ok = messages && wallet == CHAT && signers(p)
                        && has(p, SIGNERS, "wallet", "context", "message", "entropies");
                    known.put("context", s.context);
                    known.put("message", s.message());
                    break;
                default: ok = false;
            }
            if (!ok) throw new Trouble(What.NOT_FOR_THIS);
            if (s == null) return new Errand(null, null, method, known);
            for (String k : SIGNERS) if (p.containsKey(k)) known.put(k, p.get(k));
            return new Errand(null, null, method, known, s, (List<?>) p.get("entropies"), null);
        } catch (Cbor.Bad | ClassCastException | NullPointerException | IndexOutOfBoundsException e) {
            throw new Trouble(What.NOT_FOR_THIS);
        }
    }

    /** The one request that is for all three wallets at once (section 15). */
    private static Errand many(Map<?, ?> p) throws Trouble {
        for (String k : SIGNERS) if (p.containsKey(k) && !places(p.get(k))) throw new Trouble(What.NOT_FOR_THIS);
        Map<String, Object> who = new java.util.LinkedHashMap<>();
        Many m;
        if (p.containsKey("move")) {        // every seed of the device signs, and old ones that are still on it
            boolean old = p.containsKey("old_slots");
            if (!Boolean.TRUE.equals(p.get("move")) || old && !places(p.get("old_slots"))
                || !has(p, Set.of("old_slots"), "names", "wallets", "random", "move", "threshold", "had")) throw new Trouble(What.NOT_FOR_THIS);
            who.put("move", true);
            if (old) who.put("old_slots", p.get("old_slots"));
            m = Many.move(p, old ? ((List<?>) p.get("old_slots")).size() : 0);
        } else {
            if (!has(p, Set.of("old"), "names", "wallets", "random", "signers")) throw new Trouble(What.NOT_FOR_THIS);
            for (String k : SIGNERS) if (p.containsKey(k)) who.put(k, p.get(k));
            m = Many.read(p, ((List<?>) p.get("signers")).size());
        }
        return new Errand(null, null, "authority_replace_many", who, null, List.of(m.random), m);
    }

    private static final Set<String> SIGNERS = Set.of("signers", "old");

    /** All of these names, and besides them none but the ones that may be left out. */
    private static boolean has(Map<?, ?> p, Set<String> more, String... names) {
        Set<Object> left = new java.util.HashSet<>(p.keySet());
        for (String n : names) if (!left.remove(n)) return false;
        return more.containsAll(left);
    }

    /** Places of seeds, each one once. */
    private static boolean places(Object o) {
        List<?> some = (List<?>) o;
        for (Object n : some)
            if (!(n instanceof Long) || (Long) n < 1 || (Long) n > Passwords.SEEDS_MAX) return false;
        return !some.isEmpty() && Set.copyOf(some).size() == some.size();
    }

    /** Who signs, as in DESIGN.md section 7, and for each of them a random number that no other one has. */
    private static boolean signers(Map<?, ?> p) {
        for (String k : SIGNERS) if (p.containsKey(k) && !places(p.get(k))) return false;
        List<?> randoms = (List<?>) p.get("entropies");
        Set<String> seen = new java.util.HashSet<>();
        for (Object r : randoms)
            if (((byte[]) r).length != 32 || !seen.add(Bytes.hex((byte[]) r))) return false;
        return !seen.isEmpty() && seen.size() <= Passwords.SEEDS_MAX
            && (!p.containsKey("signers") || ((List<?>) p.get("signers")).size() == seen.size());
    }

    public boolean isOfDevice() { return method != null; }

    /** What the file is called. */
    public String label() { return (String) params.get("label"); }

    /** Whether it is about the key that only opens old messages. */
    public boolean isSeal() { return (Long) params.get("wallet") == SEAL; }

    /** Whether it is about the conversations, and else about payments or files that are shared. */
    public boolean isChat() { return (Long) params.get("wallet") == CHAT; }

    public boolean isPay() { return (Long) params.get("wallet") == Many.PAY; }

    // -- the answers: 01, then how many seeds there are, and for each its mark, as authority_get_keyset gives it, and one
    // byte for where it comes from

    /** The device says it, or it is 0, not known.  This one it cannot say: a phone without a device has the key from words
     * that somebody typed into it, or from a computer that keeps the seed. */
    static final byte ON_A_COMPUTER = 1;

    static List<byte[]> from(byte[] origins, List<byte[]> marks) {
        List<byte[]> out = new ArrayList<>();
        for (byte[] m : marks) out.add(Bytes.join(m, new byte[] {out.size() < origins.length ? origins[out.size()] : 0}));
        return out;
    }

    private static byte[] marked(List<byte[]> marks, byte[] rest) {
        return Bytes.join(new byte[] {(byte) marks.size()}, Bytes.join(marks.toArray(new byte[0][])), rest);
    }

    /** What Messages gets.  The person approves it on the device. */
    public byte[] ask(Device d, Asked asked) throws java.io.IOException, Trouble, Device.Refusal {
        Device.Marks seeds = d.marks();
        if (method.equals(GET_LOCK)) return lock(d, seeds.now.size());
        byte[] result;
        if (many != null) {
            many.fits(seeds);
            asked.take(randoms, request(), replaced());
            result = Cbor.encode(many.run(d, params));
            asked.done(many.contacts(), many.isMove());
        } else if (statement != null) {
            result = Cbor.encode(signed(d, seeds.threshold, asked));
        } else if (method.equals("authority_get_watchonly")) {
            Map<?, ?> r = Device.map(d.call(method, params, Device.WAIT_MS));
            byte[] key = Device.bytes(r.get("pubkey"), 33);
            if (!isPoint(key)) throw new Trouble(What.BAD_ANSWER);
            result = Cbor.encode(Map.of("chain_code", Device.bytes(r.get("chain_code"), 32), "pubkey", key,
                "hash_owner", Device.bytes(r.get("hash_owner"), 32)));
        } else {
            List<Branch> key = Device.branches(d.call(method, params, Device.WAIT_MS));
            List<Object> all = new ArrayList<>();
            for (Branch b : key) all.add(List.of(b.chain, b.key));
            result = Cbor.encode(Map.of("branches", all));
            for (Branch b : key) b.wipe();
        }
        try {
            return Bytes.join(new byte[] {VERSION}, marked(from(seeds.origins, seeds.now), result));
        } finally {
            Bytes.wipe(result);
        }
    }

    /** The whole request, by which it is known again. */
    private byte[] request() { return Cbor.encode(List.of(method, params, randoms, many == null ? List.of() : many.all())); }

    private Map<String, Integer> replaced() { return many == null ? statement.replaced() : many.isMove() ? Map.of() : many.contacts(); }

    /** Whether Messages may have this signed now, so that nobody gets the device out for nothing. */
    public void check(Asked asked) throws Trouble {
        if (randoms != null) asked.check(randoms, request(), replaced());
    }

    /** Nothing goes to Messages that was not checked here, against what this phone showed.  Messages checks it once more, and
     * that the keys are the owner's, which only it can know. */
    private Map<String, Object> signed(Device d, long threshold, Asked asked)
        throws java.io.IOException, Trouble, Device.Refusal {
        if (randoms.size() != threshold) throw new Trouble(What.SIGNERS);
        asked.take(randoms, request(), replaced());
        Map<String, Object> answer = new java.util.LinkedHashMap<>();
        Exchange got = Exchange.run(d, method, params, randoms, null, first -> {
            if (!statement.isReplace()) return statement.hash(null);
            byte[] key = Device.bytes(first.get("everyday_pubkey"), 32), hash = Device.bytes(first.get("everyday_hash"), 32);
            if (!isPoint(Bytes.join(new byte[] {2}, key))) throw new Trouble(What.BAD_ANSWER);
            answer.put("everyday_pubkey", key);
            answer.put("everyday_hash", hash);
            return statement.hash(Bytes.join(key, hash));
        });
        // It would give the signatures made of hashes now.  Messages has no use for them and does not check them, so they
        // are not fetched: a dishonest device could hide something in what nobody looks at.
        try {
            d.call("cancel", null, 10_000);
        } catch (Device.Refusal | Trouble | java.io.IOException e) {      // a refusal is how it says that the exchange is over
        }
        List<Object> out = new ArrayList<>();
        for (int i = 0; i < randoms.size(); i++) out.add(List.of(got.keys.get(i), got.points.get(i), got.signatures.get(i)));
        answer.put("signatures", out);
        asked.done(replaced(), false);
        return answer;
    }

    /** The same answer as on a computer, behind the version. */
    private byte[] lock(Device d, int seeds) throws java.io.IOException, Trouble, Device.Refusal {
        Object r;
        try {
            r = d.call(method, params, Device.WAIT_MS);
        } catch (Device.Refusal e) {
            if (e.code == Device.BAD_PARAMETERS) throw new Trouble(What.LOCK_SEEDS);
            throw e;
        }
        Object key = r instanceof Map ? ((Map<?, ?>) r).get("key") : null;
        if (!(key instanceof byte[]) || ((byte[]) key).length != 32) throw new Trouble(What.BAD_ANSWER);
        byte[] name = Bytes.ascii(NAME), label = Bytes.ascii(label());
        byte[] h = Bytes.tagged(TAG + "lock/file", new byte[] {(byte) name.length}, name, (byte[]) params.get("id"),
            new byte[] {(byte) label.length}, label);
        int n = params.containsKey("seeds") ? ((Long) params.get("seeds")).intValue() : seeds;
        return sealed("lock-answer", h, Bytes.join(new byte[] {(byte) n}, (byte[]) key), Branch.random());
    }

    /** One encryption key of a program (section 12). */
    static final class Key {
        final int generation;
        final byte[] key;

        Key(int generation, byte[] key) {
            this.generation = generation;
            this.key = key;
        }

        boolean isIn(List<Key> some) {
            for (Key k : some) if (k.generation == generation && Arrays.equals(k.key, key)) return true;
            return false;
        }
    }

    /** The keys that an everyday key gives, that of all seeds first, and then those of the first ones only. */
    static List<Key> keys(int generation, List<Branch> branches) {
        List<Key> out = new ArrayList<>();
        for (int n = branches.size(); n > 0; n--) {
            try (EverydayKey k = EverydayKey.of(branches.subList(0, n), NAME)) {
                out.add(new Key(generation, Bytes.tagged(TAG + "encryption-key-2", k.secret)));
            }
        }
        return out;
    }

    /** Sealed as in section 12, but for the tag, and the marks in front of the keys. */
    byte[] seal(List<byte[]> marks, List<Key> keys) throws Trouble {
        ByteArrayOutputStream pairs = new ByteArrayOutputStream();
        for (Key k : keys.subList(0, Math.min(KEYS_MAX, keys.size()))) {
            byte[] pair = java.nio.ByteBuffer.allocate(36).putInt(k.generation).put(k.key).array();
            pairs.write(pair, 0, 36);
            Bytes.wipe(pair);
        }
        return seal(marks, pairs.toByteArray(), Branch.random());
    }

    byte[] seal(List<byte[]> marks, byte[] pairs, byte[] mine) throws Trouble {
        try {
            return sealed("key-answer-1", Bytes.ascii(NAME), marked(marks, pairs), mine);
        } finally {
            Bytes.wipe(pairs);
        }
    }

    private byte[] sealed(String tag, byte[] about, byte[] plain, byte[] mine) throws Trouble {
        byte[] at = Native.point(mine, Branch.random()), shared = Native.shared(mine, to, Branch.random());
        if (at == null || shared == null) throw new Trouble(What.INSIDE, "seal");
        byte[] key = Bytes.tagged(TAG + tag, shared, to, at, about);
        try {
            return Bytes.join(new byte[] {VERSION}, at, Aead.seal(key, new byte[12], new byte[0], plain));
        } finally {
            Bytes.wipe(mine, shared, key, plain);
        }
    }
}
