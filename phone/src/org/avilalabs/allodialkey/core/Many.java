package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.avilalabs.allodialkey.core.Trouble.What;

/** New everyday keys for many contacts with one approval on the device (docs/PROTOCOL.md section 15).  The app that asks has the
 * watch-only keys and puts the rows together.  Here every signature is checked against those keys before the app gets it. */
public final class Many {
    static final long CHAT = 67726584, PAY = 806589, FILE = 70737669;
    private static final long[] WALLETS = {CHAT, PAY, FILE};
    private static final String[] FRONT = {"chat/", "pay/", "file/"};
    private static final String TAG = "authority/v0/";
    // as in Statement: what the contact is called, if that has letters or digits, and 8 random signs
    private static final Pattern NAME = Pattern.compile("(?:(?=[^/]{1,30}/)[a-z0-9]+(?:-[a-z0-9]+)*/)?[a-hjkmnp-z02-9]{8}");
    private static final int NAMES_MAX = 128, AT_ONCE = 30, SEQUENCE_MAX = 1 << 20, ANSWER_MAX = 500_000;     // Android doesn't pass on much more

    /** One of the three apps, and the number of the new key that its contacts get. */
    public static final class App {
        public final long wallet;
        public final int generation;
        private final List<byte[][]> keys = new ArrayList<>();      // of each seed that signs: chain code, public key, hash_owner
        private final long sequence;     // of a move
        private final Object last;

        private App(long wallet, int generation, long sequence, Object last) {
            this.wallet = wallet;
            this.generation = generation;
            this.sequence = sequence;
            this.last = last;
        }

        public boolean isChat() { return wallet == CHAT; }

        public boolean isPay() { return wallet == PAY; }
    }

    private static final class Row {
        final int app;
        final String context;
        byte[] change;
        int needed;                 // for a move: what the contact has, and how many of those sign
        List<byte[][]> had;
        byte[] list;                // its hash

        Row(int app, String context) {
            this.app = app;
            this.context = context;
        }
    }

    /** What the contacts are called, each one once. */
    public final List<String> names = new ArrayList<>();
    public final List<App> apps = new ArrayList<>();
    final byte[] random;
    private final List<Object> which = new ArrayList<>();
    private final List<Row> rows = new ArrayList<>();
    private final int signers;      // on the device
    // for a move to the device's seeds
    private int fresh, threshold;   // how many seeds it has, and how many of them sign from then on.  0: no move
    private final List<Seed> typed = new ArrayList<>();     // old ones, by their words

    private Many(byte[] random, int signers) {
        this.random = random;
        this.signers = signers;
    }

    /** For a move.  `had`: for each row how many of the old seeds sign and what the contact has of each, its key on the curve and
     * the hash that hides the other one.  In `keys` are all seeds of the device, and then the `old` ones that it has kept. */
    static Many move(Map<?, ?> p, int old) throws Trouble {
        List<?> first = (List<?>) ((Map<?, ?>) ((List<?>) p.get("wallets")).get(0)).get("keys"), had = (List<?>) p.get("had");
        long threshold = (Long) p.get("threshold");
        int fresh = first.size() - old;
        if (fresh < 1 || fresh > Passwords.SEEDS_MAX || threshold < 1 || threshold > fresh) throw new Trouble(What.NOT_FOR_THIS);
        Many m = read(p, first.size(), true);
        m.fresh = fresh;
        m.threshold = (int) threshold;
        if (had.size() != m.rows.size()) throw new Trouble(What.NOT_FOR_THIS);
        for (int i = 0; i < had.size(); i++) {
            List<?> pair = (List<?>) had.get(i), owners = (List<?>) pair.get(1);
            long needed = (Long) pair.get(0);
            Row r = m.rows.get(i);
            r.had = new ArrayList<>();
            for (Object o : owners) {
                byte[][] two = {(byte[]) ((List<?>) o).get(0), (byte[]) ((List<?>) o).get(1)};
                if (((List<?>) o).size() != 2 || two[0].length != 32 || two[1].length != 32) throw new Trouble(What.NOT_FOR_THIS);
                r.had.add(two);
            }
            if (pair.size() != 2 || needed < 1 || needed > owners.size() || owners.size() > Passwords.SEEDS_MAX) throw new Trouble(What.NOT_FOR_THIS);
            r.needed = (int) needed;
            r.list = list(r.needed, r.had);
        }
        m.fitsAnswer(first.size() + Math.max(0, m.wants()));
        return m;
    }

    static Many read(Map<?, ?> p, int signers) throws Trouble { return read(p, signers, false); }

    /** `p`: the request, of which the parts for who signs were looked at already. */
    private static Many read(Map<?, ?> p, int signers, boolean move) throws Trouble {
        byte[] random = (byte[]) p.get("random");
        if (random.length != 32) throw new Trouble(What.NOT_FOR_THIS);
        Many m = new Many(random.clone(), signers);
        long used = 0;
        String before = "";
        for (Object o : (List<?>) p.get("names")) {
            List<?> pair = (List<?>) o;
            String name = (String) pair.get(0);
            long in = (Long) pair.get(1);
            if (pair.size() != 2 || !NAME.matcher(name).matches() || name.compareTo(before) <= 0 || in < 1 || in > 7) throw new Trouble(What.NOT_FOR_THIS);
            before = name;
            used |= in;
            m.names.add(name);
            m.which.add(List.of(name, in));
        }
        List<?> some = (List<?>) p.get("wallets");
        int at = 0;
        for (int b = 0; b < 3; b++) {
            if ((used >> b & 1) == 0) continue;
            Map<?, ?> w = (Map<?, ?>) some.get(at);
            long g = (Long) w.get("generation");
            if ((Long) w.get("wallet") != WALLETS[b] || g < 1 || g > Sites.GENERATION_MAX || w.size() != (w.containsKey("last") ? 4 : 3) + (move ? 1 : 0))
                throw new Trouble(What.NOT_FOR_THIS);
            long sequence = move ? (Long) w.get("sequence") : 0;
            if (move && (sequence < 1 || sequence > SEQUENCE_MAX)) throw new Trouble(What.NOT_FOR_THIS);
            App a = new App(WALLETS[b], (int) g, sequence, last(w.get("last")));
            for (Object k : (List<?>) w.get("keys")) {
                List<?> key = (List<?>) k;
                byte[][] three = {(byte[]) key.get(0), (byte[]) key.get(1), (byte[]) key.get(2)};
                if (key.size() != 3 || three[0].length != 32 || !Errand.isPoint(three[1]) || three[2].length != 32) throw new Trouble(What.NOT_FOR_THIS);
                a.keys.add(three);
            }
            if (a.keys.size() != signers) throw new Trouble(What.NOT_FOR_THIS);
            m.apps.add(a);
            for (int i = 0; i < m.names.size(); i++)
                if (((Long) ((List<?>) m.which.get(i)).get(1) >> b & 1) != 0) m.rows.add(new Row(at, FRONT[b] + m.names.get(i)));
            at++;
        }
        if (m.names.isEmpty() || m.names.size() > NAMES_MAX || some.size() != at) throw new Trouble(What.NOT_FOR_THIS);
        m.fitsAnswer(signers);
        return m;
    }

    private void fitsAnswer(int all) throws Trouble {
        if (17_200L * apps.size() * all + rows.size() * (80L + 110L * all) > ANSWER_MAX) throw new Trouble(What.TOO_LONG_AT_ONCE);
    }

    /** An earlier signature, which the device looks at itself. */
    private static Object last(Object o) throws Trouble {
        if (o == null) return null;
        Map<?, ?> m = (Map<?, ?>) o;
        Map<String, Object> out = new LinkedHashMap<>();
        String name = (String) m.get("name");
        long generation = (Long) m.get("generation"), slot = (Long) m.get("slot");
        byte[] key = (byte[]) m.get("key"), signature = (byte[]) m.get("signature");
        if (m.size() != 5 || !NAME.matcher(name).matches() || generation < 1 || generation > Sites.GENERATION_MAX || slot < 1 || slot > Passwords.SEEDS_MAX
            || key.length != 64 || signature.length != 64) throw new Trouble(What.NOT_FOR_THIS);
        out.put("name", name);
        out.put("generation", generation);
        out.put("key", key);
        out.put("slot", slot);
        out.put("signature", signature);
        return out;
    }

    /** What the device is asked, but for the commitments. */
    Map<String, Object> params() {
        List<Object> wallets = new ArrayList<>();
        for (App a : apps) {
            Map<String, Object> w = new LinkedHashMap<>();
            w.put("wallet", a.wallet);
            w.put("generation", (long) a.generation);
            if (isMove()) w.put("sequence", a.sequence);
            if (a.last != null) w.put("last", a.last);
            wallets.add(w);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("names", which);
        out.put("wallets", wallets);
        return out;
    }

    /** Every contact in every wallet, with the number of the key that each of them hears of. */
    Map<String, Integer> contacts() {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (Row r : rows) out.put(r.context, apps.get(r.app).generation);
        return out;
    }

    /** Everything the request says, by which it is known again. */
    List<?> all() {
        List<Object> keys = new ArrayList<>();
        for (App a : apps) for (byte[][] k : a.keys) keys.add(Arrays.<Object>asList((Object[]) k));
        List<Object> lists = new ArrayList<>();
        if (isMove()) for (Row r : rows) lists.add(r.list);
        return List.of(params(), keys, threshold, lists);
    }

    public boolean isMove() { return fresh > 0; }

    /** The seeds of the device have to be as many as the app counted on. */
    void fits(Device.Marks seeds) throws Trouble {
        if (isMove() ? fresh != seeds.now.size() || threshold != seeds.threshold : signers != seeds.threshold) throw new Trouble(What.SIGNERS);
        if (wants() > 0) throw new Trouble(What.WORDS_MISSING);
    }

    /** One hash for what a contact has of you. */
    private static byte[] list(int needed, List<byte[][]> owners) {
        byte[] all = {(byte) needed, (byte) owners.size()};
        for (byte[][] o : owners) all = Bytes.join(all, o[0], o[1]);
        return Bytes.tagged(TAG + "owner-list", all);
    }

    /** What a contact by this name has of a seed. */
    private static byte[][] entry(byte[][] key, String context) throws Trouble {
        byte[] blind = Bytes.tagged(TAG + "owner-hash-blind", key[0], Bytes.ascii(context));
        return new byte[][] {owner(key[0], key[1], context), Bytes.tagged(TAG + "owner-hash", blind, key[2])};
    }

    private static boolean has(Row r, byte[][] entry) {
        for (byte[][] o : r.had) if (Arrays.equals(o[0], entry[0]) && Arrays.equals(o[1], entry[1])) return true;
        return false;
    }

    /** How many more of the old seeds have to be typed in. */
    public int wants() throws Trouble {
        int most = 0;
        if (isMove()) for (Row r : rows) {
            int here = typed.size();
            for (byte[][] k : apps.get(r.app).keys) if (has(r, entry(k, r.context))) here++;
            most = Math.max(most, r.needed - here);
        }
        return most;
    }

    /** One of the old seeds.  It is kept until forget(). */
    public void type(Seed s) throws Trouble {
        for (Row r : rows) {
            byte[][] key = s.contact(apps.get(r.app).wallet, r.context), entry = entry(key, r.context);
            Bytes.wipe(key[3], key[4]);
            boolean twice = false;
            for (byte[][] k : apps.get(r.app).keys) twice |= Arrays.equals(key[1], k[1]);
            for (Seed other : typed) twice |= Arrays.equals(other.marks().now.get(0), s.marks().now.get(0));
            if (twice || !has(r, entry)) throw new Trouble(What.WORDS_NOT_OLD);
        }
        typed.add(s.copy());
    }

    public void forget() {
        for (Seed s : typed) s.close();
        typed.clear();
    }

    /** What the typed seeds sign.  For each wallet and seed: chain code, public key, hash_owner and the hash-based signature, and for
     * each row and seed the curve signature. */
    private void typed(List<Object> tops, List<Object> all) throws Trouble {
        for (int a = 0; a < apps.size(); a++) {
            byte[] message = message(a);
            List<Object> some = new ArrayList<>();
            for (Seed s : typed) {
                byte[][] key = s.contact(apps.get(a).wallet, "");
                EverydayKey.Signed made;
                try {
                    made = EverydayKey.sign(key[3], key[4], message);
                } finally {
                    Bytes.wipe(key[3], key[4]);
                }
                some.add(List.of(key[0], key[1], key[2], made.hashSignature));
            }
            tops.add(some);
        }
        for (Row r : rows) {
            List<Object> some = new ArrayList<>();
            for (Seed s : typed) {
                byte[][] key = s.contact(apps.get(r.app).wallet, r.context);
                byte[] random = Branch.random(), made = Native.sign(key[3], r.change, random);
                Bytes.wipe(key[3], key[4], random);
                if (made == null) throw new Trouble(What.INSIDE, "sign");
                some.add(Arrays.copyOfRange(made, 32, 96));
            }
            all.add(some);
        }
    }

    private byte[] message(int app) {
        List<byte[]> changes = new ArrayList<>();
        for (Row r : rows) if (r.app == app) changes.add(r.change);
        return signed(apps.get(app).wallet, changes);
    }

    /** What is signed for one contact (section 5 for the sentence). */
    private byte[] change(Row r, byte[] key) throws Trouble {
        App a = apps.get(r.app);
        byte[] name = Bytes.ascii(r.context), length = {(byte) name.length};
        if (!isMove()) return Bytes.tagged(TAG + "replace", length, name, ByteBuffer.allocate(4).putInt(a.generation).array(), key);
        List<byte[][]> now = new ArrayList<>();
        for (byte[][] k : a.keys.subList(0, fresh)) now.add(entry(k, r.context));
        String text = "move keys " + Bytes.hex(r.list) + " to " + Bytes.hex(list(threshold, now)) + " everyday "
            + Bytes.hex(Arrays.copyOf(key, 32)) + " hash " + Bytes.hex(Arrays.copyOfRange(key, 32, 64)) + " generation " + a.generation
            + " sequence " + a.sequence;
        return Bytes.tagged(TAG + "message", length, name, Bytes.ascii(text));
    }

    /** The random number for the `i`th signature.  The app that asked works them out too, so it can check that they are in there. */
    private byte[] random(int i) { return Bytes.tagged(TAG + "many-random", random, ByteBuffer.allocate(4).putInt(i).array()); }

    /** The owner's key on the curve for a name (BIP32, four steps that need no private key). */
    static byte[] owner(byte[] chain, byte[] point, String context) throws Trouble {
        for (int i : Branch.words(TAG + "context", context)) {
            byte[] out = Bytes.hmacSha512(chain, ByteBuffer.allocate(37).put(point).putInt(i).array());
            point = Native.added(point, Arrays.copyOf(out, 32));
            if (point == null) throw new Trouble(What.BAD_ANSWER);
            chain = Arrays.copyOfRange(out, 32, 64);
        }
        return Arrays.copyOfRange(point, 1, 33);
    }

    private static byte[] node(byte[] a, byte[] b) {
        // The smaller one goes first. Arrays.compareUnsigned does this too, but only from Android 13 on.
        int i = 0;
        while (i < 31 && a[i] == b[i]) i++;
        boolean first = (a[i] & 0xff) <= (b[i] & 0xff);
        return Bytes.tagged(TAG + "rows-node", first ? a : b, first ? b : a);
    }

    /** What the hash-based signatures are over: the top of a tree with the changes of one wallet. */
    static byte[] signed(long wallet, List<byte[]> changes) {
        List<byte[]> level = new ArrayList<>();
        for (byte[] c : changes) level.add(Bytes.tagged(TAG + "rows-leaf", c));
        while (level.size() > 1) {
            List<byte[]> up = new ArrayList<>();
            for (int i = 0; i < level.size(); i += 2) up.add(i + 1 < level.size() ? node(level.get(i), level.get(i + 1)) : level.get(i));
            level = up;
        }
        return Bytes.tagged(TAG + "rows", ByteBuffer.allocate(4).putInt((int) wallet).array(), level.get(0));
    }

    private static List<Object> commitments(List<byte[]> randoms) {
        List<Object> out = new ArrayList<>();
        for (byte[] r : randoms) out.add(Bytes.tagged("s2c/schnorr/data", r));
        return out;
    }

    private static List<?> list(Map<?, ?> from, String name, int n) throws Trouble {
        List<?> out = (List<?>) from.get(name);
        if (out.size() != n) throw new Trouble(What.BAD_ANSWER);
        return out;
    }

    private static Map<?, ?> next(Object answer, int next) throws Trouble {
        Map<?, ?> m = Device.map(answer);
        if ((Long) m.get("next") != next) throw new Trouble(What.BAD_ANSWER);
        return m;
    }

    /** The exchange, and what the app gets: `keys`, the new everyday key of each row, `tops`, for each wallet and signer the device's
     * part and the hash-based signature, and `rows`, for each row and signer the device's commitment and the signature. */
    Map<String, Object> run(Device d, Map<String, Object> who) throws IOException, Trouble, Device.Refusal {
        List<byte[]> randoms = new ArrayList<>();
        for (int i = 0; i < signers; i++) randoms.add(random(i));
        Map<String, Object> p = params();
        p.putAll(who);
        p.put("ae_host_commitments", commitments(randoms));
        Object reply = d.call("authority_replace_many", p, Device.WAIT_MS);
        boolean done = false;
        try {
            next(reply, 0);
            List<Object> keys = new ArrayList<>(), tops = new ArrayList<>(), all = new ArrayList<>();
            while (keys.size() < rows.size()) {
                int at = keys.size(), n = Math.min(AT_ONCE, rows.size() - at);
                Map<String, Object> ask = new LinkedHashMap<>(Map.of("from", (long) at));
                if (isMove()) {
                    List<Object> lists = new ArrayList<>();
                    for (Row row : rows.subList(at, at + n)) lists.add(row.list);
                    ask.put("lists", lists);
                }
                Map<?, ?> r = next(d.call("authority_many_keys", ask, Device.WAIT_MS), at + n);
                for (Object o : list(r, "keys", n)) {
                    byte[] key = Device.bytes(o, 64);
                    if (!Errand.isPoint(Bytes.join(new byte[] {2}, Arrays.copyOf(key, 32)))) throw new Trouble(What.BAD_ANSWER);
                    Row row = rows.get(keys.size());
                    row.change = change(row, key);
                    keys.add(key);
                }
            }
            tops(d, randoms, tops);
            while (all.size() < rows.size()) rows(d, all);
            done = true;
            Map<String, Object> out = new LinkedHashMap<>(Map.of("keys", keys, "tops", tops, "rows", all));
            if (!typed.isEmpty()) {
                List<Object> typedTops = new ArrayList<>(), typedRows = new ArrayList<>();
                typed(typedTops, typedRows);
                out.put("typed_tops", typedTops);
                out.put("typed_rows", typedRows);
            }
            return out;
        } catch (ClassCastException | NullPointerException | IndexOutOfBoundsException e) {
            throw new Trouble(What.BAD_ANSWER);
        } finally {
            if (!done) d.cancel();      // it waits for the next message of the exchange
        }
    }

    private void tops(Device d, List<byte[]> randoms, List<Object> tops) throws IOException, Trouble, Device.Refusal {
        List<?> parts = list(Device.map(d.call("authority_many_tops", Map.of(), Device.WAIT_MS)), "tops", apps.size());
        List<byte[]> mine = new ArrayList<>();
        for (int a = 0; a < apps.size(); a++) {
            if (((List<?>) parts.get(a)).size() != signers) throw new Trouble(What.BAD_ANSWER);
            for (int i = 0; i < signers; i++) {
                List<?> pair = (List<?>) ((List<?>) parts.get(a)).get(i);
                mine.add(Device.bytes(pair.get(0), 16));
                // it signs with a key that the app that asks doesn't have for this seed
                if (!Arrays.equals(Device.bytes(pair.get(1), 32), apps.get(a).keys.get(i)[2])) throw new Trouble(What.OTHER_SEED);
            }
        }
        Map<?, ?> made = Device.map(d.call("authority_signature", Map.of("ae_host_entropies", randoms), Device.WAIT_MS));
        long pieces = (Long) made.get("hash_signature_parts");
        if (pieces < 1 || pieces > 16 || (Long) made.get("hash_signatures") != mine.size()) throw new Trouble(What.BAD_ANSWER);
        for (int a = 0; a < apps.size(); a++) {
            byte[] message = message(a);
            List<Object> some = new ArrayList<>();
            for (int i = 0; i < signers; i++) {
                long which = (long) a * signers + i;
                byte[][] all = new byte[(int) pieces][];
                for (int k = 0; k < pieces; k++)
                    all[k] = (byte[]) d.call("authority_hash_signature", Map.of("part", (long) k, "signer", which), Device.WAIT_MS);
                byte[] whole = Bytes.join(all), part = mine.get((int) which);
                byte[] random = Bytes.tagged(TAG + "slh-dsa/randomizer", part, randoms.get(i));
                if (whole.length < 16 || !Arrays.equals(Arrays.copyOf(whole, 16), Arrays.copyOf(random, 16))
                    || !Native.hashVerify(apps.get(a).keys.get(i)[2], message, whole)) throw new Trouble(What.BAD_SIGNATURE);
                some.add(List.of(part, whole));
            }
            tops.add(some);
        }
    }

    /** The next portion of rows. */
    private void rows(Device d, List<Object> all) throws IOException, Trouble, Device.Refusal {
        int at = all.size(), n = Math.min(AT_ONCE / signers, rows.size() - at);
        List<byte[]> randoms = new ArrayList<>();
        for (int i = 0; i < n * signers; i++) randoms.add(random((at + 1) * signers + i));
        List<?> points = list(next(d.call("authority_many_rows", Map.of("from", (long) at, "ae_host_commitments", commitments(randoms)),
            Device.WAIT_MS), at), "signer_commitments", n * signers);
        for (Object o : points) if (!Errand.isPoint(Device.bytes(o, 33))) throw new Trouble(What.BAD_ANSWER);
        List<?> made = list(next(d.call("authority_signature", Map.of("ae_host_entropies", randoms), Device.WAIT_MS), at + n),
            "signatures", n * signers);
        for (int r = 0; r < n; r++) {
            Row row = rows.get(at + r);
            List<Object> some = new ArrayList<>();
            for (int i = 0; i < signers; i++) {
                int which = r * signers + i;
                byte[] point = (byte[]) points.get(which), signature = Device.bytes(made.get(which), 64);
                byte[][] key = apps.get(row.app).keys.get(i);
                if (!Exchange.isHonest(point, randoms.get(which), signature) || !Native.verify(owner(key[0], key[1], row.context), row.change, signature))
                    throw new Trouble(What.BAD_SIGNATURE);
                some.add(List.of(point, signature));
            }
            all.add(some);
        }
    }
}
