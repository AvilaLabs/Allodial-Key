package org.avilalabs.allodialkey.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.avilalabs.allodialkey.TcpLine;
import org.avilalabs.allodialkey.core.Trouble.What;

/** Against the software device, with a computer beside it (python_side.py computer): test.sh device. */
public final class OnDevice {
    static byte[] whole(Path dir, String name) throws Exception {
        Pieces p = new Pieces();
        List<Path> pictures = new ArrayList<>();
        try (java.util.stream.Stream<Path> s = Files.list(dir)) {
            s.filter(f -> f.getFileName().toString().matches(name + "-.*gray")).sorted().forEach(pictures::add);
        }
        for (Path f : pictures) {
            byte[] b = Files.readAllBytes(f);
            int size = java.nio.ByteBuffer.wrap(b).getInt();
            p.take(new String(Native.readCode(java.util.Arrays.copyOfRange(b, 4, b.length), size, size),
                StandardCharsets.ISO_8859_1));
        }
        return p.whole();
    }

    private static void keep(Keep k, Path dir, String name) throws Exception {
        Files.write(dir.resolve(name + ".list"), k.sealedList());
        Files.write(dir.resolve(name + ".secrets"), k.secrets());
        Files.write(dir.resolve(name + ".synced"), k.synced().write());
    }

    private static Keep kept(Path dir, String name) throws Exception {
        Keep k = Keep.read(Files.readAllBytes(dir.resolve(name + ".secrets")));
        k.load(Files.readAllBytes(dir.resolve(name + ".list")));
        k.synced(Files.readAllBytes(dir.resolve(name + ".synced")));
        return k;
    }

    private static Sites.Entry of(Keep k, String site) {
        for (Sites.Entry e : k.sites().shown()) if (e.site.equals(site)) return e;
        return null;
    }

    private static Trouble spoken(Main.Act a) throws Exception {
        try {
            a.run();
            throw new AssertionError("nothing went wrong");
        } catch (Device.Refusal e) {
            return Device.spoken(e);
        }
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        int port = Integer.parseInt(args[1]);
        if (args[2].equals("first")) first(dir, port);
        else second(dir, port);
        System.out.println("ok      device, " + args[2] + " (" + Main.checks + ")");
    }

    private static void first(Path dir, int port) throws Exception {
        int[] asked = {0};
        byte[] pairing = whole(dir, "pairing");
        Keep phone = Keep.of(Pairing.read(pairing)), tablet = Keep.of(Pairing.read(pairing));
        Main.same(phone.missing(), 1, "the everyday key to ask for");
        try (Device d = new Device(new TcpLine("127.0.0.1", port))) {
            Main.same(spoken(() -> d.everyday(1)).what, What.LOCKED_ITSELF, "a locked device gives nothing");
            Main.same(spoken(() -> d.getList(null)).what, What.LOCKED_ITSELF, "nor its list");
            Main.same(spoken(() -> d.putList(new byte[9], new byte[32])).what, What.LOCKED_ITSELF, "nor takes one");
            // a phone the device does not know: no PIN is asked for, and it is still there for others
            Main.trouble(What.NOT_OURS, () -> d.open(new byte[16], new byte[32], () -> { }));
        }
        try (Device d = new Device(new TcpLine("127.0.0.1", port))) {
            phone.unlock(d, () -> asked[0]++);
            phone.fetchPaired(d, false, false);
            Main.same(phone.sync(d, false, false, () -> asked[0]++), 4, "sites on the device");
            phone.unlock(d, () -> asked[0]++);        // unlocked already
            Main.same(asked[0], 1, "the PIN is asked for once");
            for (String line : Files.readAllLines(dir.resolve("want.txt"))) {
                String[] w = line.split(" ");
                boolean before = w[1].equals("before");
                Sites.Entry e = of(phone, w[0]);
                Main.same((before ? e.before : e.now).device ? phone.devicePassword(d, e, before)
                    : phone.password(e, before), w[2], line);
            }
            passkeys(phone, d, dir);
            Main.trouble(What.REFUSED, () -> {
                throw spoken(() -> d.passwordKey("shop.example", 0, true, 1));      // it has no old seed
            });

            // two phones, changed apart
            tablet.fetchPaired(d, false, false);
            Main.same(tablet.sync(d, false, false, () -> asked[0]++), 4, "the other phone");
            phone.add("phone.example", "", false);
            phone.add("both.example", "", false);
            tablet.add("both.example", "", false);
            tablet.sites().done(of(tablet, "forum.example").id);
            tablet.sites().remove(of(tablet, "mail.example").id);
            Main.same(phone.sync(d, false, false, () -> asked[0]++), 0, "the first puts its own there");
            Main.same(tablet.sync(d, false, false, () -> asked[0]++), 1, "the second takes that");
            Main.same(phone.sync(d, false, false, () -> asked[0]++), 2, "and the first what the second did");
            Main.same(Main.json(phone.sites()), Main.json(tablet.sites()), "the same");
            Main.same(asked[0], 1, "nobody was asked for anything");
            keep(phone, dir, "phone");
            keep(tablet, dir, "tablet");

            // a put cut off half way leaves the old one, and one for another list is refused
            byte[] there = d.getList(null).raw, large = new byte[20000];
            Main.check(d.putList(large, new byte[32]) == null, "the list has changed");
            Main.same(spoken(() -> d.call("authority_put_list", Main.map("was", Bytes.sha256(there), "size", 5000,
                "hash", new byte[32], "part", 1, "data", new byte[2048]), 20_000)).what, What.REFUSED, "not from the middle");
            Main.same(d.call("authority_put_list", Main.map("was", Bytes.sha256(there), "size", 5000, "hash",
                new byte[32], "part", 0, "data", new byte[2048]), 20_000), true, "begun");
        }
        try (Device d = new Device(new TcpLine("127.0.0.1", port))) {
            phone.unlock(d, () -> { });
            Main.check(d.getList(phone.synced().device).raw == null, "still the old one");
            byte[] most = new byte[Device.LIST_MAX], hash = d.getList(null).hash, kept = d.getList(null).raw;
            new java.util.Random(3).nextBytes(most);
            hash = d.putList(most, hash);
            Main.check(java.util.Arrays.equals(d.getList(null).raw, most), "the longest there can be");
            Main.same(spoken(() -> d.putList(new byte[Device.LIST_MAX + 1], Bytes.sha256(most))).what, What.REFUSED,
                "one more is too long");
            d.putList(kept, hash);
        }
        // a request that is damaged on the way is refused by its checksum and sent again
        TcpLine line = new TcpLine("127.0.0.1", port);
        boolean[] once = {false};
        Line hurt = new Line() {
            @Override public void write(byte[] b) throws java.io.IOException {
                b = b.clone();
                if (!once[0]) b[b.length - 3] ^= 1;
                once[0] = true;
                line.write(b);
            }

            @Override public byte[] read(int millis) throws java.io.IOException { return line.read(millis); }

            @Override public void close() { line.close(); }
        };
        try (Device x = new Device(hurt)) {
            Main.check(!x.marks().now.isEmpty(), "a damaged request");
            x.call("logout", null, 10_000);
        }
    }

    /** One for each of two accounts at a site, and a sign-in, which python_side.py checks.  They go again: the computer's list
     * has to be as it was for what follows. */
    private static void passkeys(Keep k, Device d, Path dir) throws Exception {
        Address a = new Address(Files.newInputStream(Path.of("assets/public_suffix_list.dat")));
        String make = "{\"challenge\":\"AAAA\",\"rp\":{\"id\":\"keys.example\"},\"user\":{\"id\":\"AQ\",\"name\":\"me\"},\"pubKeyCredParams\":[{\"alg\":-7}],\"excludeCredentials\":[%s]}",
            use = "{\"challenge\":\"AAAA\",\"rpId\":\"keys.example\",\"allowCredentials\":[%s]}", none = "{\"type\":\"public-key\",\"id\":\"" + "A".repeat(43) + "\"}";
        PasskeyRequest one = PasskeyRequest.read(true, String.format(make, none), "https://keys.example", null, a);
        String made = k.makePasskey(d, one), id = (String) Sites.map(Json.read(Main.utf8(made))).get("id");
        Sites.Passkey mine = k.sites().passkeysAt("keys.example").get(0);
        Main.same(mine.login, "me", "it is in the list");
        PasskeyRequest again = PasskeyRequest.read(true, String.format(make, none.replace("A".repeat(43), id)), "https://keys.example", null, a);
        Main.check(k.hasPasskey(again, true) && !k.hasPasskey(again, false) && !k.hasPasskey(one, true), "and known there");
        Main.same(k.makePasskey(d, again), null, "no second one for the same account");
        PasskeyRequest in = PasskeyRequest.read(false, String.format(use, ""), "https://keys.example", null, a),
            named = PasskeyRequest.read(false, String.format(use, none + "," + none.replace("A".repeat(43), id)), "https://keys.example", null, a),
            strange = PasskeyRequest.read(false, String.format(use, none), "https://keys.example", null, a);
        Files.write(dir.resolve("passkeys.txt"), List.of(made, k.usePasskey(d, in, List.of(mine)), k.usePasskey(d, named, List.of())));
        Main.trouble(What.NO_PASSKEY, () -> k.usePasskey(d, strange, List.of()));
        Main.trouble(What.NO_PASSKEY, () -> k.usePasskey(d, in, List.of()));
        k.sites().removePasskey(mine.id);

        // without the device, which can't use what comes of it
        String weak = k.makePasskey(one), other = (String) Sites.map(Json.read(Main.utf8(weak))).get("id");
        Sites.Passkey e = k.sites().passkeysAt("keys.example").get(0);
        PasskeyRequest its = PasskeyRequest.read(false, String.format(use, none.replace("A".repeat(43), other)), "https://keys.example", null, a);
        Main.check(!e.device && k.hasPasskey(PasskeyRequest.read(true, String.format(make, none.replace("A".repeat(43), other)), "https://keys.example", null, a), false),
            "it is in the list");
        Files.write(dir.resolve("everyday-passkeys.txt"), List.of(weak, k.usePasskey(in, e)));
        Main.trouble(What.NO_PASSKEY, () -> k.usePasskey(d, its, List.of()));
        k.sites().removePasskey(e.id);
    }

    /** New keys for forty people in three apps.  python_side.py puts the rows together and reads them as a contact does. */
    private static void many(Device d, int seeds, Path dir) throws Exception {
        List<Object> signers = seeds == 1 ? List.of(1L) : List.of(3L, 1L), names = new ArrayList<>(), wallets = new ArrayList<>();
        for (int i = 0; i < 40; i++) names.add(List.of(String.format("p%03d/3sz27b3v", i), 1L + i % 7));
        java.io.File file = dir.resolve("asked-many").toFile();
        for (long w : new long[] {Many.CHAT, Many.PAY, Many.FILE}) {
            List<Object> keys = new ArrayList<>();
            for (Object slot : signers) {
                java.util.Map<?, ?> r = Device.map(d.call("authority_get_watchonly", java.util.Map.of("wallet", w, "slot", slot), Device.WAIT_MS));
                keys.add(List.of(r.get("chain_code"), r.get("pubkey"), r.get("hash_owner")));
            }
            wallets.add(Main.map("wallet", w, "generation", 3L, "keys", keys));
        }
        byte[] request = Main.request("authority_replace_many", "names", names, "wallets", wallets, "random", Branch.random(), "signers", signers);
        byte[] answer = Errand.read(Errand.MESSAGES, 1, "device", null, null, request).ask(d, new Asked(file));
        Main.same(Bytes.hex(Errand.read(Errand.MESSAGES, 1, "device", null, null, request).ask(d, new Asked(file))), Bytes.hex(answer), "again");
        Files.write(dir.resolve("many.txt"), List.of(Bytes.hex(request) + " " + Bytes.hex(answer)));
        // the same random number for something else, and the same key for people who have it already
        java.util.Map<?, ?> p = (java.util.Map<?, ?>) ((java.util.Map<?, ?>) Cbor.decode(request)).get("params");
        Main.trouble(What.USED_RANDOM, () -> Errand.read(Errand.MESSAGES, 1, "device", null, null, Main.request("authority_replace_many", "names",
            names.subList(0, 39), "wallets", wallets, "random", p.get("random"), "signers", signers)).check(new Asked(file)));
        Main.trouble(What.OLD_NUMBER, () -> Errand.read(Errand.MESSAGES, 1, "device", null, null, Main.request("authority_replace_many", "names", names,
            "wallets", wallets, "random", Branch.random(), "signers", signers)).check(new Asked(file)));
        moved(d, seeds, dir);
        // keys that aren't the device's own.  It is told to stop then, and this connection is of no more use
        java.util.Map<String, Object> other = new java.util.LinkedHashMap<>();
        ((java.util.Map<?, ?>) wallets.get(0)).forEach((k, v) -> other.put((String) k, v));
        List<Object> changed = new ArrayList<>();
        for (Object k : (List<?>) other.get("keys")) changed.add(List.of(((List<?>) k).get(0), ((List<?>) k).get(1), new byte[32]));
        other.put("keys", changed);
        other.put("generation", 4L);
        Main.trouble(What.OTHER_SEED, () -> Errand.read(Errand.MESSAGES, 1, "device", null, null, Main.request("authority_replace_many", "names",
            List.of(List.of("ben/3sz27b3v", 1L)), "wallets", List.of(other), "random", Branch.random(), "signers", signers)).ask(d, new Asked(file)));
    }

    /** Contacts who have two other seeds, both of which have to sign.  Their words are typed into the phone. */
    private static void moved(Device d, int seeds, Path dir) throws Exception {
        List<Object> names = List.of(List.of("ana/3sz27b3v", 5L), List.of("ben/3sz27b3v", 1L)), wallets = new ArrayList<>(), had = new ArrayList<>();
        for (long w : new long[] {Many.CHAT, Many.FILE}) {
            List<Object> keys = new ArrayList<>();
            for (long slot = 1; slot <= seeds; slot++) {
                java.util.Map<?, ?> r = Device.map(d.call("authority_get_watchonly", java.util.Map.of("wallet", w, "slot", slot), Device.WAIT_MS));
                keys.add(List.of(r.get("chain_code"), r.get("pubkey"), r.get("hash_owner")));
            }
            wallets.add(Main.map("wallet", w, "generation", 1L, "sequence", 2L, "keys", keys));
        }
        List<String> words = Seed.list(Files.readAllBytes(dir.resolve("list.txt")));
        List<Seed> old = new ArrayList<>();
        for (String line : Files.readAllLines(dir.resolve("old_words.txt"))) old.add(Seed.of(java.util.Arrays.stream(line.split(" ")).mapToInt(words::indexOf).toArray(), words));
        for (String line : Files.readAllLines(dir.resolve("had.txt"))) {
            List<Object> owners = new ArrayList<>();
            String[] w = line.split(" ");
            for (int i = 0; i < w.length; i += 2) owners.add(List.of(Bytes.unhex(w[i], 32), Bytes.unhex(w[i + 1], 32)));
            had.add(List.of(2L, owners));
        }
        byte[] request = Main.request("authority_replace_many", "names", names, "wallets", wallets, "random", Branch.random(), "move", true,
            "threshold", seeds == 1 ? 1L : 2L, "had", had);
        Errand e = Errand.read(Errand.MESSAGES, 1, "device", null, null, request);
        Asked asked = new Asked(dir.resolve("asked-moved").toFile());
        Main.same(e.many.wants(), 2, "both have to be typed in");
        Main.trouble(What.WORDS_MISSING, () -> e.ask(d, asked));
        e.many.type(old.get(0));
        Main.trouble(What.WORDS_NOT_OLD, () -> e.many.type(old.get(0)));
        e.many.type(old.get(1));
        for (Seed s : old) s.close();       // as the page does
        byte[] answer = e.ask(d, asked);
        Files.write(dir.resolve("moved.txt"), List.of(Bytes.hex(request) + " " + Bytes.hex(answer)));
        e.many.forget();
        Main.same(e.many.wants(), 2, "the words are forgotten");
    }

    /** After the computer took in what the phones did, added to it and replaced the everyday key. */
    private static void second(Path dir, int port) throws Exception {
        String want = new String(Files.readAllBytes(dir.resolve("again.json")), StandardCharsets.UTF_8);
        int[] asked = {0};
        try (Device d = new Device(new TcpLine("127.0.0.1", port))) {
            for (String name : new String[] {"phone", "tablet"}) {
                Keep k = kept(dir, name);
                Main.same(k.state(), Synced.State.SAME, "as far as it knows");
                k.unlock(d, () -> { });
                int n = k.sync(d, false, false, () -> asked[0]++);
                Main.check(n == 1 || n == 2, "the computer's own site, and a later date for the one added on both");
                Main.check(k.generation() == 2 && k.unkept(), "and the newer key");
                Main.same(Main.json(k.sites()), want, "as on the computer");
                Main.same(k.sync(d, false, false, () -> asked[0]++), 0, "nothing more");
                k.fetchKey(d, new Sites.How(false, Passwords.Style.LONG, 0, 0, 1, Passwords.keyId(d.everyday(0).subList(0, 1))));
                Main.same(k.generation(), 2, "the newer key is used");
            }
            Main.same(asked[0], 2, "one approval each");

            // Messages has the device sign: python_side.py looks at it as that app does
            int seeds = d.marks().now.size(), generation = 4;
            List<String> out = new ArrayList<>();
            java.io.File file = dir.resolve("asked").toFile();
            for (List<Integer> signers : seeds == 1 ? List.of(List.of(1)) : List.of(List.of(1, 3), List.of(2, 3), List.of(1, 2)))
                for (boolean replace : new boolean[] {false, true}) {
                    byte[] request = Main.request(replace ? "authority_replace" : "authority_sign", "wallet", Errand.CHAT, "context", Main.BEN, "signers", signers,
                        "entropies", Main.randoms(signers.size()), replace ? "generation" : "message", replace ? (Object) (++generation) : Main.PROVE);
                    byte[] answer = Errand.read(Errand.MESSAGES, 1, "device", null, null, request).ask(d, new Asked(file));
                    out.add(Bytes.hex(request) + " " + Bytes.hex(answer));
                    // the device is free again, and signs the same once more
                    Main.same(Bytes.hex(Errand.read(Errand.MESSAGES, 1, "device", null, null, request).ask(d, new Asked(file))), Bytes.hex(answer), "again");
                }
            for (int slot = 1; slot <= seeds; slot++) {
                byte[] request = Main.request("authority_get_watchonly", "wallet", Errand.CHAT, "slot", slot);
                out.add(Bytes.hex(request) + " " + Bytes.hex(Errand.read(Errand.MESSAGES, 1, "device", null, null, request).ask(d, new Asked(file))));
            }
            Files.write(dir.resolve("signed.txt"), out);
            many(d, seeds, dir);
        }
        try (Device d = new Device(new TcpLine("127.0.0.1", port))) {
            kept(dir, "phone").unlock(d, () -> { });
            Main.check(!d.marks().now.isEmpty(), "the device is free again");
        }
    }
}
