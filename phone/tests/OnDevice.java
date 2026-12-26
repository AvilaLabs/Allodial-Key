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

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        int port = Integer.parseInt(args[1]);
        int[] asked = {0};
        Keep phone = Keep.of(Pairing.read(whole(dir, "pairing")));
        byte[] list = whole(dir, "list");
        Main.same(phone.missing(), 1, "the everyday key to ask for");
        try (Device d = new Device(new TcpLine("127.0.0.1", port))) {
            try {
                d.everyday(1);
                Main.check(false, "a locked device gives nothing");
            } catch (Device.Refusal e) {
                Main.same(Device.spoken(e).what, What.LOCKED_ITSELF, "locked");
            }
            // a phone the device does not know: no PIN is asked for, and it is still there for others
            Main.trouble(What.NO_SECRET, () -> d.open(new byte[16], new byte[32], () -> { }));
        }
        try (Device d = new Device(new TcpLine("127.0.0.1", port))) {
            phone.unlock(d, () -> asked[0]++);
            phone.fetchKey(d, phone.missing(), false);
            Main.same(phone.merge(list), 4, "sites in the list");
            phone.unlock(d, () -> asked[0]++);        // unlocked already
            Main.same(asked[0], 1, "the PIN is asked for once");
            for (String line : Files.readAllLines(dir.resolve("want.txt"))) {
                String[] w = line.split(" ");
                boolean before = w[1].equals("before");
                for (Sites.Entry e : phone.sites().shown()) {
                    if (!e.site.equals(w[0])) continue;
                    String got = (before ? e.before : e.now).device ? phone.devicePassword(d, e, before)
                        : phone.password(e, before);
                    Main.same(got, w[2], line);
                }
            }
            phone.fetchKey(d, 2, false);
            phone.fetchKey(d, 0, false);
            Main.same(phone.generation(), 2, "the newer key is used");
            Main.trouble(What.REFUSED, () -> {
                try {
                    d.passwordKey("shop.example", 0, true);      // it has no old seed
                } catch (Device.Refusal e) {
                    throw Device.spoken(e);
                }
            });
            Keep read = Keep.read(phone.secrets());
            read.load(phone.sealedList());
            Main.same(read.sites().shown().size(), 4, "kept");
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
        try (Device x = new Device(hurt)) { Main.check(!x.marks().now.isEmpty(), "a damaged request"); }
        System.out.println("ok      device (" + Main.checks + ")");
    }
}
