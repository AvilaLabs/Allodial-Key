package org.avilalabs.allodialkey.core;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.avilalabs.allodialkey.core.Trouble.What;

/** What Messages had signed on this phone: which random numbers it used, for which request, and the number of the last
 * everyday key each contact was told of.  The file has hashes and those last numbers, no name and no text. */
public final class Asked {
    private final File file;
    private final Map<String, String> requests = new HashMap<>();       // by random number
    private final Map<String, Integer> last = new HashMap<>();          // by context

    public Asked(File file) throws Trouble {
        this.file = file;
        try {
            if (!file.exists()) return;
            for (String line : new String(Files.readAllBytes(file.toPath()), StandardCharsets.US_ASCII).split("\n")) {
                String[] w = line.split(" ");       // one that was cut short when the phone went off fits neither
                if (w.length == 3 && w[0].equals("random") && (w[1] + w[2]).matches("[0-9a-f]{128}"))
                    requests.put(w[1], w[2]);
                if (w.length == 4 && w[0].equals("replaced") && w[1].matches("[0-9a-f]{64}") && w[2].matches("[0-9]{1,4}")
                    && w[3].equals(".")) last.merge(w[1], Integer.parseInt(w[2]), Math::max);
            }
        } catch (IOException e) {
            throw new Trouble(What.INSIDE, e.toString());
        }
    }

    private static String name(byte[] of) { return Bytes.hex(Bytes.sha256(of)); }

    private void write(String lines) throws Trouble {
        try (FileOutputStream out = new FileOutputStream(file, true)) {
            out.write(Bytes.ascii("\n" + lines));       // whatever the last line looks like
            out.getFD().sync();
        } catch (IOException e) {
            throw new Trouble(What.INSIDE, e.toString());
        }
    }

    /** Whether it may be asked for.
     *
     * The same random numbers may come again with the same request, and must: if the cable came out halfway, asking again
     * with new ones would let a dishonest device break off again and again until it likes the signature it gets, and hide
     * something in that choice.  With another request they are refused, because the device has heard them already and
     * could choose its own part to go with them. */
    synchronized void check(List<?> randoms, byte[] request, Statement s) throws Trouble {
        String now = name(request);
        boolean again = false;
        for (Object r : randoms) {
            String was = requests.get(name((byte[]) r));
            if (was != null && !was.equals(now)) throw new Trouble(What.USED_RANDOM);
            again |= was != null;
        }
        Integer before = s.isReplace() ? last.get(name(Bytes.ascii(s.context))) : null;
        if (before != null && (s.generation < before || s.generation == before && !again))
            throw new Trouble(What.OLD_NUMBER);
    }

    /** Before the device hears of it. */
    synchronized void take(List<?> randoms, byte[] request, Statement s) throws Trouble {
        check(randoms, request, s);
        String now = name(request);
        StringBuilder lines = new StringBuilder();
        for (Object r : randoms) {
            String of = name((byte[]) r);
            if (!requests.containsKey(of)) lines.append("random " + of + " " + now + "\n");
        }
        if (lines.length() > 0) write(lines.toString());
        for (Object r : randoms) requests.put(name((byte[]) r), now);
    }

    /** It was signed. */
    synchronized void done(Statement s) throws Trouble {
        if (!s.isReplace()) return;
        String of = name(Bytes.ascii(s.context));
        write("replaced " + of + " " + s.generation + " .\n");
        last.merge(of, s.generation, Math::max);
    }
}
