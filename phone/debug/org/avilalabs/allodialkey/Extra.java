package org.avilalabs.allodialkey;

import android.content.Intent;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;

import org.avilalabs.allodialkey.core.Line;

/** For tests: the software device in place of the cable, pictures in place of the camera, and screenshots. */
final class Extra {
    // the test's own page in place of a browser, signed by this build's key
    static final String BROWSER = "org.avilalabs.allodialkey.testpage";
    private static String host, codes;

    private Extra() { }

    /** am start ... --es device HOST:PORT --es codes DIRECTORY/NAME */
    static void hear(Intent i) {
        if (i.hasExtra("device")) host = i.getStringExtra("device");
        if (i.hasExtra("codes")) codes = i.getStringExtra("codes");
    }

    static boolean pictures() { return true; }

    /** adb logcat -s allodialkey */
    static void opened(long millis) { android.util.Log.i("allodialkey", "opening the code of the computer took " + millis + " ms"); }

    static Line line() throws IOException {
        if (host == null || host.isEmpty()) return null;
        String[] at = host.split(":");
        return new TcpLine(at[0], Integer.parseInt(at[1]));
    }

    /** The n-th picture, over and over, and its size on a side as 4 bytes.  Null if the camera is to be used. */
    static byte[][] code(int n) {
        if (codes == null || codes.isEmpty()) return null;
        try {
            File name = new File(codes);
            File[] all = name.getParentFile().listFiles((d, f) -> f.startsWith(name.getName() + "-"));
            Arrays.sort(all);
            byte[] b = Files.readAllBytes(all[n % all.length].toPath());
            return new byte[][] {Arrays.copyOfRange(b, 4, b.length), Arrays.copyOf(b, 4)};
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }
}
