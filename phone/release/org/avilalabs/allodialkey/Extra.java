package org.avilalabs.allodialkey;

import android.content.Intent;
import org.avilalabs.allodialkey.core.Line;

/** What a debug build has besides, for tests: here, nothing. */
final class Extra {
    static final String BROWSER = "";

    private Extra() { }

    static void hear(Intent i) { }

    static boolean pictures() { return false; }

    static void opened(long millis) { }

    static Line line() { return null; }

    static byte[][] code(int n) { return null; }
}
