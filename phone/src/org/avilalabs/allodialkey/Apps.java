package org.avilalabs.allodialkey;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;

import org.avilalabs.allodialkey.core.Bytes;

/** Other apps, known by their package and the certificate they are signed with, and never by the name they give. */
final class Apps {
    // package and SHA-256 of the certificate.  Only what was read from a browser that came from its maker belongs here
    private static final String[][] BROWSERS = {
        // as in Google's own system image
        {"com.android.chrome", "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"},
    };

    private Apps() { }

    /** "package certificate", or null if it cannot be told for sure. */
    static String name(Context c, String app) {
        try {
            PackageInfo i = c.getPackageManager().getPackageInfo(app, PackageManager.GET_SIGNING_CERTIFICATES);
            Signature[] all = i.signingInfo == null || i.signingInfo.hasMultipleSigners() ? null
                : i.signingInfo.getApkContentsSigners();
            return all == null || all.length != 1 ? null : app + " " + Bytes.hex(Bytes.sha256(all[0].toByteArray()));
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        }
    }

    /** Whether what this app says about the page it shows can be believed. */
    static boolean isBrowser(Context c, String name) {
        for (String[] b : BROWSERS) if (name.equals(b[0] + " " + b[1])) return true;
        String own = name(c, c.getPackageName());
        return !Extra.BROWSER.isEmpty() && own != null && name.equals(Extra.BROWSER + " " + own.split(" ")[1]);
    }

    /** What the person knows it by, with the package, since any app can call itself anything. */
    static String label(Context c, String name) {
        String app = name.split(" ")[0];
        try {
            PackageManager m = c.getPackageManager();
            String label = m.getApplicationLabel(m.getApplicationInfo(app, 0)).toString().replaceAll("\\s+", " ");
            return (label.length() > 40 ? label.substring(0, 40) : label) + " (" + app + ")";
        } catch (PackageManager.NameNotFoundException e) {
            return app;
        }
    }
}
