package org.avilalabs.allodialkey;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.net.Uri;
import android.text.BidiFormatter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.avilalabs.allodialkey.core.Bytes;
import org.avilalabs.allodialkey.core.Sites;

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

    /** Whether it opens links to any site at all, and so shows pages of many. */
    static boolean opensLinks(Context c, String name) {
        for (String scheme : new String[] {"https", "http"}) {
            Intent any = new Intent(Intent.ACTION_VIEW, Uri.parse(scheme + "://any.invalid/"))
                .addCategory(Intent.CATEGORY_BROWSABLE).setPackage(id(name));
            if (!c.getPackageManager().queryIntentActivities(any, PackageManager.MATCH_ALL).isEmpty()) return true;
        }
        return false;
    }

    /** The packages of the browsers here, the one that links usually open in first. */
    static List<String> browsers(Context c) {
        Intent any = new Intent(Intent.ACTION_VIEW, Uri.parse("https://any.invalid/"))
            .addCategory(Intent.CATEGORY_BROWSABLE);
        PackageManager m = c.getPackageManager();
        Set<String> out = new LinkedHashSet<>(), all = new LinkedHashSet<>();
        for (ResolveInfo i : m.queryIntentActivities(any, PackageManager.MATCH_ALL)) all.add(i.activityInfo.packageName);
        ResolveInfo usual = m.resolveActivity(any, PackageManager.MATCH_DEFAULT_ONLY);
        if (usual != null && all.contains(usual.activityInfo.packageName)) out.add(usual.activityInfo.packageName);
        out.addAll(all);
        return new ArrayList<>(out);
    }

    /** Its package. */
    static String id(String name) { return name.split(" ")[0]; }

    /** What it calls itself, which can be anything: its package has to be shown too. */
    static String label(Context c, String name) {
        try {
            PackageManager m = c.getPackageManager();
            String label = Sites.plain(m.getApplicationLabel(m.getApplicationInfo(id(name), 0)).toString(), 40);
            return label.isEmpty() ? id(name) : BidiFormatter.getInstance().unicodeWrap(label);
        } catch (PackageManager.NameNotFoundException e) {
            return id(name);
        }
    }
}
