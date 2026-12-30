package org.avilalabs.allodialkey;

import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import java.util.HashSet;
import java.util.Set;

import org.avilalabs.allodialkey.core.Bytes;
import org.avilalabs.allodialkey.core.Errand;

/** The apps from the maker of this one, told by their name and by being signed with the same certificate, as they tell this
 * one.  No certificate has to be written down for that, and a test build only knows others with its own key. */
final class Kin {
    private Kin() { }

    /** The app that waits for this activity's result, or null if it is none of them or Android does not say which it is. */
    static String caller(Activity a) {
        String name = a.getCallingPackage();
        return name != null && Errand.isKin(name, signers(a, a.getPackageName()), signers(a, name)) ? name : null;
    }

    /** Who has signed what is installed now.  Certificates that were replaced do not count. */
    private static Set<String> signers(Context c, String app) {
        Set<String> all = new HashSet<>();
        try {
            PackageInfo i = c.getPackageManager().getPackageInfo(app, PackageManager.GET_SIGNING_CERTIFICATES);
            if (i.signingInfo != null) for (Signature s : i.signingInfo.getApkContentsSigners()) all.add(Bytes.hex(Bytes.sha256(s.toByteArray())));
        } catch (PackageManager.NameNotFoundException e) {      // then none
        }
        return all;
    }
}
