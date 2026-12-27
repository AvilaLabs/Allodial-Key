package org.avilalabs.allodialkey;

import android.content.Intent;
import android.net.Uri;
import android.provider.Settings;
import android.view.autofill.AutofillManager;

import org.avilalabs.allodialkey.core.Trouble;

/** Whether Android asks this app for passwords. */
final class Filling {
    static final int NONE = 0, OFF = 1, ON = 2;     // NONE: this phone cannot

    private Filling() { }

    static int state(MainActivity on) {
        AutofillManager m = on.getSystemService(AutofillManager.class);
        return m == null || !m.isAutofillSupported() ? NONE : m.hasEnabledAutofillServices() || chosen(on) ? ON : OFF;
    }

    /** The manager only says so once a field was filled since this app was last updated; the setting always does. */
    private static boolean chosen(MainActivity on) {
        try {
            String s = Settings.Secure.getString(on.getContentResolver(), "autofill_service");
            return s != null && s.startsWith(on.getPackageName() + "/");
        } catch (SecurityException e) {     // not for apps to read on this Android
            return false;
        }
    }

    /** Android asks; MainActivity hears how it went. */
    static void turnOn(MainActivity on) {
        try {
            on.startActivityForResult(new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                Uri.parse("package:" + on.getPackageName())), MainActivity.FILL);
        } catch (android.content.ActivityNotFoundException e) {
            on.top().trouble(new Trouble(Trouble.What.INSIDE, e.toString()));
        }
    }
}
