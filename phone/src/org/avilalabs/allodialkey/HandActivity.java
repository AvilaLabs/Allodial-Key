package org.avilalabs.allodialkey;

import android.content.Intent;
import android.os.Bundle;

import org.avilalabs.allodialkey.core.Errand;
import org.avilalabs.allodialkey.core.Trouble;

/** What Allodial Drive or Messages asks for, in front of that app.  It gets the answer as this activity's result, which only
 * the app that started it can get.  Whoever has no key on this phone yet sets it up here first. */
public final class HandActivity extends MainActivity {
    private static int there;       // how many of these are open
    private Errand errand;
    private String app;
    private Trouble bad;

    static boolean isThere() { return there > 0; }

    @Override protected void onCreate(Bundle b) {
        there++;
        setResult(RESULT_CANCELED);
        app = Kin.caller(this);
        if (app == null) {
            super.onCreate(null);
            finish();
            return;
        }
        try {
            Intent i = getIntent();
            errand = read(i);
            errand.check(Vault.asked(this));
        } catch (Trouble t) {
            bad = t;
        } catch (RuntimeException e) {      // something in it that cannot even be unpacked
            bad = new Trouble(Trouble.What.NOT_FOR_THIS);
        }
        super.onCreate(b);
    }

    private Errand read(Intent i) throws Trouble {
        if ("lock".equals(i.getStringExtra("action")))
            return Errand.file(app, i.getIntExtra("version", 0), i.getByteArrayExtra("to"), i.getByteArrayExtra("id"), i.getStringExtra("label"),
                i.getIntExtra("seeds", 0), i.getBooleanExtra("old", false));
        return Errand.read(app, i.getIntExtra("version", 0), i.getStringExtra("action"), i.getByteArrayExtra("to"),
            i.getIntArrayExtra("earlier"), i.getByteArrayExtra("request"));
    }

    @Override protected void onDestroy() {
        there--;
        if (errand != null && errand.many != null) errand.many.forget();
        super.onDestroy();
    }

    /** Nothing before the question is known to be a proper one. */
    @Override void start() {
        if (isFinishing()) return;
        if (bad != null) only(new Handed.Bad(this, bad));
        else super.start();
    }

    @Override void home() { go(new Handed(this, errand, app)); }

    /** The app may have been replaced while the page was open, so it is looked at again. */
    void answer(byte[] answer) {
        if (app.equals(Kin.caller(this))) setResult(RESULT_OK, new Intent().putExtra("answer", answer));
        finish();
    }
}
