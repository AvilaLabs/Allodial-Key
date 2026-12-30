package org.avilalabs.allodialkey;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import java.util.List;

import org.avilalabs.allodialkey.core.SignIn;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** A site asks the key to sign in, or to make an account.  The answer goes to that site's own address, in a browser that the person sees the
 * name of: whoever gets it can sign in, and Android does not say for sure which app the question came from. */
final class Asked extends Page {
    private final SignIn asked;

    Asked(MainActivity on, SignIn asked) {
        super(on);
        this.asked = asked;
    }

    @Override void draw() {
        title(on.getString(asked.isNew ? R.string.sign_up : R.string.sign_in, asked.context));
        if (asked.isNew) {
            boolean device = Vault.keep.hasDevice();
            if (!device && !Vault.keep.hasOneSeed()) {
                say(on.words(new Trouble(What.SEVERAL_SEEDS)), R.color.red, 12);
                pill(Look.Pill.FULL, R.string.back, 28, () -> on.leave(this));
                return;
            }
            say(on.getText(device ? R.string.sign_up_device : R.string.sign_up_words));
            say(on.getString(R.string.sign_up_number, Vault.keep.generation()), R.color.mid, 12);
            say(on.getText(R.string.sign_up_soon), R.color.mid, 12);
        } else {
            say(on.getText(R.string.sign_in_text));
        }
        if (asked.context.split(":")[0].endsWith(".onion")) say(on.getText(R.string.sign_in_onion), R.color.mid, 10);
        List<String> browsers = Apps.browsers(on);
        if (browsers.size() == 1) {
            String app = browsers.get(0);
            pill(Look.Pill.FULL, asked.isNew ? R.string.go_on : R.string.sign_in_yes, 28, () -> answer(app));
            small(on.getString(R.string.sign_in_back, Apps.label(on, app)), R.color.dim, 10);
        } else if (!browsers.isEmpty()) {
            heading(R.string.sign_in_which, 24);
            say(on.getText(R.string.sign_in_which_text), R.color.mid, 2);
            for (String app : browsers) {
                pill(Look.Pill.SOFT, Apps.label(on, app), 16, () -> answer(app));
                small(app, R.color.dim, 4);
            }
        }
        pill(Look.Pill.PLAIN, R.string.cancel, 10, () -> on.leave(this));
    }

    private void answer(String app) {
        if (!asked.isNew) {
            try {
                open(app, Vault.keep.signIn(asked));
            } catch (Trouble t) {
                trouble(t);
            }
            return;
        }
        String[] got = {null};
        Runnable then = () -> open(app, got[0]);
        if (!Vault.keep.hasDevice()) on.go(Without.Words.forAccount(on, asked, got, then));
        else on.go(new Cable(on, R.string.sign_up_why, R.string.hand_approve, (k, d, other, over) -> { if (got[0] == null) got[0] = k.signUp(d, asked); }, then));
    }

    private void open(String app, String address) {
        try {
            Uri at = Uri.parse(address);
            on.startActivity(new Intent(Intent.ACTION_VIEW, at).addCategory(Intent.CATEGORY_BROWSABLE).setPackage(app));
            on.leave(this);
        } catch (ActivityNotFoundException | SecurityException e) {
            trouble(new Trouble(What.NO_BROWSER));
        }
    }
}
