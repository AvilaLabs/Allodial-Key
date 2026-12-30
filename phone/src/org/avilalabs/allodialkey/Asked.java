package org.avilalabs.allodialkey;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import java.util.List;

import org.avilalabs.allodialkey.core.SignIn;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** A site asks the key to sign in.  The answer goes to that site's own address, in a browser that the person sees the
 * name of: whoever gets it can sign in, and Android does not say for sure which app the question came from. */
final class Asked extends Page {
    private final SignIn asked;

    Asked(MainActivity on, SignIn asked) {
        super(on);
        this.asked = asked;
    }

    @Override void draw() {
        title(on.getString(R.string.sign_in, asked.context));
        say(on.getText(R.string.sign_in_text));
        if (asked.context.split(":")[0].endsWith(".onion")) say(on.getText(R.string.sign_in_onion), R.color.mid, 10);
        List<String> browsers = Apps.browsers(on);
        if (browsers.size() == 1) {
            String app = browsers.get(0);
            pill(Look.Pill.FULL, R.string.sign_in_yes, 28, () -> answer(app));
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
        try {
            Uri at = Uri.parse(Vault.keep.signIn(asked));
            on.startActivity(new Intent(Intent.ACTION_VIEW, at).addCategory(Intent.CATEGORY_BROWSABLE).setPackage(app));
            on.leave(this);
        } catch (Trouble t) {
            trouble(t);
        } catch (ActivityNotFoundException | SecurityException e) {
            trouble(new Trouble(What.NO_BROWSER));
        }
    }
}
