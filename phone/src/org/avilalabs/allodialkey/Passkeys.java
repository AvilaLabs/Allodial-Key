package org.avilalabs.allodialkey;

import android.content.ComponentName;
import android.content.Intent;
import android.credentials.CredentialManager;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.List;

import org.avilalabs.allodialkey.core.PasskeyRequest;
import org.avilalabs.allodialkey.core.Sites;
import org.avilalabs.allodialkey.core.Trouble;

/** Passkeys, which the device makes, or the phone if somebody chooses that: whether Android asks this app for them, the page that a site's question opens, and the
 * list of them. */
final class Passkeys {
    private Passkeys() { }

    /** As in Filling: whether Android asks this app. */
    static int state(MainActivity on) {
        if (Build.VERSION.SDK_INT < 34) return Filling.NONE;
        CredentialManager m = on.getSystemService(CredentialManager.class);
        if (m == null) return Filling.NONE;
        return m.isEnabledCredentialProviderService(new ComponentName(on, PasskeyOffer.class)) ? Filling.ON : Filling.OFF;
    }

    static void turnOn(MainActivity on) {
        try {
            on.startActivity(new Intent(Settings.ACTION_CREDENTIAL_PROVIDER, Uri.parse("package:" + on.getPackageName())));
        } catch (android.content.ActivityNotFoundException e) {
            on.top().trouble(new Trouble(Trouble.What.INSIDE, e.toString()));
        }
    }

    /** The question of a page. */
    static final class Asked extends Page {
        private final PasskeyActivity by;
        private final PasskeyRequest asked;

        Asked(PasskeyActivity on, PasskeyRequest asked) {
            super(on);
            this.by = on;
            this.asked = asked;
        }

        @Override void draw() {
            title(on.getString(asked.isNew ? R.string.passkey_new : R.string.passkey_use, asked.site));
            if (asked.isNew) toMake();
            else toUse();
        }

        private void toMake() {
            boolean device = Vault.keep.hasDevice(), weak = Vault.keep.hasPasskey(asked, false);
            if (Vault.keep.hasPasskey(asked, true) || weak && !device) {
                say(on.getText(R.string.passkey_have));
                pill(Look.Pill.FULL, R.string.back, 28, by::have);
                return;
            }
            if (!asked.login.isEmpty()) say(on.getString(R.string.passkey_login, asked.login));
            say(on.getText(device ? R.string.passkey_new_text : R.string.passkey_no_device), R.color.ink, 12);
            String[] made = {null};
            if (device) pill(Look.Pill.FULL, R.string.go_on, 28, () -> on.go(new Cable(on, R.string.passkey_why, R.string.hand_approve,
                (k, d, other, over) -> { if (made[0] == null) made[0] = k.makePasskey(d, asked); }, () -> {
                    if (made[0] == null) by.have();
                    else by.answer(made[0]);
                })));
            if (!weak) {
                say(on.getText(R.string.passkey_weak_text), R.color.mid, 32);
                pill(Look.Pill.SOFT, R.string.passkey_weak_new, 12, () -> unlocked(this::makeWeak));
            }
            no();
        }

        private void makeWeak() throws Trouble {
            String made = Vault.keep.makePasskey(asked);
            Vault.saveList(on);     // the page hears of it only when it is kept
            by.answer(made);
        }

        private void toUse() {
            List<Sites.Passkey> here = Vault.keep.sites().passkeysAt(asked.site), weak = new ArrayList<>();
            if (asked.isNamed) here.removeIf(e -> !asked.names(e));
            for (Sites.Passkey e : here) if (!e.device) weak.add(e);
            here.removeAll(weak);
            boolean device = Vault.keep.hasDevice(), maybe = weak.isEmpty() && asked.couldBeOurs();
            if (here.isEmpty() && weak.isEmpty() && !maybe) {
                say(on.getText(R.string.passkey_none));
                pill(Look.Pill.FULL, R.string.back, 28, on::finish);
                return;
            }
            if (!device && (!here.isEmpty() || maybe)) say(on.getText(R.string.passkey_no_device));
            else if (!here.isEmpty() || maybe) withDevice(here, weak.isEmpty() ? R.string.go_on : R.string.passkey_with_device);
            if (!weak.isEmpty()) say(on.getText(R.string.passkey_weak_use), R.color.mid, here.isEmpty() ? 12 : 32);
            for (Sites.Passkey e : weak)
                pill(Look.Pill.SOFT, name(e), 12, () -> unlocked(() -> useWeak(e)));
            no();
        }

        private void withDevice(List<Sites.Passkey> here, int go) {
            if (here.isEmpty()) say(on.getText(R.string.passkey_maybe));
            else if (here.size() == 1 && !here.get(0).login.isEmpty()) say(on.getString(R.string.passkey_as, here.get(0).login));
            // a page that names several has one account in mind, and any of them opens it
            if (here.size() < 2 || asked.isNamed) {
                pill(Look.Pill.FULL, here.isEmpty() ? R.string.passkey_ask : go, 28, () -> use(here));
            } else {
                say(on.getText(R.string.passkey_which), R.color.ink, 12);
                for (Sites.Passkey e : here) pill(Look.Pill.SOFT, name(e), 12, () -> use(List.of(e)));
            }
        }

        private CharSequence name(Sites.Passkey e) { return e.login.isEmpty() ? on.getText(R.string.passkey_nameless) : e.login; }

        private void no() { pill(Look.Pill.PLAIN, R.string.sign_in_no, 6, on::finish); }

        private void use(List<Sites.Passkey> some) {
            String[] signed = {null};
            on.go(new Cable(on, R.string.passkey_why, R.string.hand_approve,
                (k, d, other, over) -> { if (signed[0] == null) signed[0] = k.usePasskey(d, asked, some); }, () -> by.answer(signed[0])));
        }

        private void useWeak(Sites.Passkey e) throws Trouble {
            try {
                by.answer(Vault.keep.usePasskey(asked, e));
            } catch (Trouble.NeedsKey k) {
                on.go(Cable.key(on, R.string.key_for_passkey, k, null, () -> on.go(new Asked(by, asked))));
            }
        }

        /** The site is told that the person was checked, so the phone asks each time, also in the minute after it was opened. */
        private void unlocked(Act act) {
            Unlock.ask(on, R.string.passkey_unlock, () -> {
                if (Vault.keep == null) return;     // it was locked meanwhile
                try {
                    act.run();
                } catch (Trouble t) {
                    trouble(t);
                }
            }, () -> { });
        }

        private interface Act { void run() throws Trouble; }
    }

    /** All of them, to see where they are and to take one out. */
    static final class All extends Page {
        private String sure;        // the one that a first tap was on

        All(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.passkeys));
            say(on.getText(R.string.passkeys_text));
            for (Sites.Passkey e : Vault.keep.sites().shownPasskeys()) {
                LinearLayout row = add(Look.row(on), 14), words = Look.add(row, Look.column(on), 0, 0, 1);
                Look.add(words, Look.text(on, e.site, 17, R.color.ink), 0);
                if (!e.login.isEmpty()) Look.add(words, Look.text(on, e.login, 14, R.color.dim), 0);
                if (!e.device) Look.add(words, Look.text(on, on.getText(R.string.passkey_weak), 14, R.color.dim), 0);
                if (e.isOld(Vault.keep.now())) Look.add(words, Look.text(on, on.getText(R.string.passkey_old), 14, R.color.copper), 0);
                TextView remove = Look.small(Look.pill(on, e.id.equals(sure) ? Look.Pill.SOFT : Look.Pill.PLAIN,
                    on.getText(e.id.equals(sure) ? R.string.passkey_sure : R.string.remove), () -> remove(e)));
                Look.add(row, remove, 0, ViewGroup.LayoutParams.WRAP_CONTENT, 0);
            }
        }

        private void remove(Sites.Passkey e) {
            if (!e.id.equals(sure)) {
                sure = e.id;
                redraw();
                return;
            }
            sure = null;
            Vault.keep.sites().removePasskey(e.id);
            try {
                Vault.saveList(on);
                note(on.getString(R.string.removed, e.site));
            } catch (Trouble t) {
                trouble(t);
            }
        }
    }
}
