package org.avilalabs.allodialkey;

import android.content.Intent;
import android.net.Uri;
import android.provider.Settings;
import android.security.keystore.UserNotAuthenticatedException;
import android.view.autofill.AutofillManager;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import java.util.ArrayList;
import java.util.Map;

import org.avilalabs.allodialkey.core.Keep;
import org.avilalabs.allodialkey.core.Pairing;
import org.avilalabs.allodialkey.core.Passwords;
import org.avilalabs.allodialkey.core.Sites;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The small pages: the first steps, unlocking, adding a site, and what is rarely needed. */
final class Pages {
    private Pages() { }

    private static void mark(Page p) {
        ImageView v = new ImageView(p.on);
        v.setImageResource(R.drawable.mark);
        v.setScaleType(ImageView.ScaleType.FIT_START);
        v.setImportantForAccessibility(android.view.View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        p.add(v, 24);
    }

    /** Scan what the computer shows to connect a phone. */
    private static void connect(MainActivity on, Page from) {
        if (!Vault.hasScreenLock(on)) {
            from.trouble(new Trouble(What.NO_SCREEN_LOCK));
            return;
        }
        on.go(new Scan(on, R.string.scan_connect, R.string.scan_connect_text, (scan, raw) -> {
            Pairing p;
            try {
                p = Pairing.read(raw);
            } catch (Trouble t) {
                on.leave(scan, t);
                return;
            }
            Keep before = Vault.keep;
            if (before == null) Vault.keep = Keep.of(p);
            else before.pair(p);
            on.leave(scan);
            on.save(on.top(), () -> {
                on.start();
                if (before == null || !before.hasKey()) return;
                on.top().note(on.getText(R.string.connected));
                if (before.missing() >= 0) on.go(new Cable(on, R.string.key_newer, before.missing(), on::start));
            });
        }));
    }

    static final class Start extends Page {
        Start(MainActivity on) { super(on); }

        @Override void draw() {
            mark(this);
            title(on.getText(R.string.start));
            say(on.getText(R.string.start_text));
            steps(R.string.start_1, R.string.start_2);
            pill(Look.Pill.FULL, R.string.connect, 28, () -> connect(on, this));
        }
    }

    static final class Unlock extends Page {
        private boolean asking;

        Unlock(MainActivity on) { super(on); }

        @Override void draw() {
            mark(this);
            title(on.getText(R.string.locked));
            say(on.getText(R.string.locked_text));
            pill(Look.Pill.FULL, R.string.unlock, 28, this::shown);
        }

        @Override void shown() {
            if (asking || !on.isSeen()) return;
            asking = true;
            org.avilalabs.allodialkey.Unlock.ask(on, R.string.unlock_open, this::open, () -> asking = false);
        }

        private void open() {
            asking = false;
            try {
                Vault.open(on);
                on.start();
            } catch (UserNotAuthenticatedException e) {
                trouble(new Trouble(What.INSIDE, on.getString(R.string.not_unlocked)));
            } catch (Trouble t) {
                if (t.what == What.KEY_LOST) on.go(new Lost(on));
                else trouble(t);
            }
        }
    }

    /** What was kept cannot be opened any more. */
    static final class Lost extends Page {
        Lost(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.lost));
            say(on.getText(R.string.trouble_key_lost));
            pill(Look.Pill.FULL, R.string.start_over, 28, () -> forget(on, this));
        }
    }

    private static void forget(MainActivity on, Page p) {
        try {
            Vault.forget(on);       // which starts from the beginning
        } catch (Trouble t) {
            p.trouble(t);
        }
    }

    static final class FirstKey extends Page {
        FirstKey(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.first_key));
            say(on.getText(R.string.first_key_text));
            steps(R.string.first_key_1, R.string.first_key_2, R.string.first_key_3);
            pill(Look.Pill.FULL, R.string.go_on, 28, () -> on.go(new Cable(on, R.string.first_key_why,
                Vault.keep.missing(), on::start)));
            pill(Look.Pill.PLAIN, R.string.scan_again, 6, () -> connect(on, this));
        }
    }

    static final class FirstList extends Page {
        FirstList(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.first_list));
            say(on.getText(R.string.first_list_text));
            steps(R.string.list_1, R.string.list_2);
            pill(Look.Pill.FULL, R.string.scan_list, 28, () -> scanList(on));
            pill(Look.Pill.PLAIN, R.string.open_copy, 6, on::openCopy);
            pill(Look.Pill.PLAIN, R.string.start_empty, 6, () -> {
                Vault.keep.startEmpty();
                try {
                    Vault.saveList(on);
                    on.start();
                } catch (Trouble t) {
                    trouble(t);
                }
            });
        }
    }

    static void scanList(MainActivity on) {
        on.go(new Scan(on, R.string.scan_list, R.string.scan_list_text, (scan, raw) -> {
            on.leave(scan);
            Take.list(on, on.top(), raw);
        }));
    }

    static final class Add extends Page {
        private String site, login = "";
        private boolean device;

        Add(MainActivity on, String site) {
            super(on);
            this.site = site;
        }

        @Override void draw() {
            title(on.getText(R.string.add));
            EditText a = field(R.string.site_hint, 20), b = field(R.string.login_hint, 10);
            a.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
            a.setText(site);
            b.setText(login);
            CheckBox c = new CheckBox(on);
            c.setText(R.string.device_only_ask);
            c.setTextSize(16);
            c.setTextColor(on.getColor(R.color.ink));
            c.setPadding(Look.dp(on, 6), 0, 0, 0);
            c.setMinHeight(Look.dp(on, 48));
            c.setChecked(device);
            add(c, 10);
            small(on.getText(R.string.device_only_text), R.color.dim, 0);
            pill(Look.Pill.FULL, R.string.add_it, 24, () -> {
                site = a.getText().toString();
                login = b.getText().toString();
                device = c.isChecked();
                add();
            });
            pill(Look.Pill.PLAIN, R.string.cancel, 6, () -> on.leave(this));
        }

        private void add() {
            try {
                Sites.Entry e = Vault.keep.sites().add(Passwords.siteName(site), Vault.keep.generation(), login,
                    device);
                Vault.saveList(on);
                on.leave(this);
                on.go(new SitePage(on, e.id));
                on.top().note(on.getText(R.string.added));
            } catch (Trouble t) {
                trouble(t);
            }
        }
    }

    static final class More extends Page {
        More(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.more));
            drawNote();
            heading(R.string.the_list);
            small(on.getText(R.string.the_list_text), R.color.mid, 4);
            link(on.getText(R.string.scan_list), () -> scanList(on));
            link(on.getText(R.string.save_copy), on::saveCopy);
            link(on.getText(R.string.open_copy), on::openCopy);
            heading(R.string.filling);
            AutofillManager m = on.getSystemService(AutofillManager.class);
            if (m == null || !m.isAutofillSupported()) {
                small(on.getText(R.string.filling_none), R.color.mid, 4);
            } else if (m.hasEnabledAutofillServices()) {
                small(on.getText(R.string.filling_on), R.color.mid, 4);
                small(on.getText(R.string.filling_chrome), R.color.mid, 6);
            } else {
                small(on.getText(R.string.filling_off), R.color.mid, 4);
                link(on.getText(R.string.filling_turn_on), () -> on.startActivity(
                    new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                        Uri.parse("package:" + on.getPackageName()))));
            }
            for (Map.Entry<String, String> e : new ArrayList<>(Vault.keep.apps().entrySet())) {
                link(on.getString(R.string.app_forget, Apps.label(on, e.getKey()), e.getValue()), () -> {
                    Vault.keep.apps().remove(e.getKey());
                    on.save(this, this::redraw);
                });
            }
            heading(R.string.this_phone);
            small(on.getString(R.string.this_phone_text, Vault.keep.generation() + 1), R.color.mid, 4);
            link(on.getText(R.string.connect_again), () -> on.go(new Again(on)));
            link(on.getText(R.string.forget), () -> on.go(new Forget(on)));
        }

        private void heading(int words) {
            android.widget.TextView t = say(on.getText(words), R.color.ink, 30);
            Look.weight(t, 600);
            t.setAccessibilityHeading(true);
        }
    }

    /** Connect once more, as after the device was set up anew. */
    static final class Again extends Page {
        Again(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.connect_again));
            say(on.getText(R.string.connect_again_text));
            steps(R.string.start_1, R.string.start_2);
            pill(Look.Pill.FULL, R.string.connect, 28, () -> connect(on, this));
            pill(Look.Pill.PLAIN, R.string.cancel, 6, () -> on.leave(this));
        }
    }

    static final class Forget extends Page {
        Forget(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.forget));
            say(on.getText(R.string.forget_text));
            say(on.getText(R.string.forget_more));
            pill(Look.Pill.FULL, R.string.forget_yes, 28, () -> forget(on, this));
            pill(Look.Pill.PLAIN, R.string.cancel, 6, () -> on.leave(this));
        }
    }
}
