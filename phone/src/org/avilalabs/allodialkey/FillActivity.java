package org.avilalabs.allodialkey;

import android.content.Intent;
import android.os.Bundle;
import android.security.keystore.UserNotAuthenticatedException;
import android.service.autofill.Dataset;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.widget.LinearLayout;
import android.widget.RemoteViews;
import android.widget.TextView;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.avilalabs.allodialkey.core.Address;
import org.avilalabs.allodialkey.core.Sites;
import org.avilalabs.allodialkey.core.Trouble;

/** What to fill into a page or an app: asked over it, after the person unlocked this one. */
public final class FillActivity extends Front {
    private static Address addresses;
    private AutofillId login, password;
    private String app, host;       // app: null for a browser.  host: null for an app without a page
    private LinearLayout box;
    private boolean asking, seen;
    private final Runnable locked = () -> {
        page(Look.column(this), "");
        if (seen) go();
    };

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent i = getIntent();
        login = i.getParcelableExtra(Fill.LOGIN);
        password = i.getParcelableExtra(Fill.PASSWORD);
        app = i.getStringExtra(Fill.APP);
        host = i.getStringExtra(Fill.HOST);
        setResult(RESULT_CANCELED);
        page(Look.column(this), "");
        Vault.LOCKED.add(locked);
    }

    @Override protected void onDestroy() {
        Vault.LOCKED.remove(locked);
        super.onDestroy();
    }

    @Override protected void onStart() {
        super.onStart();
        seen = true;
        Vault.enter(this);
        go();
    }

    @Override protected void onStop() {
        super.onStop();
        seen = false;
        Vault.leave();
        page(Look.column(this), "");
    }

    /** A new page: one that scrolls, or a list below its first words. */
    private void page(LinearLayout column, CharSequence title) {
        box = column;
        int side = Look.dp(this, 24);
        box.setPadding(side, Look.dp(this, 28), side, side);
        Look.window(this, Look.scroll(box));
        if (title.length() > 0) Look.add(box, Look.title(this, title), 0);
    }

    private void say(CharSequence words, int color) { Look.add(box, Look.text(this, words, 16, color), 12); }

    /** An app, by the name it gives itself and, on a line of its own, by the one it cannot choose freely. */
    private void sayApp(int words) {
        say(getString(words, Apps.label(this, app)), R.color.mid);
        Look.add(box, Look.text(this, Apps.id(app), 14, R.color.dim), 2);
    }

    private void pill(Look.Pill kind, CharSequence words, int above, Runnable tap) { Look.add(box,
        Look.pill(this, kind, words, tap), above); }

    private void close() { pill(Look.Pill.PLAIN, getText(R.string.cancel), 6, this::finish); }

    private void trouble(Trouble t) {
        page(Look.column(this), getText(R.string.fill_cannot));
        say(getText(getResources().getIdentifier("trouble_" + t.what.name().toLowerCase(java.util.Locale.ROOT),
            "string", getPackageName())), R.color.red);
        inApp(24);
    }

    private void inApp(int above) {
        pill(Look.Pill.FULL, getText(R.string.fill_open), above, () -> {
            startActivity(new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            finish();
        });
        close();
    }

    private void go() {
        if (!Vault.exists(this)) {
            page(Look.column(this), getText(R.string.fill_cannot));
            say(getText(R.string.fill_not_set_up), R.color.mid);
            inApp(24);
        } else if (app != null && Apps.opensLinks(this, app)) {
            page(Look.column(this), getText(R.string.fill_cannot));
            say(getText(R.string.fill_browser), R.color.mid);
            inApp(24);
        } else if (Vault.keep == null) {
            unlock();
        } else if (Vault.keep.sites() == null) {
            trouble(new Trouble(Trouble.What.GONE));
        } else {
            offer();
        }
    }

    private void unlock() {
        if (asking || !seen) return;
        if (!Vault.hasScreenLock(this)) {
            trouble(new Trouble(Trouble.What.KEY_LOST));
            return;
        }
        asking = true;
        Unlock.ask(this, R.string.unlock_open, () -> {
            asking = false;
            try {
                Vault.open(this);
                go();
            } catch (UserNotAuthenticatedException e) {
                finish();
            } catch (Trouble t) {
                trouble(t);
            }
        }, this::finish);
    }

    private void offer() {
        List<Sites.Entry> all = Vault.keep.sites().shown(), fit = new ArrayList<>();
        if (app != null) {
            String site = Vault.keep.apps().get(app);
            if (site == null) {
                pick(all);
                return;
            }
            for (Sites.Entry e : all) if (e.site.equals(site)) fit.add(e);
            // a page in an app gets the password of the site picked, and only there
            if (host != null) fit = closest(fit);
        } else {
            fit = closest(all);
        }
        if (fit.isEmpty()) {
            page(Look.column(this), getText(R.string.fill_none));
            if (host != null) say(getString(R.string.fill_none_page, host), R.color.mid);
            else sayApp(R.string.fill_none_app);
            inApp(24);
            return;
        }
        page(Look.column(this), fit.get(0).site);
        if (app == null) say(getText(R.string.fill_page), R.color.mid);
        else sayApp(R.string.fill_into);
        for (Sites.Entry e : fit) {
            String who = e.login.isEmpty() ? e.site : e.login;
            if (e.before != null) {
                choice(e, true, getString(R.string.fill_old, who));
                choice(e, false, getString(R.string.fill_new, who));
            } else {
                choice(e, false, getString(R.string.fill_as, who));
            }
        }
        close();
    }

    private void choice(Sites.Entry e, boolean before, CharSequence words) {
        if ((before ? e.before : e.now).device) {
            say(getString(R.string.fill_device, e.login.isEmpty() ? e.site : e.login), R.color.mid);
            pill(Look.Pill.SOFT, getText(R.string.fill_open), 12, () -> {
                startActivity(new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                finish();
            });
            return;
        }
        pill(Look.Pill.FULL, words, 16, () -> fill(e, before));
    }

    private List<Sites.Entry> closest(List<Sites.Entry> all) {
        try {
            if (addresses == null) addresses = new Address(getAssets().open("public_suffix_list.dat"));
            return addresses.closest(all, host);
        } catch (IOException e) {
            return new ArrayList<>();
        }
    }

    /** Which site an app belongs to is for the person to say, once. */
    private void pick(List<Sites.Entry> all) {
        LinearLayout top = Look.column(this);
        page(top, getText(R.string.fill_pick));
        sayApp(R.string.fill_none_app);
        say(getText(R.string.fill_pick_text), R.color.mid);
        List<Sites.Entry> one = new ArrayList<>();
        for (Sites.Entry e : host == null ? all : closest(all)) if (one.isEmpty()
            || !one.get(one.size() - 1).site.equals(e.site)) one.add(e);
        if (one.isEmpty()) {
            say(getText(R.string.fill_none), R.color.ink);
            inApp(24);
            return;
        }
        android.widget.EditText find = Look.add(box, Look.field(this, R.string.find), 18);
        LinearLayout rows = Look.add(box, Look.column(this), 8);
        Runnable draw = () -> {
            rows.removeAllViews();
            String want = find.getText().toString().trim().toLowerCase(java.util.Locale.ROOT);
            int n = 0;
            for (Sites.Entry e : one) {
                if (!e.site.contains(want) || n++ >= 50) continue;
                TextView t = Look.add(rows, Look.pill(this, Look.Pill.PLAIN, e.site, () -> picked(e.site)), 0);
                t.setGravity(android.view.Gravity.CENTER_VERTICAL | android.view.Gravity.START);
                ((LinearLayout.LayoutParams) t.getLayoutParams()).setMarginStart(-t.getPaddingLeft());
            }
        };
        find.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }

            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }

            @Override public void afterTextChanged(android.text.Editable s) { draw.run(); }
        });
        draw.run();
        close();
    }

    private void picked(String site) {
        if (Vault.keep == null) {       // locked while the phone asked who it is
            finish();
            return;
        }
        Vault.keep.apps().put(app, site);
        try {
            Vault.save(this);
            offer();
        } catch (UserNotAuthenticatedException e) {
            Vault.keep.apps().remove(app);      // until they are back
            Unlock.ask(this, R.string.unlock_keep, () -> picked(site), this::finish);
        } catch (Trouble t) {
            Vault.keep.apps().remove(app);
            trouble(t);
        }
    }

    private void fill(Sites.Entry e, boolean before) {
        try {
            RemoteViews row = new RemoteViews(getPackageName(), R.layout.fill);
            Dataset.Builder d = new Dataset.Builder(row).setValue(password,
                AutofillValue.forText(Vault.keep.password(e, before)));
            String name = e.signsIn(Vault.keep.sites().shown());
            if (login != null && !name.isEmpty()) d.setValue(login, AutofillValue.forText(name));
            setResult(RESULT_OK, new Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, d.build()));
            finish();
        } catch (Trouble.NeedsKey k) {      // the app itself can ask the device for it
            page(Look.column(this), getText(R.string.fill_cannot));
            say(getText(R.string.fill_needs_key), R.color.mid);
            inApp(24);
        } catch (Trouble t) {
            trouble(t);
        }
    }
}
