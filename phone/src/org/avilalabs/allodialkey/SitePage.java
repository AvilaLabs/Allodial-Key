package org.avilalabs.allodialkey;

import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.view.ViewGroup.LayoutParams;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.List;

import org.avilalabs.allodialkey.core.Passwords.Style;
import org.avilalabs.allodialkey.core.Sites;
import org.avilalabs.allodialkey.core.Trouble;

/** One site: its password, covered until it is asked for, and what can be done with it. */
final class SitePage extends Page {
    private static final int SHOWN_MS = 30_000, TRIES = 5;      // passwords that the site could have, at a time
    private final String id;
    private final Handler later = new Handler(Looper.getMainLooper());
    private String open, copied;    // "now", "before" or "try" and which
    private List<Sites.How> tries = List.of();      // how those are made that the site could have
    private String password;
    private boolean styles, sure;

    SitePage(MainActivity on, String id) {
        super(on);
        this.id = id;
    }

    @Override void draw() {
        Sites.Entry e = Vault.keep.sites().get(id);
        if (e == null) {        // removed on the computer, as the list from the device said
            say(on.getText(R.string.trouble_gone));
            return;
        }
        title(e.site);
        if (!e.login.isEmpty()) say(e.login, R.color.mid, 6).setTextIsSelectable(true);
        if (e.now.device) small(on.getText(R.string.device_only_here), R.color.dim, 6);
        drawNote();
        if (e.before != null) {
            say(on.getText(R.string.change_text), R.color.ink, 20);
            password(e.site, e.before, "before", on.getText(R.string.old_one));
            password(e.site, e.now, "now", on.getText(R.string.new_one));
            pill(Look.Pill.FULL, R.string.change_done, 28, () -> act(() -> Vault.keep.sites().done(id)));
            pill(Look.Pill.PLAIN, R.string.change_undo, 6, () -> act(() -> Vault.keep.sites().undo(id)));
            if (tries.isEmpty()) link(on.getText(R.string.neither_works), this::more);
            tries(e);
            return;
        }
        if (e.isOld(Vault.keep.now())) say(on.getText(R.string.old_text), R.color.copper, 20);
        password(e.site, e.now, "now", null);
        if (!tries.isEmpty()) {
            tries(e);
            return;
        }
        line(28);
        if (styles) {
            say(on.getText(R.string.style_text), R.color.mid, 20);
            for (Style s : Style.values()) {
                if (s == e.now.style) continue;
                int words = s == Style.LONG ? R.string.style_long : s == Style.PLAIN ? R.string.style_plain
                    : R.string.style_symbol;
                link(on.getText(words), () -> change(e.now.device, s));
            }
            link(on.getText(R.string.cancel), () -> {
                styles = false;
                redraw();
            });
            return;
        }
        link(on.getText(R.string.change), () -> change(e.now.device, e.now.style));
        link(on.getText(R.string.does_not_work), this::more);
        if (e.now.device || Vault.keep.hasDevice()) link(on.getText(e.now.device ? R.string.make_here : R.string.make_device),
            () -> change(!e.now.device, e.now.style));
        link(on.getText(R.string.refused), () -> {
            styles = true;
            redraw();
        });
        link(on.getText(sure ? R.string.remove_sure : R.string.remove), () -> {
            if (!sure) {
                sure = true;
                redraw();
                return;
            }
            if (act(() -> Vault.keep.sites().remove(id))) on.leave(this, on.getString(R.string.removed, e.site));
        });
    }

    /** The other passwords that the site could have. */
    private void tries(Sites.Entry e) {
        if (tries.isEmpty()) return;
        line(28);
        say(on.getText(R.string.tries_text), R.color.ink, 20);
        for (int i = 0; i < tries.size(); i++) {
            Sites.How how = tries.get(i);
            password(e.site, how, "try " + i, on.getString(how.device ? R.string.try_device : R.string.try_number, i + 1));
            link(on.getText(R.string.try_worked), () -> act(() -> Vault.keep.sites().settle(id, how)));
        }
        line(28);
        link(on.getText(R.string.tries_more), this::more);
        link(on.getText(R.string.tries_close), this::back);
    }

    private void more() {
        try {
            tries = Vault.keep.couldBe(id, tries.size() + TRIES);
            redraw();
        } catch (Trouble t) {
            trouble(t);
        }
    }

    private void password(String site, Sites.How how, String which, CharSequence label) {
        boolean here = which.equals(open);
        if (label != null) small(label, R.color.dim, 22);
        CharSequence words = here ? password : on.getText(which.equals(copied) ? R.string.copied : R.string.covered);
        TextView t = say(words, here ? R.color.ink : R.color.dim, label != null ? 4 : 24);
        if (here) {
            t.setTypeface(Typeface.MONOSPACE);
            t.setTextSize(19);
            t.setContentDescription(String.join(" ", password.split("")));
        } else if (!which.equals(copied)) {
            t.setContentDescription(on.getText(R.string.covered_said));
        }
        LinearLayout row = Look.row(on);
        add(row, 12);
        Look.add(row, Look.pill(on, Look.Pill.SOFT, on.getText(R.string.copy), () -> get(on, this, site, how, p -> {
            Clip.copy(on, p);
            copied = which;
            cover();
        })), 0, 0, 1);
        TextView show = Look.add(row, Look.pill(on, Look.Pill.SOFT, on.getText(here ? R.string.hide : R.string.show),
            () -> {
            if (here) {
                cover();
                return;
            }
            get(on, this, site, how, p -> {
                password = p;
                open = which;
                copied = null;
                later.removeCallbacksAndMessages(null);
                later.postDelayed(this::cover, SHOWN_MS);
                redraw();
            });
        }), 0, 0, 1);
        ((LinearLayout.LayoutParams) show.getLayoutParams()).setMarginStart(Look.dp(on, 8));
    }

    private void cover() {
        later.removeCallbacksAndMessages(null);
        if (open == null && copied != null) later.postDelayed(() -> {
            copied = null;
            redraw();
        }, Clip.SECONDS * 1000);
        open = password = null;
        redraw();
    }

    @Override void gone() {
        later.removeCallbacksAndMessages(null);
        open = password = null;
    }

    interface Use { void of(String password); }

    /** Make the password here, or have the device make it. */
    static void get(MainActivity on, Page page, String site, Sites.How how, Use use) {
        if (how.device && !Vault.keep.hasDevice()) {
            page.trouble(new Trouble(Trouble.What.NO_DEVICE));
            return;
        }
        if (how.device) {
            String[] made = {null};
            on.go(new Cable(on, R.string.password_why, R.string.approve_password,
                (k, d, other, over) -> made[0] = k.devicePassword(d, site, how), () -> use.of(made[0])));
            return;
        }
        try {
            use.of(Vault.keep.password(site, how));
        } catch (Trouble.NeedsKey k) {
            on.go(Cable.key(on, R.string.key_for_password, k, null,
                () -> get(on, page, site, how, use)));
        } catch (Trouble t) {
            page.trouble(t);
        }
    }

    private void change(boolean device, Style style) {
        styles = false;
        act(() -> Vault.keep.change(id, device, style));
    }

    private interface Act { void run() throws Trouble; }

    /** Whether it was done and kept. */
    private boolean act(Act a) {
        open = password = copied = null;
        tries = List.of();
        sure = false;
        try {
            a.run();
            Vault.saveList(on);
            redraw();
            return true;
        } catch (Trouble t) {
            trouble(t);
            return false;
        }
    }

    @Override boolean back() {
        if (!styles && !sure && tries.isEmpty()) return false;
        styles = sure = false;
        tries = List.of();
        redraw();
        return true;
    }
}
