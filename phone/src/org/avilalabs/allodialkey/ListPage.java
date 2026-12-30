package org.avilalabs.allodialkey;

import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Handler;
import android.os.Looper;
import android.os.Parcelable;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.ViewGroup;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.avilalabs.allodialkey.core.Sites;
import org.avilalabs.allodialkey.core.Synced;

/** The passwords: the sites, and how the list here and the device's stand. */
final class ListPage extends Tab {
    private static final int COPIED_MS = 4000;
    private final Handler later = new Handler(Looper.getMainLooper());
    private String find = "", copied;
    private ListView list;
    private Rows rows;

    ListPage(MainActivity on) { super(on); }

    /** The words above the list, which scroll away with it. */
    @Override void draw() {
        List<Sites.Entry> sites = Vault.keep.sites().shown();
        title(on.getText(R.string.passwords));
        say(on.getText(sites.isEmpty() ? R.string.none : R.string.passwords_text), R.color.mid, 8);
        int old = 0;
        for (Sites.Entry e : sites) if (e.before == null && e.isOld(Vault.keep.now())) old++;
        for (Sites.Passkey e : Vault.keep.sites().shownPasskeys()) if (e.isOld(Vault.keep.now())) old++;
        if (old > 0) say(on.getResources().getQuantityString(R.plurals.old, old, old), R.color.copper, 10);
        drawNote();
        int keys = Vault.keep.sites().shownPasskeys().size();
        if (keys > 0) link(on.getResources().getQuantityString(R.plurals.passkeys, keys, keys), () -> on.go(new Passkeys.All(on)));
        if (sites.isEmpty()) {
            pill(Look.Pill.FULL, R.string.add, 24, () -> on.go(new Pages.Add(on, "")));
            return;
        }
        if (Filling.state(on) == Filling.OFF && !Vault.seen(on).getBoolean("card", false)) card();
        LinearLayout row = add(Look.row(on), 18);
        EditText field = Look.add(row, Look.field(on, R.string.find), 0, 0, 1);
        field.setText(find);
        TextView add = Look.add(row, Look.pill(on, Look.Pill.SOFT, on.getText(R.string.add_short),
            () -> {
                String site = find.trim();
                find = "";
                on.go(new Pages.Add(on, site));
            }), 0, ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        ((LinearLayout.LayoutParams) add.getLayoutParams()).setMarginStart(Look.dp(on, 8));
        field.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }

            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }

            @Override public void afterTextChanged(Editable s) {
                find = s.toString();
                rows.filter();
                // up with the field, so that what is found has room above the keyboard
                list.postDelayed(() -> {        // once it is laid out.  setSelection() would take the field its focus
                    View head = (View) row.getParent();
                    if (list.getFirstVisiblePosition() == 0) list.scrollListBy(head.getTop() + row.getTop());
                }, 100);
            }
        });
    }

    private void card() {
        LinearLayout card = add(Look.column(on), 18);
        int side = Look.dp(on, 18);
        card.setPadding(side, Look.dp(on, 14), side, Look.dp(on, 10));
        GradientDrawable shape = new GradientDrawable();
        shape.setCornerRadius(Look.dp(on, 16));
        shape.setColor(on.getColor(R.color.side));
        shape.setStroke(Look.dp(on, 1), on.getColor(R.color.line));
        card.setBackground(shape);
        TextView head = Look.add(card, Look.text(on, on.getText(R.string.card), 16, R.color.ink), 0);
        Look.weight(head, 500);
        head.setAccessibilityHeading(true);
        Look.add(card, Look.text(on, on.getText(R.string.card_text), 15, R.color.mid), 2);
        Look.Flow both = Look.add(card, new Look.Flow(on), 8);
        both.addView(Look.small(Look.pill(on, Look.Pill.SOFT, on.getText(R.string.filling_turn_on),
            () -> Filling.turnOn(on))));
        both.addView(Look.small(Look.pill(on, Look.Pill.PLAIN, on.getText(R.string.not_now), () -> {
            Vault.seen(on).edit().putBoolean("card", true).apply();
            redraw();
        })));
    }

    @Override View middle() {
        Parcelable at = list == null || hasNote() ? null : list.onSaveInstanceState();
        LinearLayout head = column();
        head.setPadding(head.getPaddingLeft(), Look.dp(on, 18), head.getPaddingRight(), Look.dp(on, 8));
        into(head);
        draw();
        list = new ListView(on);
        list.setDivider(null);
        list.setSelector(new ColorDrawable(0));
        list.setItemsCanFocus(true);
        list.setClipToPadding(false);
        list.setPadding(0, 0, 0, Look.dp(on, 16));
        list.addHeaderView(head, null, false);
        rows = new Rows();
        rows.filter();
        list.setAdapter(rows);
        if (at != null) list.onRestoreInstanceState(at);
        return list;
    }

    @Override void gone() { later.removeCallbacksAndMessages(null); }

    // -- the device

    @Override void above(LinearLayout foot) {
        if (!Vault.keep.hasDevice()) return;
        Synced.State s = Vault.keep.state();
        LinearLayout row = Look.add(foot, Look.row(on), 0);
        row.setPadding(Look.dp(on, 24), Look.dp(on, 4), Look.dp(on, 24), 0);
        TextView words = Look.add(row, Look.text(on, on.getText(stands(s)), 14, s == Synced.State.CHANGED
            || s == Synced.State.TOO_LONG ? R.color.copper : R.color.dim), 0, 0, 1);
        words.setLineSpacing(0, 1.1f);
        TextView sync = Look.add(row, Look.small(Look.pill(on, Look.Pill.SOFT, on.getText(R.string.sync),
            () -> Cable.sync(on))), 0, ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        ((LinearLayout.LayoutParams) sync.getLayoutParams()).setMarginStart(Look.dp(on, 12));
    }

    static int stands(Synced.State s) {
        switch (s) {
            case SAME: return R.string.synced_same;
            case CHANGED: return R.string.synced_changed;
            case OLD_SOFTWARE: return R.string.trouble_old_software;
            case NEWER_APP: return R.string.trouble_newer_app;
            case TOO_LONG: return R.string.trouble_too_long;
            default: return R.string.synced_never;
        }
    }

    // -- the sites

    private void copy(Sites.Entry e) {
        SitePage.get(on, this, e.site, e.now, p -> {
            Clip.copy(on, p);
            copied = e.id;
            later.removeCallbacksAndMessages(null);
            later.postDelayed(() -> {
                copied = null;
                rows.notifyDataSetChanged();
            }, COPIED_MS);
            rows.notifyDataSetChanged();
        });
    }

    private final class Rows extends BaseAdapter {
        private final List<Sites.Entry> seen = new ArrayList<>();
        // where the letters are large, the small words about a site go below its name
        private final boolean narrow;

        Rows() {
            Configuration c = on.getResources().getConfiguration();
            narrow = c.screenWidthDp / c.fontScale < 330;
        }

        void filter() {
            String want = find.trim().toLowerCase(Locale.ROOT);
            seen.clear();
            for (Sites.Entry e : Vault.keep.sites().shown())
                if (e.site.contains(want) || e.login.toLowerCase(Locale.ROOT).contains(want)) seen.add(e);
            notifyDataSetChanged();
        }

        @Override public int getCount() { return seen.size(); }

        @Override public Object getItem(int i) { return seen.get(i); }

        @Override public long getItemId(int i) { return i; }

        @Override public View getView(int i, View v, ViewGroup in) {
            LinearLayout row = v instanceof LinearLayout ? (LinearLayout) v : row();
            Sites.Entry e = seen.get(i);
            TextView site = row.findViewById(R.id.site), login = row.findViewById(R.id.login),
                state = row.findViewById(R.id.state), copy = row.findViewById(R.id.copy);
            site.setText(e.site.replace(".", "\u200b."));      // where it may go on in the next line
            site.setContentDescription(e.site);
            login.setText(e.login);
            hide(login, e.login.isEmpty());
            boolean due = e.before != null || e.isOld(Vault.keep.now());
            state.setText(e.before != null ? R.string.being_changed : due ? R.string.to_change : e.now.device
                ? R.string.device_only : R.string.nothing);
            hide(state, state.length() == 0);
            state.setTextColor(on.getColor(due ? R.color.copper : R.color.dim));
            row.getChildAt(0).setOnClickListener(x -> on.go(new SitePage(on, e.id)));
            // while it is being changed there are two, and its page says which is which
            copy.setVisibility(e.before != null ? View.INVISIBLE : View.VISIBLE);
            copy.setText(e.id.equals(copied) ? R.string.copied_short : R.string.copy);
            copy.setContentDescription(e.id.equals(copied) ? null : on.getString(R.string.copy_of, e.site));
            copy.setOnClickListener(x -> copy(e));
            return row;
        }

        private LinearLayout row() {
            LinearLayout row = Look.row(on), tap = Look.row(on);
            row.setPadding(0, 0, Look.dp(on, 24), 0);
            tap.setPadding(Look.dp(on, 24), Look.dp(on, 7), Look.dp(on, 8), Look.dp(on, 7));
            tap.setMinimumHeight(Look.dp(on, 56));
            tap.setBackground(new RippleDrawable(ColorStateList.valueOf(on.getColor(R.color.dim) & 0x40ffffff), null,
                new ColorDrawable(-1)));
            Look.add(row, tap, 0, 0, 1);
            LinearLayout words = Look.add(tap, Look.column(on), 0, 0, 1);
            Look.add(words, Look.text(on, "", 17, R.color.ink), 0).setId(R.id.site);
            Look.add(words, Look.text(on, "", 14, R.color.dim), 0).setId(R.id.login);
            TextView state = Look.text(on, "", 13, R.color.dim);
            state.setId(R.id.state);
            if (narrow) {
                Look.add(words, state, 0);
            } else {
                Look.add(tap, state, 0, ViewGroup.LayoutParams.WRAP_CONTENT, 0);
                ((LinearLayout.LayoutParams) state.getLayoutParams()).setMarginStart(Look.dp(on, 12));
            }
            TextView copy = Look.small(Look.pill(on, Look.Pill.SOFT, on.getText(R.string.copy), () -> { }));
            copy.setId(R.id.copy);
            copy.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            Look.add(row, copy, 0, ViewGroup.LayoutParams.WRAP_CONTENT, 0);
            return row;
        }
    }
}
