package org.avilalabs.allodialkey;

import android.text.Editable;
import android.text.TextUtils;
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
import java.util.function.Consumer;

import org.avilalabs.allodialkey.core.Sites;

/** The sites. */
final class ListPage extends Page {
    private String find = "";

    ListPage(MainActivity on) { super(on); }

    @Override void draw() { }

    @Override View view() {
        LinearLayout all = column();
        all.setPadding(0, all.getPaddingTop(), 0, 0);
        LinearLayout head = column();
        head.setPadding(head.getPaddingLeft(), 0, head.getPaddingRight(), 0);
        Look.add(all, head, 0);
        LinearLayout top = Look.add(head, Look.row(on), 0);
        Look.add(top, Look.title(on, on.getText(R.string.passwords)), 0, 0, 1);
        TextView more = Look.add(top, Look.pill(on, Look.Pill.PLAIN, on.getText(R.string.more_short),
            () -> on.go(new Pages.More(on))), 0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        ((LinearLayout.LayoutParams) more.getLayoutParams()).rightMargin = -more.getPaddingRight();
        into(head);
        List<Sites.Entry> sites = Vault.keep.sites().shown();
        int old = 0;
        for (Sites.Entry e : sites) if (e.before == null && e.isOld(Vault.keep.generation())) old++;
        if (old > 0) say(on.getResources().getQuantityString(R.plurals.old, old, old), R.color.copper, 10);
        drawNote();
        if (sites.isEmpty()) {
            say(on.getText(R.string.none));
            pill(Look.Pill.FULL, R.string.add, 24, () -> on.go(new Pages.Add(on, "")));
            pill(Look.Pill.SOFT, R.string.scan_list, 10, () -> Pages.scanList(on));
            return all;
        }
        LinearLayout row = Look.add(head, Look.row(on), 18);
        EditText field = Look.add(row, Look.field(on, R.string.find), 0, 0, 1);
        field.setText(find);
        TextView add = Look.add(row, Look.pill(on, Look.Pill.SOFT, on.getText(R.string.add_short),
            () -> on.go(new Pages.Add(on, find.trim()))), 0,
            ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        ((LinearLayout.LayoutParams) add.getLayoutParams()).setMarginStart(Look.dp(on, 8));
        Rows rows = new Rows(on, sites, e -> on.go(new SitePage(on, e.id)));
        rows.filter(find);
        ListView list = rows.list();
        all.addView(list, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        field.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }

            @Override public void onTextChanged(CharSequence s, int a, int b, int c) { }

            @Override public void afterTextChanged(Editable s) {
                find = s.toString();
                rows.filter(find);
            }
        });
        return all;
    }

    /** Sites one below the other, here and where one is picked for an app. */
    static final class Rows extends BaseAdapter {
        private final android.app.Activity on;
        private final List<Sites.Entry> all;
        private final List<Sites.Entry> seen = new ArrayList<>();
        private final Consumer<Sites.Entry> tap;

        Rows(android.app.Activity on, List<Sites.Entry> all, Consumer<Sites.Entry> tap) {
            this.on = on;
            this.all = all;
            this.tap = tap;
            seen.addAll(all);
        }

        void filter(String text) {
            String want = text.trim().toLowerCase(Locale.ROOT);
            seen.clear();
            for (Sites.Entry e : all) if (e.site.contains(want) || e.login.toLowerCase(Locale.ROOT).contains(want))
                seen.add(e);
            notifyDataSetChanged();
        }

        ListView list() {
            ListView l = new ListView(on);
            l.setDivider(null);
            l.setClipToPadding(false);
            l.setPadding(0, Look.dp(on, 10), 0, Look.dp(on, 24));
            l.setAdapter(this);
            l.setOnItemClickListener((p, v, i, id) -> tap.accept(seen.get(i)));
            return l;
        }

        @Override public int getCount() { return seen.size(); }

        @Override public Object getItem(int i) { return seen.get(i); }

        @Override public long getItemId(int i) { return i; }

        @Override public View getView(int i, View v, ViewGroup in) {
            LinearLayout row = (LinearLayout) v;
            if (row == null) {
                row = Look.row(on);
                int side = Look.dp(on, 24), up = Look.dp(on, 9);
                row.setPadding(side, up, side, up);
                row.setMinimumHeight(Look.dp(on, 60));
                LinearLayout words = Look.add(row, Look.column(on), 0, 0, 1);
                TextView a = Look.add(words, Look.text(on, "", 17, R.color.ink), 0),
                    b = Look.add(words, Look.text(on, "", 14, R.color.dim), 1);
                a.setSingleLine();
                a.setEllipsize(TextUtils.TruncateAt.MIDDLE);
                b.setSingleLine();
                b.setEllipsize(TextUtils.TruncateAt.END);
                TextView c = Look.add(row, Look.text(on, "", 13, R.color.dim), 0, ViewGroup.LayoutParams.WRAP_CONTENT,
                    0);
                ((LinearLayout.LayoutParams) c.getLayoutParams()).setMarginStart(Look.dp(on, 12));
            }
            Sites.Entry e = seen.get(i);
            LinearLayout words = (LinearLayout) row.getChildAt(0);
            ((TextView) words.getChildAt(0)).setText(e.site);
            TextView login = (TextView) words.getChildAt(1), state = (TextView) row.getChildAt(1);
            login.setText(e.login);
            login.setVisibility(e.login.isEmpty() ? View.GONE : View.VISIBLE);
            boolean due = e.before != null || e.isOld(Vault.keep.generation());
            state.setText(e.before != null ? R.string.being_changed : due ? R.string.to_change : e.now.device
                ? R.string.device_only : R.string.nothing);
            state.setTextColor(on.getColor(due ? R.color.copper : R.color.dim));
            return row;
        }
    }
}
