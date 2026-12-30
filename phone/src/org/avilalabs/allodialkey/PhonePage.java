package org.avilalabs.allodialkey;

import android.text.format.DateFormat;
import android.text.format.DateUtils;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.Date;
import java.util.Map;

/** This phone: what it has, and what is rarely needed. */
final class PhonePage extends Tab {
    PhonePage(MainActivity on) { super(on); }

    @Override LinearLayout column() {
        LinearLayout l = super.column();
        l.setPadding(l.getPaddingLeft(), Look.dp(on, 18), l.getPaddingRight(), l.getPaddingBottom());
        return l;
    }

    @Override void draw() {
        title(on.getText(R.string.this_phone));
        drawNote();
        boolean device = Vault.keep.hasDevice();
        if (device) {
            heading(R.string.sync, 22);
            small(R.string.sync_text);
            soft(flow(12), R.string.sync, () -> Cable.sync(on));
            small(synced(), R.color.dim, 10);
        } else {
            heading(R.string.no_device, 22);
            small(R.string.no_device_text);
            soft(flow(12), R.string.new_code, () -> on.go(new Without.FromComputer(on)));
        }

        section(R.string.filling);
        int state = Filling.state(on);
        small(state == Filling.NONE ? R.string.filling_none : state == Filling.ON ? R.string.filling_on
            : R.string.filling_off);
        if (state == Filling.OFF) soft(flow(12), R.string.filling_turn_on, () -> Filling.turnOn(on));
        if (state == Filling.ON) soft(flow(12), R.string.chrome, () -> on.go(new Pages.Chrome(on)));
        for (Map.Entry<String, String> e : new ArrayList<>(Vault.keep.apps().entrySet())) app(e.getKey(), e.getValue());

        section(R.string.passkeys);
        int keys = Passkeys.state(on);
        small(keys == Filling.NONE ? R.string.passkeys_none : keys == Filling.OFF ? R.string.passkeys_off : device ? R.string.passkeys_on
            : R.string.passkeys_no_device);
        if (keys == Filling.OFF) soft(flow(12), R.string.filling_turn_on, () -> Passkeys.turnOn(on));

        section(R.string.everyday);
        small(on.getString(R.string.everyday_text, Vault.keep.generation() + 1), R.color.mid, 4);
        small(R.string.everyday_lost);

        section(R.string.copies);
        small(R.string.copies_text);
        Look.Flow copies = flow(12);
        soft(copies, R.string.save_copy, on::saveCopy);
        soft(copies, R.string.open_copy, on::openCopy);

        section(R.string.connection);
        Look.Flow both = flow(12);
        soft(both, device ? R.string.connect_again : R.string.connect_device, () -> on.go(new Pages.Again(on)));
        soft(both, R.string.forget, () -> on.go(new Pages.Forget(on)));
    }

    private void section(int words) {
        line(24);
        heading(words, 20);
    }

    private void small(int words) { small(on.getText(words), R.color.mid, 4); }

    private CharSequence synced() {
        long at = Vault.keep.synced().at;
        if (at == 0) return on.getText(ListPage.stands(Vault.keep.state()));
        String time = DateFormat.getTimeFormat(on).format(new Date(at));
        return DateUtils.isToday(at) ? on.getString(R.string.synced_today, time) : on.getString(R.string.synced_on,
            DateUtils.formatDateTime(on, at, DateUtils.FORMAT_SHOW_DATE), time);
    }

    /** An app that gets the password of a site. */
    private void app(String app, String site) {
        LinearLayout row = add(Look.row(on), 10), words = Look.add(row, Look.column(on), 0, 0, 1);
        Look.add(words, Look.text(on, site, 16, R.color.ink), 0);
        Look.add(words, Look.text(on, Apps.label(on, app), 14, R.color.dim), 0);
        Look.add(words, Look.text(on, Apps.id(app), 14, R.color.dim), 0);
        TextView forget = Look.small(Look.pill(on, Look.Pill.PLAIN, on.getText(R.string.app_forget), () -> {
            Vault.keep.apps().remove(app);
            on.save(this, this::redraw);
        }));
        Look.add(row, forget, 0, ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        forget.setContentDescription(on.getString(R.string.app_forget_said, Apps.label(on, app), site));
        ((LinearLayout.LayoutParams) forget.getLayoutParams()).setMarginEnd(-forget.getPaddingRight());
    }
}
