package org.avilalabs.allodialkey;

import org.avilalabs.allodialkey.core.Asked;
import org.avilalabs.allodialkey.core.Errand;
import org.avilalabs.allodialkey.core.Keep;
import org.avilalabs.allodialkey.core.Many;
import org.avilalabs.allodialkey.core.Statement;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The question that another app of ours came with. */
final class Handed extends Page {
    private final HandActivity by;
    private final Errand errand;
    private final String app;
    private boolean names;      // whether they are shown

    Handed(HandActivity on, Errand errand, String app) {
        super(on);
        this.by = on;
        this.errand = errand;
        this.app = app;
    }

    @Override void draw() {
        String name = Apps.label(on, app);
        if (errand.isOfDevice()) ofDevice(name);
        else forDrive(name);
        if (errand.isOfDevice() && !Vault.keep.hasDevice()) pill(Look.Pill.FULL, R.string.back, 28, on::finish);     // nothing to say no to
        else pill(Look.Pill.PLAIN, R.string.sign_in_no, 6, on::finish);
    }

    private void forDrive(String name) {
        title(on.getString(R.string.hand_key, name));
        say(on.getText(R.string.hand_key_text));
        say(on.getText(R.string.hand_key_more));
        boolean lacks = Vault.keep.lacks(errand);
        if (lacks) {
            say(on.getText(R.string.hand_earlier), R.color.ink, 16);
            pill(Look.Pill.FULL, Vault.keep.hasDevice() ? R.string.hand_get_device : R.string.hand_get_words, 28,
                () -> on.go(Cable.given(on, errand, this::redraw)));
        }
        pill(lacks ? Look.Pill.SOFT : Look.Pill.FULL, lacks ? R.string.hand_without : R.string.hand_give, lacks ? 10 : 28, this::give);
    }

    /** What is given is written down first: nothing may be able to make it again once a seed is replaced. */
    private void give() {
        byte[] answer;
        try {
            answer = Vault.keep.answer(errand);
        } catch (Trouble t) {
            trouble(t);
            return;
        }
        if (Vault.keep.unkept()) on.save(this, () -> by.answer(answer));
        else by.answer(answer);
    }

    private void ofDevice(String name) {
        title(on.getString(R.string.hand_device, name));
        switch (errand.method) {
            case "authority_get_watchonly": say(on.getText(errand.isChat() ? R.string.hand_watch : errand.isPay() ? R.string.hand_watch_pay : R.string.hand_watch_file)); break;
            case "authority_get_everyday": say(on.getText(errand.isSeal() ? R.string.hand_seal : errand.isChat() ? R.string.hand_everyday
                : errand.isPay() ? R.string.hand_everyday_pay : R.string.hand_everyday_file)); break;
            case "authority_replace_many": many(errand.many); break;
            case "authority_get_lock": say(on.getString(R.string.hand_lock, errand.label())); break;
            default: signature(errand.statement);
        }
        if (!Vault.keep.hasDevice()) {
            say(on.getText(R.string.hand_no_device), R.color.ink, 16);
            return;
        }
        try {
            if (errand.many != null && errand.many.wants() > 0) {
                say(on.getText(R.string.hand_move_words), R.color.ink, 16);
                pill(Look.Pill.FULL, R.string.go_on, 28, () -> on.go(Without.Words.forMove(on, errand.many, this::redraw)));
                return;
            }
        } catch (Trouble t) {
            say(on.words(t), R.color.red, 16);
            return;
        }
        byte[][] got = {null};
        Asked asked;
        try {
            asked = Vault.asked(on);
        } catch (Trouble t) {
            say(on.words(t), R.color.red, 16);
            return;
        }
        pill(Look.Pill.FULL, R.string.go_on, 28, () -> on.go(new Cable(on, R.string.hand_why, R.string.hand_approve,
            (Keep k, org.avilalabs.allodialkey.core.Device d, boolean other, boolean over) -> { if (got[0] == null) got[0] = errand.ask(d, asked); },
            () -> by.answer(got[0]))));
    }

    /** The numbers can be compared with the device.  Nobody has to go through the names. */
    private void many(Many m) {
        say(on.getResources().getQuantityString(m.isMove() ? R.plurals.hand_move : R.plurals.hand_many, m.names.size(), m.names.size()));
        if (m.isMove()) say(on.getText(R.string.hand_move_when), R.color.ink, 12);
        for (Many.App a : m.apps)
            say(on.getString(a.isChat() ? R.string.hand_many_chat : a.isPay() ? R.string.hand_many_pay : R.string.hand_many_file, a.generation), R.color.ink, 12);
        say(on.getText(R.string.hand_many_compare), R.color.mid, 12);
        if (names) say(String.join("\n", m.names), R.color.mid, 16);
        else pill(Look.Pill.PLAIN, R.string.hand_many_names, 6, () -> {
            names = true;
            redraw();
        });
    }

    /** Everything that will be signed, so that it can be compared with the device. */
    private void signature(Statement s) {
        if (s.isReplace()) {
            say(on.getString(R.string.hand_replace, s.contact));
            say(on.getString(R.string.hand_replace_number, s.generation), R.color.ink, 12);
        } else {
            say(on.getString(R.string.hand_prove, s.contact));
            say(on.getString(R.string.hand_about, s.about), R.color.ink, 12);
            say(on.getString(R.string.hand_code, s.code), R.color.ink, 4);
        }
        say(on.getString(R.string.hand_context, s.context), R.color.mid, 12);
    }

    /** Something that this app does not do for that one. */
    static final class Bad extends Page {
        private final Trouble why;

        Bad(MainActivity on, Trouble why) {
            super(on);
            this.why = why;
        }

        @Override void draw() {
            title(on.getText(R.string.hand_bad));
            say(on.words(why), R.color.red, 12);
            pill(Look.Pill.FULL, R.string.back, 28, on::finish);
        }
    }
}
