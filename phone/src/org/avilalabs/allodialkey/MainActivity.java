package org.avilalabs.allodialkey;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.hardware.usb.UsbManager;
import android.net.Uri;
import android.os.Bundle;
import android.security.keystore.UserNotAuthenticatedException;
import android.view.inputmethod.InputMethodManager;
import android.widget.FrameLayout;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

import org.avilalabs.allodialkey.core.SignIn;
import org.avilalabs.allodialkey.core.Sites;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The app's window: a stack of pages, and what they share. */
public class MainActivity extends Front {
    private static final int SAVE = 1, OPEN = 2, CAMERA = 3;
    static final int FILL = 4;
    static int guests;              // how many questions of other apps are open: HandActivity and PasskeyActivity
    private final Deque<Page> pages = new ArrayDeque<>();
    private final Runnable start = this::start;
    private FrameLayout root;
    private Tab[] tabs;             // once this phone is set up and unlocked
    private int tab;
    private byte[] copy;            // to be written where the person says: sealed, so it may outlast a lock
    private Runnable afterUnlock;
    private String link;            // from a site, not looked at yet
    private boolean seen;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        Extra.hear(getIntent());
        if (plugged(getIntent())) {
            finish();
            return;
        }
        root = new FrameLayout(this);
        Look.window(this, root);
        Vault.LOCKED.add(start);
        start();
        if (b == null) asked(getIntent());
    }

    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        Extra.hear(i);
        if (plugged(i)) moveTaskToBack(true);
        else asked(i);
    }

    /** Android opens this app when a device is plugged in.  While another app has its question open here, the device is for
     * that. */
    private boolean plugged(Intent i) {
        return UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(i.getAction()) && guests > 0;
    }

    /** A link on a site's page that asks the key to sign in.  Coming back from the list of recent apps gives it again. */
    private void asked(Intent i) {
        if (Intent.ACTION_VIEW.equals(i.getAction()) && (i.getFlags() & Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) == 0)
            link = "" + i.getDataString();
    }

    /** By now the app has locked itself, if it was left long enough ago. */
    @Override protected void onResume() {
        super.onResume();
        if (link == null) return;
        String from = link;
        link = null;
        Runnable ask = () -> {
            try {
                go(new Asked(this, SignIn.read(from)));
            } catch (Trouble t) {
                pages.peek().trouble(t);
            }
        };
        if (tabs != null) {
            afterUnlock = ask;
            tab(0);         // whatever was open: the question comes to the front, and once only
            if (tabs == null || afterUnlock == null) return;        // that locked the app, and it asks once it is open
            afterUnlock = null;
            ask.run();
        } else if (Vault.exists(this)) {
            afterUnlock = ask;
        } else {
            pages.peek().note(getText(R.string.fill_not_set_up));
        }
    }

    @Override public void onWindowFocusChanged(boolean has) {
        super.onWindowFocusChanged(has);
        if (has) Clip.sweep(this);
    }

    @Override protected void onStart() {
        super.onStart();
        seen = true;
        Vault.enter(this);
        if (pages.peek() instanceof Pages.Unlock) pages.peek().shown();
        else if (pages.peek() instanceof Tab) redraw(pages.peek());     // Android's settings may say something else now
    }

    @Override protected void onStop() {
        super.onStop();
        seen = false;
        Vault.leave();
    }

    @Override protected void onDestroy() {
        Vault.LOCKED.remove(start);
        clear();
        super.onDestroy();
    }

    boolean isSeen() { return seen; }

    // -- pages

    private void clear() {
        List<Page> all = new ArrayList<>(pages);
        pages.clear();
        for (Page p : all) p.gone();
    }

    /** From the beginning: what there is to do depends on what the phone has. */
    void start() {
        clear();
        root.removeAllViews();
        boolean ready = Vault.exists(this) && Vault.keep != null && Vault.keep.hasKey();
        tabs = null;
        if (ready) {
            Vault.keep.startEmpty();        // if the app was stopped before a list came
            home();
        } else {
            go(!Vault.exists(this) ? new Pages.Start(this) : Vault.keep == null ? new Pages.Unlock(this)
                : new Pages.FirstKey(this));
        }
        if (ready && afterUnlock != null) {
            Runnable next = afterUnlock;
            afterUnlock = null;
            next.run();
        }
    }

    /** Where everything begins once the phone has its key and is unlocked. */
    void home() {
        tabs = new Tab[] {new ListPage(this), new PhonePage(this)};
        tab(0);
    }

    /** This page and nothing else. */
    void only(Page p) {
        clear();
        go(p);
    }

    int tab() { return tab; }

    void tab(int i) {
        clear();
        if (tabs == null) return;       // a page that went locked the app
        tab = i;
        go(tabs[i]);
    }

    /** Whether there is a page below this one to go back to. */
    boolean isAbove(Page p) { return !pages.isEmpty() && pages.peekLast() != p; }

    void go(Page p) {
        pages.push(p);
        redraw(p);
        p.shown();
    }

    /** Leave a page that is done. */
    void leave(Page p) {
        if (!pages.remove(p)) return;
        p.gone();
        if (pages.isEmpty()) start();
        else redraw(pages.peek());
    }

    /** Leave a page and say on the one below it how it went. */
    void leave(Page p, CharSequence note) {
        leave(p);
        pages.peek().note(note);
    }

    void leave(Page p, Trouble t) {
        leave(p);
        pages.peek().trouble(t);
    }

    Page top() { return pages.peek(); }

    void redraw(Page p) {
        if (p != pages.peek()) return;
        getSystemService(InputMethodManager.class).hideSoftInputFromWindow(root.getWindowToken(), 0);
        root.removeAllViews();
        root.addView(p.view());
    }

    @Override public void onBackPressed() {
        Page p = pages.peek();
        if (p != null && p.back()) return;
        if (pages.size() > 1) leave(p);
        else if (tabs != null && tab > 0) tab(0);
        else super.onBackPressed();
    }

    // -- what pages share

    CharSequence words(Trouble t) {
        int id = getResources().getIdentifier("trouble_" + t.what.name().toLowerCase(java.util.Locale.ROOT), "string",
            getPackageName());
        return t.what == What.INSIDE || t.what == What.REFUSED || t.what == What.NOT_KEPT || t.what == What.NOT_SYNCED
            ? getString(id, t.getMessage()) : getText(id);
    }

    /** Keep everything on the phone, asking who is there if that was longer ago than a minute. */
    void save(Page p, Runnable then) {
        if (Vault.keep == null) return;     // locked while the phone asked who it is.  The page to unlock it is there already
        try {
            Vault.save(this);
        } catch (UserNotAuthenticatedException e) {
            Unlock.ask(this, R.string.unlock_keep, () -> save(p, then), () -> {
                p.trouble(new Trouble(What.NOT_KEPT, getString(R.string.not_unlocked)));
            });
            return;
        } catch (Trouble t) {
            p.trouble(t);
            return;
        }
        then.run();
    }

    boolean camera(Page p) {
        if (checkSelfPermission(android.Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) return true;
        requestPermissions(new String[] {android.Manifest.permission.CAMERA}, CAMERA);
        return false;
    }

    @Override public void onRequestPermissionsResult(int what, String[] names, int[] given) {
        Page p = pages.peek();
        if (what != CAMERA || !(p instanceof Scan) || given.length == 0) return;
        if (given[0] == PackageManager.PERMISSION_GRANTED) p.shown();
        else p.trouble(new Trouble(What.CAMERA));
    }

    // -- copies of the list

    void saveCopy() {
        try {
            copy = Vault.keep.sealedList();
        } catch (Trouble t) {
            pages.peek().trouble(t);
            return;
        }
        pick(new Intent(Intent.ACTION_CREATE_DOCUMENT).putExtra(Intent.EXTRA_TITLE, "sites.sealed"), SAVE);
    }

    void openCopy() { pick(new Intent(Intent.ACTION_OPEN_DOCUMENT), OPEN); }

    private void pick(Intent i, int what) {
        try {
            startActivityForResult(i.setType(what == SAVE ? "application/octet-stream"
                : "*/*").addCategory(Intent.CATEGORY_OPENABLE), what);
        } catch (android.content.ActivityNotFoundException e) {
            pages.peek().trouble(new Trouble(What.FILE));
        }
    }

    @Override protected void onActivityResult(int what, int how, Intent data) {
        if (what == FILL && how == RESULT_OK) {
            Runnable chrome = () -> go(new Pages.Chrome(this));
            if (Vault.keep != null) chrome.run();
            else afterUnlock = chrome;
            return;
        }
        if (how != RESULT_OK || data == null || data.getData() == null) return;
        Uri at = data.getData();
        try {
            if (what == SAVE) {
                // Android may have stopped the app meanwhile, and the file is there already, with nothing in it
                if (copy != null || Vault.keep != null) writeCopy(at);
                else afterUnlock = () -> writeCopy(at);
            } else if (what == OPEN) {
                byte[] raw = read(at);
                Runnable take = () -> Take.list(this, pages.peek(), raw);
                if (Vault.keep != null) take.run();
                else afterUnlock = take;
            }
        } catch (IOException | RuntimeException e) {
            pages.peek().trouble(new Trouble(What.FILE));
        }
    }

    private void writeCopy(Uri at) {
        try {
            if (copy == null) copy = Vault.keep.sealedList();
            try (OutputStream out = getContentResolver().openOutputStream(at, "wt")) { out.write(copy); }
            pages.peek().note(getText(R.string.copy_saved));
        } catch (Trouble t) {
            pages.peek().trouble(t);
        } catch (IOException | RuntimeException e) {
            pages.peek().trouble(new Trouble(What.FILE));
        }
        copy = null;
    }

    private byte[] read(Uri at) throws IOException {
        try (InputStream in = getContentResolver().openInputStream(at)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] b = new byte[65536];
            for (int n; (n = in.read(b)) > 0 && out.size() <= Sites.SIZE_MAX; ) out.write(b, 0, n);
            return out.toByteArray();
        }
    }
}
