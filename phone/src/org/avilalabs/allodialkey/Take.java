package org.avilalabs.allodialkey;

import org.avilalabs.allodialkey.core.Trouble;

/** Take in a list, from the computer's codes or a saved copy, and get the everyday key for it if it needs another. */
final class Take {
    private Take() { }

    static void list(MainActivity on, Page p, byte[] raw) {
        int n;
        boolean first = Vault.keep.sites() == null;
        try {
            n = Vault.keep.merge(raw);
        } catch (Trouble.NeedsKey k) {
            boolean newer = k.generation > Vault.keep.generation();
            on.go(new Cable(on, newer ? R.string.key_newer : R.string.key_earlier, k.generation,
                () -> list(on, p, raw)));
            return;
        } catch (Trouble t) {
            p.trouble(t);
            return;
        }
        try {
            Vault.saveList(on);
        } catch (Trouble t) {
            p.trouble(t);
            return;
        }
        on.start();
        on.top().note(first ? on.getText(R.string.list_ready) : n == 0 ? on.getText(R.string.list_known)
            : on.getResources().getQuantityString(R.plurals.list_taken, n, n));
    }
}
