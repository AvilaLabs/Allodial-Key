package org.avilalabs.allodialkey;

import org.avilalabs.allodialkey.core.Trouble;

/** Take in a saved copy of the list, and get the everyday key for it if it needs another. */
final class Take {
    private Take() { }

    static void list(MainActivity on, Page p, byte[] raw) {
        int n;
        try {
            n = Vault.keep.merge(raw);
            Vault.saveList(on);
        } catch (Trouble.NeedsKey k) {
            boolean newer = k.generation > Vault.keep.generation();
            on.go(Cable.key(on, newer ? R.string.key_newer : R.string.key_earlier, k.generation, raw,
                () -> list(on, p, raw)));
            return;
        } catch (Trouble t) {
            p.trouble(t);
            return;
        }
        p.note(n == 0 ? on.getText(R.string.list_known) : taken(on, n));
    }

    static CharSequence taken(MainActivity on, int n) {
        return on.getResources().getQuantityString(R.plurals.list_taken, n, n);
    }
}
