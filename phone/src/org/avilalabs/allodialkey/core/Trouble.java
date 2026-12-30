package org.avilalabs.allodialkey.core;

/** Something the person has to hear about.  The words are in res/values/strings.xml, as trouble_ and the name. */
public class Trouble extends Exception {
    public enum What {
        // names and the list
        NOT_A_SITE, LOGIN_LONG, IN_LIST, LIST_FULL, TOO_MANY, CHANGING, GONE,
        NOT_A_LIST, SEALED_OTHERWISE, NEWER_LIST, OTHER_IDENTITY, KEY_GONE,
        LIST_DAMAGED, UNREADABLE,
        // codes from the computer
        NOT_A_PAIRING, TOO_FAR, CHARACTERS, NEWER_CODE, OLD_CODE, OTHER_CODE,
        // the words of a seed
        WORDS_MISSING, WORDS_WRONG, WORDS_OTHER, WORDS_NOT_OLD, NO_DEVICE, HAS_KEY,
        // another app of ours
        NOT_FOR_THIS, NEWER_ASK, LOCK_SEEDS, SIGNERS, TOO_LONG_AT_ONCE, USED_RANDOM, OLD_NUMBER, BAD_SIGNATURE,
        // a link from a site
        NOT_A_LINK, ELSEWHERE, NO_PASSKEYS_HERE, OTHER_SITE, OTHER_KIND, NO_PASSKEY, NO_BROWSER, LONG_ANSWER, SEVERAL_SEEDS,
        // the device
        DAMAGED, BAD_ANSWER, REFUSED, STOPPED, LOCKED_ITSELF, NOT_OURS, NO_SECRET, NOT_UNLOCKED, NOT_SET_UP, SILENT,
        UNPLUGGED, CANCELLED, SEVERAL, USB_REFUSED, USB_STRANGE, SEED_REPLACED, OTHER_SEED, HAVE_KEY,
        // the list it carries
        OLD_SOFTWARE, NEWER_APP, TOO_LONG, LATER, NOT_SYNCED, OTHER_LIST,
        // the phone
        NO_SCREEN_LOCK, KEY_LOST, NOT_KEPT, FILE, CAMERA, SIGNED_WRONG, INSIDE
    }

    public final What what;

    public Trouble(What what) { this(what, null); }

    public Trouble(What what, String more) {
        super(more == null ? what.name() : more);
        this.what = what;
    }

    /** An everyday key that is not here, which the device may be able to give. */
    public static final class NeedsKey extends Trouble {
        public final int generation;
        /** The password it is for.  Null if it is for a list. */
        public final Sites.How how;

        public NeedsKey(int generation, Sites.How how) {
            super(What.KEY_GONE, "generation " + generation);
            this.generation = generation;
            this.how = how;
        }
    }
}
