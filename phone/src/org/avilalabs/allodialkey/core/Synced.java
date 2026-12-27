package org.avilalabs.allodialkey.core;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/** How this phone's list and the device's stood when they were last compared (host/desktop/carry.py). */
public final class Synced {
    public enum State { NEVER, SAME, CHANGED, OLD_SOFTWARE, NEWER_APP, TOO_LONG }

    static final Synced NEVER = new Synced(State.NEVER, new byte[0], new byte[0], 0);
    final State state;
    final byte[] device, file;      // the hash of the device's list, and of this phone's file, when both were the same
    public final long at;           // when that was, or 0

    Synced(State state, byte[] device, byte[] file, long at) {
        this.state = state;
        this.device = device;
        this.file = file;
        this.at = at;
    }

    /** The same, but the device's list could not be used or replaced. */
    Synced but(State now) { return new Synced(now, device, file, at); }

    public byte[] write() {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("state", state.name());
        d.put("device", device);
        d.put("file", file);
        d.put("at", at);
        return Cbor.encode(d);
    }

    /** Nothing depends on it but some work done again, so one that cannot be read is none. */
    static Synced read(byte[] raw) {
        try {
            Map<?, ?> d = (Map<?, ?>) Cbor.decode(raw);
            return new Synced(State.valueOf((String) d.get("state")), ((byte[]) d.get("device")).clone(),
                ((byte[]) d.get("file")).clone(), (Long) d.get("at"));
        } catch (Cbor.Bad | RuntimeException e) {
            return NEVER;
        }
    }

    boolean isOf(byte[] list) { return state == State.SAME && Arrays.equals(file, Bytes.sha256(list)); }
}
