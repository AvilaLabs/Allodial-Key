package org.avilalabs.allodialkey.core;

import java.io.IOException;

/** What carries bytes to the device and back.  An IOException means that it is gone. */
public interface Line extends AutoCloseable {
    void write(byte[] data) throws IOException;

    /** What has arrived, waiting up to this long; empty if nothing has. */
    byte[] read(int millis) throws IOException;

    @Override void close();
}
