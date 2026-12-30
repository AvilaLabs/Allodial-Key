package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.util.List;

/** Who can give an everyday key: the device, or the words of the seed while they are on this phone. */
interface Giver {
    Device.Marks marks() throws IOException, Trouble, Device.Refusal;

    /** The everyday branches of a generation, one per seed. */
    List<Branch> everyday(int generation) throws IOException, Trouble, Device.Refusal;

    /** Nothing that it gives is taken any more. */
    boolean isStopped();
}
