package org.avilalabs.allodialkey;

import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.hardware.usb.UsbRequest;
import java.io.IOException;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.TimeoutException;

import org.avilalabs.allodialkey.core.Line;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The cable: a serial line at 115200 8N1.  A board is reset by one of DTR and RTS being on without the other, so both
 * are set in one request, and left alone at the end. */
final class UsbLine implements Line {
    private static final int BAUD = 115200, OUT = 0x21, VENDOR_OUT = 0x40, CP_OUT = 0x41;

    private enum Chip { CDC, CH340, CP210X }

    private final UsbManager manager;
    private final UsbDevice device;
    private final UsbDeviceConnection usb;
    private final UsbRequest reading = new UsbRequest();
    private final ByteBuffer in = ByteBuffer.allocateDirect(4096);
    private UsbEndpoint from, to;
    private boolean waiting;

    // as res/xml/devices.xml
    private static Chip chip(UsbDevice d) {
        switch (d.getVendorId() << 16 | d.getProductId()) {
            case 0x1a8655d4: case 0x303a1001: case 0x303a4001: return Chip.CDC;
            case 0x1a867523: return Chip.CH340;
            case 0x10c4ea60: return Chip.CP210X;
            default: return null;
        }
    }

    /** The device that is plugged in, or null. */
    static UsbDevice find(UsbManager m) throws Trouble {
        UsbDevice found = null;
        for (UsbDevice d : m.getDeviceList().values()) {
            if (chip(d) == null) continue;
            if (found != null) throw new Trouble(What.SEVERAL);
            found = d;
        }
        return found;
    }

    UsbLine(UsbManager manager, UsbDevice device) throws IOException, Trouble {
        this.manager = manager;
        this.device = device;
        usb = manager.openDevice(device);
        if (usb == null) throw new IOException("open");
        try {
            int control = -1;
            for (int i = 0; i < device.getInterfaceCount(); i++) {
                UsbInterface f = device.getInterface(i);
                if (f.getInterfaceClass() == UsbConstants.USB_CLASS_COMM && control < 0) {
                    if (!usb.claimInterface(f, true)) throw new Trouble(What.USB_STRANGE);
                    control = f.getId();
                }
                if (from != null || f.getInterfaceClass() != UsbConstants.USB_CLASS_CDC_DATA && f.getInterfaceClass()
                    != UsbConstants.USB_CLASS_VENDOR_SPEC) continue;
                UsbEndpoint a = null, b = null;
                for (int k = 0; k < f.getEndpointCount(); k++) {
                    UsbEndpoint e = f.getEndpoint(k);
                    if (e.getType() != UsbConstants.USB_ENDPOINT_XFER_BULK) continue;
                    if (e.getDirection() == UsbConstants.USB_DIR_IN) a = e; else b = e;
                }
                if (a == null || b == null) continue;
                if (!usb.claimInterface(f, true)) throw new Trouble(What.USB_STRANGE);
                from = a;
                to = b;
            }
            if (from == null) throw new Trouble(What.USB_STRANGE);
            begin(chip(device), Math.max(control, 0));
            if (!reading.initialize(usb, from)) throw new IOException("read");
        } catch (IOException | Trouble e) {
            usb.close();
            throw e;
        }
    }

    private void tell(int type, int request, int value, int index, byte... data) throws IOException {
        if (usb.controlTransfer(type, request, value, index, data, data.length, 1000) < 0)
            throw new IOException("control");
    }

    private void begin(Chip chip, int control) throws IOException {
        byte[] baud = {(byte) BAUD, (byte) (BAUD >> 8), (byte) (BAUD >> 16), 0};
        switch (chip) {
            case CDC:
                tell(OUT, 0x20, 0, control, Arrays.copyOf(new byte[] {baud[0], baud[1], baud[2], 0, 0, 0, 8}, 7));
                tell(OUT, 0x22, 3, control);
                break;
            case CP210X:
                tell(CP_OUT, 0x00, 1, 0);               // on
                tell(CP_OUT, 0x1e, 0, 0, baud);
                tell(CP_OUT, 0x03, 0x0800, 0);          // 8N1
                tell(CP_OUT, 0x07, 0x0303, 0);          // both lines
                break;
            case CH340:
                tell(VENDOR_OUT, 0xa1, 0, 0);           // on
                tell(VENDOR_OUT, 0x9a, 0x1312, 0xcc83); // the divisor for 115200, sent without waiting for more
                tell(VENDOR_OUT, 0x9a, 0x2518, 0x00c3); // 8N1, both ways
                tell(VENDOR_OUT, 0xa4, ~0x60 & 0xffff, 0);      // both lines
                break;
        }
    }

    @Override public void write(byte[] data) throws IOException {
        for (int at = 0; at < data.length; ) {
            int n = usb.bulkTransfer(to, data, at, Math.min(data.length - at, 4096), 5000);
            if (n <= 0) throw new IOException("write");
            at += n;
        }
    }

    /** One request waits in the system all the time, so nothing is lost between two calls. */
    @Override public byte[] read(int millis) throws IOException {
        if (!waiting) {
            ((Buffer) in).clear();
            if (!reading.queue(in)) throw new IOException("read");
            waiting = true;
        }
        try {
            if (usb.requestWait(Math.max(1, millis)) != reading) throw new IOException("read");
        } catch (TimeoutException e) {
            if (!manager.getDeviceList().containsKey(device.getDeviceName())) throw new IOException("unplugged");
            return new byte[0];
        }
        waiting = false;
        byte[] out = new byte[in.position()];
        ((Buffer) in).flip();
        in.get(out);
        if (out.length == 0 && !manager.getDeviceList().containsKey(device.getDeviceName()))
            throw new IOException("unplugged");
        return out;
    }

    @Override public void close() {
        reading.cancel();
        reading.close();
        usb.close();
    }
}
