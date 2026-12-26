package org.avilalabs.allodialkey;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Arrays;

import org.avilalabs.allodialkey.core.Line;

/** The software device, for tests.  Never in a release: build.sh looks. */
public final class TcpLine implements Line {
    private final Socket socket = new Socket();

    public TcpLine(String host, int port) throws IOException { socket.connect(new InetSocketAddress(host, port),
        5000); }

    @Override public void write(byte[] data) throws IOException { socket.getOutputStream().write(data); }

    @Override public byte[] read(int millis) throws IOException {
        byte[] b = new byte[4096];
        socket.setSoTimeout(Math.max(1, millis));
        try {
            int n = socket.getInputStream().read(b);
            if (n < 0) throw new IOException("closed");
            return Arrays.copyOf(b, n);
        } catch (SocketTimeoutException e) {
            return new byte[0];
        }
    }

    @Override public void close() {
        try {
            socket.close();
        } catch (IOException e) {
        }
    }
}
