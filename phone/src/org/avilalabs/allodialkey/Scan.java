package org.avilalabs.allodialkey;

import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.ImageFormat;
import android.graphics.Paint;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.media.Image;
import android.media.ImageReader;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.util.Size;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.widget.TextView;
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.avilalabs.allodialkey.core.Bytes;
import org.avilalabs.allodialkey.core.Native;
import org.avilalabs.allodialkey.core.Pieces;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The camera, pointed at the codes on a computer's screen. */
final class Scan extends Page implements SurfaceHolder.Callback {
    interface Got { void of(Scan page, byte[] raw); }

    private final int title, text;
    private final Got got;
    private final Handler main = new Handler(Looper.getMainLooper());
    private Pieces pieces = new Pieces();
    private TextView heard;
    private Parts parts;
    private SurfaceView view;
    private Eye eye;
    private boolean ended;

    Scan(MainActivity on, int title, int text, Got got) {
        super(on);
        this.title = title;
        this.text = text;
        this.got = got;
    }

    @Override void draw() {
        title(on.getText(title));
        say(on.getText(text));
        if (Extra.code(0) == null) {
            view = new Finder(on);
            view.setSecure(!Extra.pictures());
            view.getHolder().addCallback(this);
            add(view, 20);
        }
        parts = new Parts(on);
        add(parts, 16);
        heard = say(on.getText(R.string.scan_none), R.color.ink, 10);
        heard.setKeepScreenOn(true);
        pill(Look.Pill.PLAIN, R.string.cancel, 6, () -> on.leave(this));
    }

    @Override void shown() {
        if (Extra.code(0) != null) pretend(0);
        else if (on.camera(this) && view != null && view.getHolder().getSurface().isValid())
            surfaceCreated(view.getHolder());
    }

    @Override void gone() {
        ended = true;
        surfaceDestroyed(null);
        pieces = new Pieces();
    }

    private void pretend(int n) {
        if (ended) return;
        byte[][] c = Extra.code(n);
        int size = ByteBuffer.wrap(c[1]).getInt();
        hear(Native.readCode(c[0], size, size));
        main.postDelayed(() -> pretend(n + 1), 100);
    }

    private void hear(byte[] code) {
        if (ended || code == null) return;
        Pieces.Heard h = pieces.take(new String(code, StandardCharsets.ISO_8859_1));
        Bytes.wipe(code);
        parts.show(pieces);
        if (h == Pieces.Heard.NOT_OURS) heard.setText(R.string.scan_other);
        else if (h == Pieces.Heard.DAMAGED) heard.setText(R.string.scan_damaged);
        else heard.setText(on.getString(R.string.scan_found, pieces.found(), pieces.count()));
        if (h != Pieces.Heard.WHOLE) return;
        ended = true;
        got.of(this, pieces.whole());
    }

    // -- the camera

    @Override public void surfaceCreated(SurfaceHolder h) {
        if (eye != null || ended || on.checkSelfPermission(android.Manifest.permission.CAMERA)
            != android.content.pm.PackageManager.PERMISSION_GRANTED) return;
        eye = new Eye();
        eye.open(h);
    }

    @Override public void surfaceChanged(SurfaceHolder h, int format, int w, int height) { }

    @Override public void surfaceDestroyed(SurfaceHolder h) {
        if (eye != null) eye.close();
        eye = null;
    }

    /** One use of the camera, on a thread of its own. */
    private final class Eye extends CameraDevice.StateCallback {
        private final HandlerThread thread = new HandlerThread("camera");
        private final CameraManager cameras = on.getSystemService(CameraManager.class);
        private Handler there;
        private CameraDevice camera;
        private ImageReader pictures;
        private Surface shown;
        private byte[] gray;

        @SuppressLint("MissingPermission") void open(SurfaceHolder h) {
            thread.start();
            there = new Handler(thread.getLooper());
            try {
                String best = null;
                for (String id : cameras.getCameraIdList()) {
                    Integer way = cameras.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING);
                    if (best == null || way != null && way == CameraCharacteristics.LENS_FACING_BACK) best = id;
                    if (way != null && way == CameraCharacteristics.LENS_FACING_BACK) break;
                }
                if (best == null) throw new CameraAccessException(CameraAccessException.CAMERA_ERROR);
                Size s = size(cameras.getCameraCharacteristics(best)
                    .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP).getOutputSizes(ImageFormat.YUV_420_888));
                h.setFixedSize(s.getWidth(), s.getHeight());
                ((Finder) view).shape(s);
                shown = h.getSurface();
                pictures = ImageReader.newInstance(s.getWidth(), s.getHeight(), ImageFormat.YUV_420_888, 2);
                pictures.setOnImageAvailableListener(this::look, there);
                cameras.openCamera(best, this, there);
            } catch (CameraAccessException | RuntimeException e) {
                failed();
            }
        }

        /** The largest the reader takes, and rather a square one: codes are square. */
        private Size size(Size[] all) {
            Size best = null;
            for (Size s : all) {
                if (s.getWidth() > 1280 || s.getHeight() > 1280) continue;
                if (best == null || s.getHeight() > best.getHeight() || s.getHeight() == best.getHeight()
                    && s.getWidth() < best.getWidth()) best = s;
            }
            if (best == null) throw new IllegalStateException("size");
            return best;
        }

        private void failed() { main.post(() -> { if (eye == this && !ended)
            on.leave(Scan.this, new Trouble(What.CAMERA)); }); }

        @Override public void onOpened(CameraDevice c) {
            camera = c;
            try {
                CaptureRequest.Builder r = c.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                r.addTarget(shown);
                r.addTarget(pictures.getSurface());
                r.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
                c.createCaptureSession(new SessionConfiguration(SessionConfiguration.SESSION_REGULAR,
                    Arrays.asList(new OutputConfiguration(shown), new OutputConfiguration(pictures.getSurface())),
                        there::post,
                    new CameraCaptureSession.StateCallback() {
                        @Override public void onConfigured(CameraCaptureSession s) {
                            try {
                                s.setRepeatingRequest(r.build(), null, there);
                            } catch (CameraAccessException | IllegalStateException e) {
                                failed();
                            }
                        }

                        @Override public void onConfigureFailed(CameraCaptureSession s) { failed(); }
                    }));
            } catch (CameraAccessException | RuntimeException e) {
                failed();
            }
        }

        @Override public void onDisconnected(CameraDevice c) { c.close(); }

        @Override public void onError(CameraDevice c, int code) {
            c.close();
            failed();
        }

        private void look(ImageReader r) {
            try (Image i = r.acquireLatestImage()) {
                if (i == null) return;
                Image.Plane p = i.getPlanes()[0];
                int w = i.getWidth(), h = i.getHeight();
                ByteBuffer b = p.getBuffer();
                if (gray == null) gray = new byte[w * h];
                for (int y = 0; y < h; y++) {
                    ((Buffer) b).position(y * p.getRowStride());
                    b.get(gray, y * w, w);
                }
                byte[] code = Native.readCode(gray, w, h);
                if (code != null) main.post(() -> { if (eye == this) hear(code); });
            } catch (IllegalStateException e) {     // it was closed meanwhile
            }
        }

        void close() {
            there.post(() -> {
                if (camera != null) camera.close();
                if (pictures != null) pictures.close();
                Bytes.wipe(gray);
                Native.readCode(null, 0, 0);
                thread.quitSafely();
            });
        }
    }

    /** What the camera sees, in its own shape, and not more than half as high as the screen. */
    private static final class Finder extends SurfaceView {
        private float ratio = 3f / 4;

        Finder(Context c) { super(c); }

        void shape(Size s) {
            ratio = (float) s.getHeight() / s.getWidth();
            requestLayout();
        }

        @Override protected void onMeasure(int w, int h) {
            boolean wide = getResources().getConfiguration().orientation
                == android.content.res.Configuration.ORIENTATION_LANDSCAPE;
            float shape = wide ? 1 / ratio : ratio;     // width by height
            int top = getResources().getDisplayMetrics().heightPixels / 2,
                width = Math.min(MeasureSpec.getSize(w), Math.round(top * shape));
            setMeasuredDimension(width, Math.round(width / shape));
        }
    }

    /** Which of the codes are here, as one line of small bars. */
    private static final class Parts extends View {
        private final Paint paint = new Paint();
        private Pieces pieces = new Pieces();

        Parts(Context c) { super(c); }

        void show(Pieces p) {
            pieces = p;
            setVisibility(p.count() > 1 ? VISIBLE : INVISIBLE);
            invalidate();
        }

        @Override protected void onMeasure(int w, int h) { setMeasuredDimension(MeasureSpec.getSize(w),
            Look.dp(getContext(), 6)); }

        @Override protected void onDraw(Canvas c) {
            int n = pieces.count();
            if (n < 2) return;
            float each = (float) getWidth() / n, gap = each > 6 ? Look.dp(getContext(), 1) : 0;
            for (int i = 0; i < n; i++) {
                paint.setColor(getContext().getColor(pieces.has(i) ? R.color.copper : R.color.line));
                c.drawRect(i * each, 0, (i + 1) * each - gap, getHeight(), paint);
            }
        }
    }
}
