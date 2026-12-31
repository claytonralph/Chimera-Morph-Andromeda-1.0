// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.hardware.Camera;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Gravity;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.widget.FrameLayout;
import android.widget.TextView;
import java.util.List;
import java.util.TreeMap;

/** Reads the QR codes of a profile. Pictures never leave this class. */
@SuppressWarnings("deprecation") // the old camera interface works on every phone, without more libraries
public final class ScanActivity extends Activity implements SurfaceHolder.Callback, Camera.PreviewCallback {
    static final String CODES = "codes";

    private final TreeMap<String, String> found = new TreeMap<>();
    private SurfaceView view;
    private TextView text;
    private Camera camera;
    private HandlerThread thread;
    private Handler reader;
    private int width, height;
    private volatile boolean surface;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        FrameLayout all = new FrameLayout(this);
        all.setBackgroundColor(Color.BLACK);
        view = new SurfaceView(this);
        view.getHolder().addCallback(this);
        all.addView(view, new FrameLayout.LayoutParams(-1, -1, Gravity.CENTER));
        text = new TextView(this);
        text.setTextColor(Color.WHITE);
        text.setTextSize(18);
        text.setGravity(Gravity.CENTER);
        text.setBackgroundColor(0xb0000000);
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        text.setPadding(pad, pad, pad, 3 * pad);
        text.setText("Point the camera at the QR code");
        all.addView(text, new FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM));
        setContentView(all);
        thread = new HandlerThread("scan");
        thread.start();
        reader = new Handler(thread.getLooper());
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.CAMERA}, 0);
        }
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] names, int[] results) {
        if (results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) reader.post(this::open);
        else text.setText("Chimera may not use the camera. Allow it in Android's settings, or import the profile as a file.");
    }

    @Override
    public void surfaceCreated(SurfaceHolder h) {
        surface = true;
        reader.post(this::open);
    }

    @Override
    public void surfaceChanged(SurfaceHolder h, int f, int w, int hh) {}

    @Override
    public void surfaceDestroyed(SurfaceHolder h) {
        surface = false;
        reader.post(this::close);
    }

    // The camera belongs to the reader's thread: some phones need seconds to
    // open it, and the screen must not wait for that.
    private void open() {
        if (!surface || camera != null || checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return;
        try {
            int back = 0;
            Camera.CameraInfo info = new Camera.CameraInfo();
            for (int i = 0; i < Camera.getNumberOfCameras(); i++) {
                Camera.getCameraInfo(i, info);
                if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) {
                    back = i;
                    break;
                }
            }
            Camera.getCameraInfo(back, info);
            camera = Camera.open(back);
            Camera.Parameters p = camera.getParameters();
            Camera.Size best = null;
            for (Camera.Size s : p.getSupportedPreviewSizes()) { // about 1280x720 reads well and stays quick
                if (best == null || Math.abs(s.width * s.height - 1280 * 720) < Math.abs(best.width * best.height - 1280 * 720)) best = s;
            }
            p.setPreviewSize(best.width, best.height);
            width = best.width;
            height = best.height;
            List<String> focus = p.getSupportedFocusModes();
            if (focus != null && focus.contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) p.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            camera.setParameters(p);
            boolean front = info.facing == Camera.CameraInfo.CAMERA_FACING_FRONT;
            camera.setDisplayOrientation(front ? (360 - info.orientation) % 360 : info.orientation);
            boolean turned = info.orientation % 180 != 0;
            runOnUiThread(() -> fit(turned));
            camera.setPreviewDisplay(view.getHolder());
            camera.startPreview();
            camera.setOneShotPreviewCallback(this);
        } catch (Exception e) {
            close();
            say("The camera could not be opened. You can import the profile as a file instead.");
        }
    }

    /** Fills the screen without stretching the picture. */
    private void fit(boolean turned) {
        FrameLayout parent = (FrameLayout) view.getParent();
        float w = turned ? height : width, h = turned ? width : height;
        float scale = Math.max(parent.getWidth() / w, parent.getHeight() / h);
        view.setLayoutParams(new FrameLayout.LayoutParams((int) (w * scale), (int) (h * scale), Gravity.CENTER));
    }

    @Override
    public void onPreviewFrame(byte[] data, Camera c) {
        String code = Qr.read(data, width, height);
        runOnUiThread(() -> {
            if (code == null || !take(code)) reader.post(this::next);
        });
    }

    private void next() {
        if (camera != null) camera.setOneShotPreviewCallback(this);
    }

    private void say(String s) {
        runOnUiThread(() -> text.setText(s));
    }

    /** One profile is several codes: CHIMERA/number/how many/checksum/part. */
    private boolean take(String code) {
        String[] f = code.split("/", 5);
        if (!code.startsWith("CHIMERA/") || f.length != 5) {
            finishWith(code);
            return true;
        }
        int count;
        try {
            count = Integer.parseInt(f[2]);
        } catch (NumberFormatException e) {
            return false;
        }
        String family = f[2] + "/" + f[3];
        if (!found.isEmpty() && !found.firstEntry().getValue().split("/", 5)[3].equals(f[3])) found.clear(); // another profile
        found.put(family + "/" + f[1], code);
        if (found.size() >= count) {
            finishWith(found.values().toArray(new String[0]));
            return true;
        }
        text.setText("Read " + found.size() + " of " + count + ". Hold the phone still…");
        return false;
    }

    private void finishWith(String... codes) {
        setResult(RESULT_OK, new Intent().putExtra(CODES, codes));
        finish();
    }

    private void close() {
        if (camera == null) return;
        camera.setPreviewCallback(null);
        try {
            camera.stopPreview();
        } finally {
            camera.release();
        }
        camera = null;
    }

    @Override
    protected void onDestroy() {
        reader.post(this::close);
        thread.quitSafely();
        super.onDestroy();
    }
}
