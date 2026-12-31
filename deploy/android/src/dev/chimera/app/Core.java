// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.widget.Toast;

/** The bridge to the program that all systems share (apps/chimera, in Go). */
public final class Core {
    static final String TAG = "Chimera";
    static final Handler main = new Handler(Looper.getMainLooper());

    private static Context context;
    private static String page;
    static volatile String state = "off"; // off, connecting, on, blocked

    private Core() {}

    private static native void start(String files, String cache);

    private static native void toGo(String what, String arg);

    static synchronized void begin(Context c) {
        if (context != null) return;
        context = c.getApplicationContext();
        System.loadLibrary("chimera");
        start(context.getFilesDir().getPath(), context.getCacheDir().getPath());
        Networks.watch(context);
    }

    static Context context() {
        return context;
    }

    static void tell(String what, String arg) {
        toGo(what, arg);
    }

    /** The private address of the page, or null while the program starts. */
    static synchronized String page() {
        return page;
    }

    /** Called from Go, on any thread. */
    @SuppressWarnings("unused")
    static String fromGo(String what, String arg) {
        switch (what) {
            case "ready":
                synchronized (Core.class) {
                    page = arg;
                }
                main.post(MainActivity::pageReady);
                return "";
            case "establish":
                try {
                    return "fd " + TunnelService.establish(context, arg);
                } catch (InterruptedException e) {
                    return "interrupted";
                } catch (Exception e) {
                    Log.w(TAG, "establish", e);
                    return e.getMessage() == null ? e.toString() : e.getMessage();
                }
            case "gone":
                Networks.tunnelGone();
                return "";
            case "up":
                return Networks.tunnelUp(arg) ? "ok" : "no";
            case "protect":
                return TunnelService.letOut(Integer.parseInt(arg)) ? "ok" : "no";
            case "state":
                state = arg;
                main.post(() -> TunnelService.show(context));
                return "";
            case "problem":
                main.post(() -> Toast.makeText(context, arg, Toast.LENGTH_LONG).show());
                return "";
            case "ended":
                if (!arg.isEmpty()) Log.e(TAG, "ended: " + arg);
                main.post(() -> {
                    MainActivity.end();
                    TunnelService.end();
                    main.postDelayed(() -> System.exit(0), 300);
                });
                return "";
            default:
                return "";
        }
    }
}
