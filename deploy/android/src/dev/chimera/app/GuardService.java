// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.app.Service;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;

/**
 * Runs in a small process of its own while the VPN is on, and notices at once
 * if the app is ended. Without it Android sometimes takes the app for unused
 * in the very moment it starts it again, and stops it.
 */
public final class GuardService extends Service {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable again = this::again;
    private final ServiceConnection app = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName n, IBinder b) {
            main.removeCallbacks(again);
        }

        @Override
        public void onServiceDisconnected(ComponentName n) {
            Log.i(Core.TAG, "The app was ended while the VPN was on. Turning it on again.");
            main.postDelayed(again, 500); // Android has to notice first, or the start gets lost
        }
    };

    /** Until the app is there again. */
    private void again() {
        TunnelService.startAgain(this);
        main.postDelayed(again, 5000);
    }

    private boolean bound;

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (!bound) bound = bindService(new Intent(this, KeeperService.class), app, Context.BIND_AUTO_CREATE);
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        main.removeCallbacks(again);
        if (bound) unbindService(app);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
