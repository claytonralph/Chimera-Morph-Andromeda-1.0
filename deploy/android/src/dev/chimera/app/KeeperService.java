// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.util.Log;

/**
 * Brings the VPN back if the app is ended while the VPN is on. Android starts
 * such a service again; the VPN service itself it forgets, because the system
 * is connected to that one and lets go of it first.
 */
public final class KeeperService extends Service {
    static void keep(Context c, boolean on) {
        Class<?>[] all = {GuardService.class, KeeperService.class};
        for (Class<?> one : all) {
            Intent i = new Intent(c, one).setAction("keep");
            try {
                if (on) c.startService(i);
                else c.stopService(i);
            } catch (RuntimeException e) {
                Log.w(Core.TAG, "keeper", e);
            }
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null) {
            Log.i(Core.TAG, "The app was ended while the VPN was on. Turning it on again.");
            TunnelService.startAgain(this);
        }
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return new Binder(); // for GuardService
    }
}
