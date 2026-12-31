// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.net.InetAddress;
import org.json.JSONArray;
import org.json.JSONObject;

/** Android's side of the tunnel. It lives while the VPN is on. */
public final class TunnelService extends VpnService {
    private static final String CHANNEL = "vpn";
    private static final String HOLD = "dev.chimera.app.HOLD";
    private static final String OFF = "dev.chimera.app.OFF";
    private static final int NOTE = 1;
    private static final Object lock = new Object();
    private static TunnelService running;

    @Override
    public void onCreate() {
        super.onCreate();
        synchronized (lock) {
            running = this;
            lock.notifyAll();
        }
    }

    @Override
    public void onDestroy() {
        synchronized (lock) {
            if (running == this) running = null;
        }
        super.onDestroy();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        String action = intent == null ? null : intent.getAction();
        front();
        KeeperService.keep(this, true);
        if (OFF.equals(action)) {
            Core.tell("disconnect", "button in the notification");
        } else if (!HOLD.equals(action)) {
            // Android starts it: always-on VPN, or again after it had to close it.
            Core.state = "connecting";
            Core.tell("connect", "");
        }
        return START_STICKY;
    }

    static void startAgain(Context c) {
        try {
            c.startForegroundService(new Intent(c, TunnelService.class));
        } catch (RuntimeException e) {
            Log.w(Core.TAG, "start again", e);
        }
    }

    /** Another VPN took over, or the user withdrew the permission. */
    @Override
    public void onRevoke() {
        Core.tell("disconnect", "Android gave the VPN to another app or took the permission away");
    }

    private void front() {
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTE, note(this), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
            } else {
                startForeground(NOTE, note(this));
            }
        } catch (RuntimeException e) {
            Log.w(Core.TAG, "foreground", e); // the VPN works without, Android may just end it sooner
        }
    }

    private static Notification note(Context c) {
        NotificationManager m = c.getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW);
        channel.setShowBadge(false);
        m.createNotificationChannel(channel);
        String text;
        switch (Core.state) {
            case "on": text = "Connected"; break;
            case "blocked": text = "Not connected. The internet is blocked."; break;
            default: text = "Connecting…";
        }
        PendingIntent open = PendingIntent.getActivity(c, 0, new Intent(c, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent off = PendingIntent.getService(c, 0, new Intent(c, TunnelService.class).setAction(OFF), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.status)
                .setContentTitle("Chimera")
                .setContentText(text)
                .setContentIntent(open)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(null, "OFF", off).build())
                .build();
    }

    /** Shows the state; without a tunnel the service is not needed. */
    static void show(Context c) {
        TunnelService s;
        synchronized (lock) {
            s = running;
        }
        KeeperService.keep(c, s != null && !Core.state.equals("off"));
        if (s == null) return;
        if (Core.state.equals("off")) {
            s.stopForeground(STOP_FOREGROUND_REMOVE);
            s.stopSelf();
        } else {
            s.front();
        }
    }

    static void end() {
        KeeperService.keep(Core.context(), false);
        synchronized (lock) {
            if (running == null) return;
            running.stopForeground(STOP_FOREGROUND_REMOVE);
            running.stopSelf();
        }
    }

    static boolean letOut(int socket) {
        TunnelService s;
        synchronized (lock) {
            s = running;
        }
        return s == null || s.protect(socket); // without a service there is no tunnel yet
    }

    static boolean[] alwaysOn() {
        synchronized (lock) {
            if (running == null || Build.VERSION.SDK_INT < 29) return new boolean[] {false, false};
            return new boolean[] {running.isAlwaysOn(), running.isLockdownEnabled()};
        }
    }

    /** Runs on a thread of Go. The first time, Android asks the user. */
    static int establish(Context c, String json) throws Exception {
        MainActivity.askPermission(c);
        TunnelService s;
        synchronized (lock) {
            if (running == null) {
                c.startForegroundService(new Intent(c, TunnelService.class).setAction(HOLD));
                for (long end = System.currentTimeMillis() + 10000; running == null; ) {
                    long left = end - System.currentTimeMillis();
                    if (left <= 0) throw new Exception("Android did not start the VPN service. Please try again.");
                    lock.wait(left);
                }
            }
            s = running;
        }
        JSONObject o = new JSONObject(json);
        Builder b = s.new Builder().setSession("Chimera").setMtu(o.getInt("mtu"));
        b.setConfigureIntent(PendingIntent.getActivity(c, 0, new Intent(c, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
        for (String p : list(o, "addresses")) b.addAddress(InetAddress.getByName(host(p)), bits(p));
        for (String p : list(o, "routes")) b.addRoute(InetAddress.getByName(host(p)), bits(p));
        for (String d : list(o, "dns")) b.addDnsServer(InetAddress.getByName(d));
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
        ParcelFileDescriptor fd = b.establish();
        if (fd == null) throw new Exception("Android did not allow the VPN. Another VPN may be set as always-on.");
        return fd.detachFd();
    }

    private static String host(String prefix) {
        return prefix.substring(0, prefix.indexOf('/'));
    }

    private static int bits(String prefix) {
        return Integer.parseInt(prefix.substring(prefix.indexOf('/') + 1));
    }

    private static String[] list(JSONObject o, String name) throws Exception {
        JSONArray a = o.optJSONArray(name);
        String[] out = new String[a == null ? 0 : a.length()];
        for (int i = 0; i < out.length; i++) out[i] = a.getString(i);
        return out;
    }
}
