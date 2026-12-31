// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import java.net.Inet4Address;
import java.util.HashMap;
import java.util.Map;
import org.json.JSONException;
import org.json.JSONObject;

/** Tells the program which network the phone is on, the VPN aside. */
final class Networks extends ConnectivityManager.NetworkCallback {
    private final Map<Network, NetworkCapabilities> caps = new HashMap<>();
    private final Map<Network, LinkProperties> links = new HashMap<>();

    static void watch(Context c) {
        ConnectivityManager m = c.getSystemService(ConnectivityManager.class);
        NetworkRequest r = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        Networks n = new Networks();
        n.tell(); // no network until Android names one
        register(m, r, n, 20);
        r = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        register(m, r, new ConnectivityManager.NetworkCallback() {
            @Override
            public void onLinkPropertiesChanged(Network n, LinkProperties l) {
                tunnel(n, l.getInterfaceName());
            }

            @Override
            public void onLost(Network n) {
                tunnel(n, null);
            }
        }, 20);
    }

    /** Android 11 can refuse this for a moment after the app was started again. */
    private static void register(ConnectivityManager m, NetworkRequest r, ConnectivityManager.NetworkCallback n, int tries) {
        try {
            m.registerNetworkCallback(r, n);
        } catch (SecurityException e) {
            if (tries <= 1) throw e;
            Core.main.postDelayed(() -> register(m, r, n, tries - 1), 250);
        }
    }

    /** Android reports a VPN after its routes are in place. */
    private static final Map<Network, String> tunnels = new HashMap<>();

    private static void tunnel(Network n, String name) {
        synchronized (tunnels) {
            if (name == null) tunnels.remove(n);
            else tunnels.put(n, name);
            tunnels.notifyAll();
        }
    }

    /** The tunnel before is closed; a new one could get its name. */
    static void tunnelGone() {
        synchronized (tunnels) {
            for (long end = System.currentTimeMillis() + 3000; !tunnels.isEmpty(); ) {
                long left = end - System.currentTimeMillis();
                if (left <= 0) return; // another VPN's, which ours will replace
                try {
                    tunnels.wait(left);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }
    }

    static boolean tunnelUp(String name) {
        synchronized (tunnels) {
            for (long end = System.currentTimeMillis() + 10000; !tunnels.containsValue(name); ) {
                long left = end - System.currentTimeMillis();
                if (left <= 0) return false;
                try {
                    tunnels.wait(left);
                } catch (InterruptedException e) {
                    return false;
                }
            }
            return true;
        }
    }

    @Override
    public synchronized void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
        caps.put(n, c);
        tell();
    }

    @Override
    public synchronized void onLinkPropertiesChanged(Network n, LinkProperties l) {
        links.put(n, l);
        tell();
    }

    @Override
    public synchronized void onLost(Network n) {
        caps.remove(n);
        links.remove(n);
        tell();
    }

    /** Android prefers networks in this order, too. */
    private static int rank(NetworkCapabilities c) {
        int r = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 10 : 0;
        if (c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return r + 3;
        if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return r + 2;
        return r + 1;
    }

    private void tell() {
        Network best = null;
        for (Network n : caps.keySet()) {
            if (best == null || rank(caps.get(n)) > rank(caps.get(best))) best = n;
        }
        JSONObject o = new JSONObject();
        try {
            if (best != null) {
                LinkProperties l = links.get(best);
                o.put("handle", best.getNetworkHandle());
                o.put("name", l == null || l.getInterfaceName() == null ? "" : l.getInterfaceName());
                o.put("router", router(l));
            }
        } catch (JSONException e) {
            return;
        }
        Core.tell("network", o.toString());
    }

    private static String router(LinkProperties l) {
        String found = "";
        if (l == null) return found;
        for (RouteInfo r : l.getRoutes()) {
            if (!r.isDefaultRoute() || r.getGateway() == null || r.getGateway().isAnyLocalAddress()) continue;
            if (r.getGateway() instanceof Inet4Address) return r.getGateway().getHostAddress();
            found = r.getGateway().getHostAddress();
        }
        return found;
    }
}
