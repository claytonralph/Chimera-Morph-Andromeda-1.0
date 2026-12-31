// SPDX-License-Identifier: Apache-2.0
package dev.chimera.app;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Insets;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.util.Base64;
import android.util.Log;
import android.view.WindowInsets;
import android.webkit.JavascriptInterface;
import android.webkit.JsResult;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;
import java.io.OutputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONObject;

/** Shows the same page as on a computer, in a window of its own. */
public final class MainActivity extends Activity {
    private static final int VPN = 1, FILE = 2, SAVE = 3, SCAN = 4;

    private static MainActivity shown; // main thread only
    private static CountDownLatch asking;
    private static volatile boolean allowed;

    private WebView web;
    private String loaded;
    private ValueCallback<Uri[]> chosen;
    private byte[] saving;
    private boolean ready;
    private static String[] scanned; // until a page is there to take them

    @Override
    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        shown = this;
        web = new WebView(this);
        web.setBackgroundColor(getColor(R.color.ink));
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true); // files that the user picks
        web.addJavascriptInterface(new Page(), "ChimeraPhone");
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                return !ours(r.getUrl()); // nothing else ever opens in here
            }

            @Override
            public void onPageFinished(WebView v, String url) {
                ready = true;
                deliver();
            }

            /** Android may take the page's memory back. The VPN has to go on. */
            @Override
            public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail d) {
                Log.w(Core.TAG, "Android ended the page; opening it again");
                ready = false;
                recreate();
                return true;
            }

            @Override
            public android.webkit.WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
                String scheme = r.getUrl().getScheme();
                if (ours(r.getUrl()) || "data".equals(scheme) || "blob".equals(scheme)) return null;
                return new android.webkit.WebResourceResponse("text/plain", "utf-8", null);
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onJsConfirm(WebView v, String url, String message, JsResult r) {
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setPositiveButton(android.R.string.ok, (d, w) -> r.confirm())
                        .setNegativeButton(android.R.string.cancel, (d, w) -> r.cancel())
                        .setOnCancelListener(d -> r.cancel())
                        .show();
                return true;
            }

            @Override
            public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> done, FileChooserParams p) {
                if (chosen != null) chosen.onReceiveValue(null);
                chosen = done;
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
                if (begin(i, FILE)) return true;
                chosen = null;
                return false;
            }
        });
        setContentView(web);
        web.setOnApplyWindowInsetsListener((v, in) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets i = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                ((android.view.View) v.getParent()).setPadding(i.left, i.top, i.right, i.bottom);
                return WindowInsets.CONSUMED;
            }
            return v.onApplyWindowInsets(in);
        });
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 0);
        }
        load();
    }

    private boolean ours(Uri u) {
        return loaded != null && "http".equals(u.getScheme()) && Uri.parse(loaded).getAuthority().equals(u.getAuthority());
    }

    private void load() {
        String page = Core.page();
        if (page == null || page.equals(loaded)) return;
        loaded = page;
        web.loadUrl(page);
    }

    static void pageReady() {
        if (shown != null) shown.load();
    }

    static void end() {
        if (shown != null) shown.finishAndRemoveTask();
    }

    @Override
    protected void onDestroy() {
        if (shown == this) shown = null;
        if (asking != null) asking.countDown();
        web.destroy();
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        web.evaluateJavascript("globalThis.phoneBack?phoneBack():false", r -> {
            if (!"true".equals(r)) moveTaskToBack(true);
        });
    }

    @SuppressWarnings("deprecation")
    private boolean begin(Intent i, int what) {
        try {
            startActivityForResult(i, what);
            return true;
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "This phone has no app for that.", Toast.LENGTH_LONG).show();
            return false;
        }
    }

    /** Waits on a thread of Go until the user has answered Android's question. */
    static void askPermission(Context c) throws Exception {
        if (VpnService.prepare(c) == null) return;
        CountDownLatch wait = new CountDownLatch(1);
        allowed = false;
        Core.main.post(() -> {
            Intent i = VpnService.prepare(c);
            if (i == null) {
                allowed = true;
                wait.countDown();
            } else if (shown == null || !shown.begin(i, VPN)) {
                wait.countDown();
            } else {
                asking = wait;
            }
        });
        if (!wait.await(2, TimeUnit.MINUTES) || !allowed) {
            throw new Exception("Android needs your permission for the VPN. Open Chimera, press ON and choose OK.");
        }
    }

    @Override
    protected void onActivityResult(int what, int result, Intent data) {
        Uri uri = result == RESULT_OK && data != null ? data.getData() : null;
        switch (what) {
            case VPN:
                allowed = result == RESULT_OK;
                if (asking != null) asking.countDown();
                asking = null;
                break;
            case FILE:
                if (chosen != null) chosen.onReceiveValue(uri == null ? null : new Uri[] {uri});
                chosen = null;
                break;
            case SAVE:
                byte[] bytes = saving;
                saving = null;
                if (uri == null || bytes == null) break;
                try (OutputStream o = getContentResolver().openOutputStream(uri)) {
                    o.write(bytes);
                    Toast.makeText(this, "Saved.", Toast.LENGTH_SHORT).show();
                } catch (Exception e) {
                    Toast.makeText(this, "The file could not be saved.", Toast.LENGTH_LONG).show();
                }
                break;
            case SCAN:
                if (result == RESULT_OK && data != null) scanned(data.getStringArrayExtra(ScanActivity.CODES));
                break;
            default:
                super.onActivityResult(what, result, data);
        }
    }

    private void scanned(String[] codes) {
        scanned = codes;
        deliver();
    }

    private void deliver() {
        if (!ready || scanned == null) return;
        JSONArray a = new JSONArray();
        for (String c : scanned) a.put(c);
        scanned = null;
        web.evaluateJavascript("phoneScanned(" + a + ")", null);
    }

    /** What the page can ask of the phone. Only our own page is ever loaded. */
    private final class Page {
        @JavascriptInterface
        public void scan() {
            Core.main.post(() -> begin(new Intent(MainActivity.this, ScanActivity.class), SCAN));
        }

        @JavascriptInterface
        public void vpnSettings() {
            Core.main.post(() -> {
                try {
                    startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
                } catch (ActivityNotFoundException e) {
                    startActivity(new Intent(Settings.ACTION_SETTINGS));
                }
            });
        }

        @JavascriptInterface
        public String alwaysOn() {
            boolean[] on = TunnelService.alwaysOn();
            JSONObject o = new JSONObject();
            try {
                o.put("on", on[0]).put("strict", on[1]);
            } catch (Exception e) {
                return "{}";
            }
            return o.toString();
        }

        @JavascriptInterface
        public void save(String name, String base64) {
            byte[] bytes = Base64.decode(base64, Base64.DEFAULT);
            Core.main.post(() -> {
                saving = bytes;
                begin(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("application/octet-stream")
                        .putExtra(Intent.EXTRA_TITLE, name), SAVE);
            });
        }
    }
}
