package ro.scut.app;
import android.Manifest;
import android.app.*;
import android.content.Intent;
import android.content.pm.*;
import android.net.Uri;
import android.os.*;
import android.webkit.*;
import android.widget.Toast;
import java.io.*;

public class MainActivity extends Activity {
    private static final String INSTALL = "ro.scut.app.INSTALL";
    private WebView web;
    private String loaded = "";
    private final Handler h = new Handler();
    private final Runnable poll = new Runnable() {
        public void run() {
            String u = ScutService.url;
            if (u != null && !u.equals(loaded)) { loaded = u; web.loadUrl("about:blank"); web.loadUrl(u); }
            h.postDelayed(this, u == null ? 200 : 2000);
        }
    };

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setAllowFileAccess(false);
        web.setWebChromeClient(new WebChromeClient()); // pentru ferestrele de confirmare
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, String url) { return true; } // doar interfața locală
        });
        web.addJavascriptInterface(new Bridge(), "Android");
        setContentView(web);
        String[] p = {Manifest.permission.READ_EXTERNAL_STORAGE, Manifest.permission.WRITE_EXTERNAL_STORAGE};
        if (checkSelfPermission(p[1]) == PackageManager.PERMISSION_GRANTED) ScutService.start(this);
        else requestPermissions(p, 1);
    }
    // Pornim și fără acces la fișiere: aplicațiile instalate se pot verifica oricum.
    @Override public void onRequestPermissionsResult(int c, String[] p, int[] r) { ScutService.start(this); }
    @Override protected void onResume() { super.onResume(); web.onResume(); h.post(poll); }
    @Override protected void onPause() { h.removeCallbacks(poll); web.onPause(); super.onPause(); }
    @Override protected void onDestroy() { web.destroy(); super.onDestroy(); }

    // Android întoarce aici cererea de confirmare a instalării.
    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        if (!INSTALL.equals(i.getAction())) return;
        int st = i.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE);
        if (st == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent ask = i.getParcelableExtra(Intent.EXTRA_INTENT);
            if (ask != null) startActivity(ask);
        } else if (st != PackageInstaller.STATUS_SUCCESS && st != PackageInstaller.STATUS_FAILURE_ABORTED) {
            toast("Instalarea nu a reușit: " + i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE));
        }
    }

    private void toast(final String s) {
        runOnUiThread(new Runnable() { public void run() { Toast.makeText(MainActivity.this, s, Toast.LENGTH_LONG).show(); } });
    }

    private void install() {
        PackageInstaller pi = getPackageManager().getPackageInstaller();
        PackageInstaller.Session s = null;
        try {
            // Fișierul a fost deja verificat de motor; Android verifică în plus cheia aplicației.
            File f = new File(getFilesDir(), "actualizare.apk");
            PackageInstaller.SessionParams sp = new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            sp.setAppPackageName(getPackageName());
            s = pi.openSession(pi.createSession(sp));
            OutputStream out = s.openWrite("scut", 0, f.length());
            InputStream in = new FileInputStream(f);
            byte[] b = new byte[65536];
            for (int n; (n = in.read(b)) > 0; ) out.write(b, 0, n);
            in.close();
            s.fsync(out);
            out.close();
            Intent i = new Intent(this, MainActivity.class).setAction(INSTALL);
            s.commit(PendingIntent.getActivity(this, 2, i, PendingIntent.FLAG_UPDATE_CURRENT).getIntentSender());
        } catch (Exception e) {
            if (s != null) s.abandon();
            toast("Instalarea nu a reușit: " + e.getMessage());
        }
    }

    class Bridge {
        @JavascriptInterface public void install() { MainActivity.this.install(); }
        @JavascriptInterface public void uninstall(String pkg) {
            // Android cere confirmarea utilizatorului înainte de dezinstalare.
            startActivity(new Intent(Intent.ACTION_DELETE, Uri.fromParts("package", pkg, null)));
        }
    }
}
