package ro.scut.app;
import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.net.Uri;
import android.os.*;
import java.io.*;
import java.util.*;

/** Ține pornit motorul de scanare și afișează notificările. */
public class ScutService extends Service {
    static volatile String url;
    private static final Set<String> STORES = new HashSet<String>(Arrays.asList(
        "com.android.vending", "org.fdroid.fdroid"));
    private java.lang.Process proc;
    private volatile boolean stopped;
    private int nid = 10;
    private final BroadcastReceiver pkgs = new BroadcastReceiver() {
        public void onReceive(Context c, Intent i) { listAsync(); }
    };

    static void start(Context c) {
        Intent i = new Intent(c, ScutService.class);
        try {
            if (Build.VERSION.SDK_INT >= 26) Context.class.getMethod("startForegroundService", Intent.class).invoke(c, i);
            else c.startService(i);
        } catch (Exception e) { android.util.Log.e("Scut", "pornire", e); }
    }

    @Override public IBinder onBind(Intent i) { return null; }
    @Override public int onStartCommand(Intent i, int f, int id) { return START_STICKY; }

    @Override public void onCreate() {
        super.onCreate();
        channel("stare", "Protecție activă", 2);
        channel("alerte", "Amenințări găsite", 4);
        startForeground(1, note("stare", "Protecția live este pornită", "Atinge pentru detalii"));
        IntentFilter f = new IntentFilter(Intent.ACTION_PACKAGE_ADDED);
        f.addAction(Intent.ACTION_PACKAGE_REMOVED);
        f.addDataScheme("package");
        registerReceiver(pkgs, f);
        new Thread(new Runnable() { public void run() { engine(); } }).start();
    }

    @Override public void onDestroy() {
        stopped = true;
        url = null;
        unregisterReceiver(pkgs);
        if (proc != null) proc.destroy();
        super.onDestroy();
    }

    private void engine() {
        long wait = 1000;
        while (!stopped) {
            try {
                list();
                ProcessBuilder b = new ProcessBuilder(getApplicationInfo().nativeLibraryDir + "/libscut.so", "gui", "--fundal");
                b.environment().put("SCUT_DATA", getFilesDir().getPath());
                b.environment().put("SCUT_PARINTE", "1");
                b.environment().put("HOME", getFilesDir().getPath());
                b.environment().put("TMPDIR", getCacheDir().getPath());
                b.redirectErrorStream(true);
                proc = b.start();
                BufferedReader r = new BufferedReader(new InputStreamReader(proc.getInputStream(), "UTF-8"));
                for (String l; (l = r.readLine()) != null; ) {
                    String[] p = l.split("\t");
                    if (p[0].equals("URL") && p.length == 2) { url = p[1]; wait = 1000; }
                    else if (p[0].equals("ALERTA") && p.length == 3) alert(p[1], p[2]);
                    else if (p[0].equals("VERSIUNE") && p.length == 2)
                        ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).notify(2, note("stare", "Scut " + p[1] + " este disponibil", "Atinge ca să îl instalezi"));
                    else android.util.Log.i("Scut", l);
                }
            } catch (Exception e) { android.util.Log.e("Scut", "motor", e); }
            url = null;
            SystemClock.sleep(wait);
            wait = Math.min(wait * 2, 60000);
        }
    }

    private void listAsync() { new Thread(new Runnable() { public void run() { list(); } }).start(); }

    /** Lista aplicațiilor instalate. Cele de sistem sau din magazine sunt verificate doar după semnături. */
    private synchronized void list() {
        try {
            PackageManager pm = getPackageManager();
            File tmp = new File(getFilesDir(), "aplicatii.tmp");
            Writer w = new OutputStreamWriter(new FileOutputStream(tmp), "UTF-8");
            for (ApplicationInfo a : pm.getInstalledApplications(0)) {
                if (a.packageName.equals(getPackageName()) || a.publicSourceDir == null) continue;
                String src = null;
                try { src = pm.getInstallerPackageName(a.packageName); } catch (Exception e) { /* tocmai dezinstalată */ }
                boolean ok = (a.flags & ApplicationInfo.FLAG_SYSTEM) != 0 || (src != null && STORES.contains(src));
                w.write(a.packageName + "\t" + a.publicSourceDir + "\t" + (ok ? "1" : "0") + "\n");
            }
            w.close();
            tmp.renameTo(new File(getFilesDir(), "aplicatii.txt"));
        } catch (Exception e) { android.util.Log.e("Scut", "lista", e); }
    }

    private void alert(String name, String path) {
        ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).notify(nid++, note("alerte", "Amenințare găsită: " + name, path));
    }

    // Reflecție: canalele de notificare au apărut după versiunea de SDK cu care compilăm.
    private void channel(String id, String name, int imp) {
        if (Build.VERSION.SDK_INT < 26) return;
        try {
            Class<?> c = Class.forName("android.app.NotificationChannel");
            Object ch = c.getConstructor(String.class, CharSequence.class, int.class).newInstance(id, name, imp);
            NotificationManager.class.getMethod("createNotificationChannel", c).invoke(getSystemService(NOTIFICATION_SERVICE), ch);
        } catch (Exception e) { android.util.Log.e("Scut", "canal", e); }
    }

    private Notification note(String ch, String title, String text) {
        Notification.Builder b = new Notification.Builder(this);
        if (Build.VERSION.SDK_INT >= 26) try {
            Notification.Builder.class.getMethod("setChannelId", String.class).invoke(b, ch);
        } catch (Exception e) { android.util.Log.e("Scut", "canal", e); }
        PendingIntent pi = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        return b.setSmallIcon(R.drawable.mic).setContentTitle(title).setContentText(text).setStyle(new Notification.BigTextStyle().bigText(text)).setContentIntent(pi).setAutoCancel(true).build();
    }
}
