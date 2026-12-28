package com.dosyaaktar.app;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.net.wifi.WifiNetworkSpecifier;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.webkit.MimeTypeMap;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.FileProvider;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class QuickReceiveActivity extends AppCompatActivity {
    private static final int BG = Color.parseColor("#0b1120");
    private static final int CARD = Color.parseColor("#131c31");
    private static final int CARD2 = Color.parseColor("#1a2642");
    private static final int BORDER = Color.parseColor("#263554");
    private static final int TEXT = Color.parseColor("#f1f5f9");
    private static final int MUTED = Color.parseColor("#94a3b8");
    private static final int ACCENT = Color.parseColor("#38bdf8");
    private static final int GREEN = Color.parseColor("#22c55e");
    private static final int AMBER = Color.parseColor("#f59e0b");
    private static final int RED = Color.parseColor("#ef4444");

    private String ssid = "";
    private String passphrase = "";
    private String localUrl = "";
    private String remoteUrl = "";
    private String fileName = "Dosya";

    private TextView statusLbl;
    private TextView detailLbl;
    private ProgressBar progressBar;
    private Button openBtn;
    private Button remoteBtn;
    private Button copyPwBtn;

    private Uri savedUri = null;
    private String savedMime = "*/*";
    private ConnectivityManager cm;
    private ConnectivityManager.NetworkCallback netCallback;
    private final ExecutorService pool = Executors.newSingleThreadExecutor();
    private final Handler handler = new Handler(Looper.getMainLooper());
    private volatile boolean downloadStarted = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        parseIntent(getIntent());
        setContentView(buildUi());
        startFlow();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        releaseNetwork();
        downloadStarted = false;
        savedUri = null;
        parseIntent(intent);
        startFlow();
    }

    @Override
    protected void onDestroy() {
        releaseNetwork();
        pool.shutdownNow();
        super.onDestroy();
    }

    private void parseIntent(Intent intent) {
        if (intent == null) return;
        String rawExtra = intent.getStringExtra("raw_qr");
        if (rawExtra != null && !rawExtra.isEmpty()) {
            parseRawQr(rawExtra);
            return;
        }
        Uri data = intent.getData();
        if (data == null) return;
        if ("koprupc".equalsIgnoreCase(data.getScheme()) && "send".equalsIgnoreCase(data.getHost())) {
            ssid = safe(data.getQueryParameter("s"));
            passphrase = safe(data.getQueryParameter("p"));
            localUrl = safe(data.getQueryParameter("u"));
            remoteUrl = safe(data.getQueryParameter("r"));
            String n = safe(data.getQueryParameter("n"));
            if (!n.isEmpty()) fileName = n;
        } else {
            parseRawQr(data.toString());
        }
    }

    private void parseRawQr(String raw) {
        try {
            if (raw.startsWith("koprupc://")) {
                Uri data = Uri.parse(raw);
                ssid = safe(data.getQueryParameter("s"));
                passphrase = safe(data.getQueryParameter("p"));
                localUrl = safe(data.getQueryParameter("u"));
                remoteUrl = safe(data.getQueryParameter("r"));
                String n = safe(data.getQueryParameter("n"));
                if (!n.isEmpty()) fileName = n;
                return;
            }
            int hashIdx = raw.indexOf('#');
            if (hashIdx >= 0 && hashIdx + 1 < raw.length()) {
                String frag = raw.substring(hashIdx + 1);
                byte[] bytes = Base64.decode(frag, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
                JSONObject o = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
                ssid = o.optString("s", "");
                passphrase = o.optString("p", "");
                localUrl = o.optString("u", "");
                remoteUrl = o.optString("r", "");
                String n = o.optString("n", "");
                if (!n.isEmpty()) fileName = n;
            }
        } catch (Exception e) {
            Toast.makeText(this, "QR verisi okunamadı: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private String safe(String s) {
        return s == null ? "" : s.trim();
    }

    private View buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setGravity(Gravity.CENTER);
        root.setPadding(dp(20), dp(24), dp(20), dp(24));

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundRect(CARD, BORDER, 18));
        card.setPadding(dp(22), dp(24), dp(22), dp(22));
        card.setLayoutParams(new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        TextView badge = new TextView(this);
        badge.setText("KPC  Hızlı Alım");
        badge.setTextColor(ACCENT);
        badge.setTextSize(13);
        badge.setTypeface(null, Typeface.BOLD);
        badge.setGravity(Gravity.CENTER);
        card.addView(badge);

        TextView title = new TextView(this);
        title.setText(fileName);
        title.setTextColor(TEXT);
        title.setTextSize(20);
        title.setTypeface(null, Typeface.BOLD);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, dp(8), 0, dp(8));
        card.addView(title);

        statusLbl = new TextView(this);
        statusLbl.setText("Hazırlanıyor...");
        statusLbl.setTextColor(AMBER);
        statusLbl.setTextSize(14);
        statusLbl.setTypeface(null, Typeface.BOLD);
        statusLbl.setGravity(Gravity.CENTER);
        card.addView(statusLbl);

        detailLbl = new TextView(this);
        detailLbl.setText(ssid.isEmpty() ? "" : ("Hotspot: " + ssid));
        detailLbl.setTextColor(MUTED);
        detailLbl.setTextSize(12);
        detailLbl.setGravity(Gravity.CENTER);
        detailLbl.setPadding(0, dp(6), 0, dp(14));
        card.addView(detailLbl);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setIndeterminate(true);
        progressBar.setMax(100);
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(10));
        plp.bottomMargin = dp(18);
        progressBar.setLayoutParams(plp);
        card.addView(progressBar);

        openBtn = makeBtn("📂 Dosyayı Aç", GREEN, Color.parseColor("#052e16"));
        openBtn.setVisibility(View.GONE);
        openBtn.setOnClickListener(v -> openSavedFile());
        card.addView(openBtn);

        remoteBtn = makeBtn("🌐 Wi-Fi'siz Uzaktan İndir", ACCENT, BG);
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rlp.topMargin = dp(8);
        remoteBtn.setLayoutParams(rlp);
        remoteBtn.setVisibility(remoteUrl.isEmpty() ? View.GONE : View.VISIBLE);
        remoteBtn.setOnClickListener(v -> {
            downloadStarted = true;
            releaseNetwork();
            downloadFromUrl(null, remoteUrl);
        });
        card.addView(remoteBtn);

        copyPwBtn = makeBtn("Wi-Fi Şifresini Kopyala", CARD2, TEXT);
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.topMargin = dp(8);
        copyPwBtn.setLayoutParams(clp);
        copyPwBtn.setVisibility(passphrase.isEmpty() ? View.GONE : View.VISIBLE);
        copyPwBtn.setOnClickListener(v -> {
            ClipboardManager cb = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cb != null) {
                cb.setPrimaryClip(ClipData.newPlainText("KopruPC Wi-Fi", passphrase));
                Toast.makeText(this, "Şifre kopyalandı (" + ssid + ")", Toast.LENGTH_SHORT).show();
            }
        });
        card.addView(copyPwBtn);

        Button closeBtn = makeBtn("Kapat", CARD2, MUTED);
        LinearLayout.LayoutParams xlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        xlp.topMargin = dp(10);
        closeBtn.setLayoutParams(xlp);
        closeBtn.setOnClickListener(v -> finish());
        card.addView(closeBtn);

        root.addView(card);
        return root;
    }

    private void startFlow() {
        if (localUrl.isEmpty() && remoteUrl.isEmpty()) {
            setStatus("İndirme linki bulunamadı.", RED, "");
            progressBar.setVisibility(View.GONE);
            return;
        }
        if (!ssid.isEmpty() && !localUrl.isEmpty() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            connectHotspotAndDownload();
        } else if (!localUrl.isEmpty()) {
            downloadFromUrl(null, localUrl);
        } else {
            downloadFromUrl(null, remoteUrl);
        }
    }

    private void connectHotspotAndDownload() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || cm == null) return;
        setStatus("📶 Hotspot'a bağlanılıyor...", AMBER, "Onay penceresi çıkarsa 'Bağlan'a dokun (" + ssid + ")");
        WifiNetworkSpecifier.Builder b = new WifiNetworkSpecifier.Builder().setSsid(ssid);
        if (!passphrase.isEmpty()) {
            b.setWpa2Passphrase(passphrase);
        }
        NetworkRequest req = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .setNetworkSpecifier(b.build())
                .build();
        netCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(@NonNull Network network) {
                if (downloadStarted) return;
                downloadStarted = true;
                handler.post(() -> setStatus("✓ Bağlandı — Dosya indiriliyor...", GREEN, localUrl));
                downloadFromUrl(network, localUrl);
            }

            @Override
            public void onUnavailable() {
                handler.post(() -> {
                    progressBar.setIndeterminate(false);
                    setStatus("⚠ Hotspot bağlantısı reddedildi / bulunamadı", AMBER,
                            remoteUrl.isEmpty() ? "Şifreyi kopyalayıp elle bağlanabilirsin." : "Alttan Wi-Fi'siz uzaktan indirebilirsin.");
                });
            }
        };
        try {
            cm.requestNetwork(req, netCallback, 30000);
        } catch (Exception e) {
            setStatus("⚠ Bağlantı başlatılamadı: " + e.getMessage(), RED, "");
        }
    }

    private void downloadFromUrl(Network network, String urlStr) {
        handler.post(() -> {
            progressBar.setVisibility(View.VISIBLE);
            progressBar.setIndeterminate(true);
            setStatus("⬇ İndiriliyor...", ACCENT, fileName);
        });
        pool.execute(() -> {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(urlStr);
                conn = (HttpURLConnection) (network != null ? network.openConnection(url) : url.openConnection());
                conn.setConnectTimeout(10000);
                conn.setReadTimeout(30000);
                int code = conn.getResponseCode();
                if (code < 200 || code >= 300) {
                    throw new Exception("HTTP " + code);
                }

                String resolvedName = parseDispositionFilename(conn.getHeaderField("Content-Disposition"), fileName);
                String mime = conn.getContentType();
                if (mime == null || mime.isEmpty() || mime.startsWith("application/octet-stream")) {
                    int dot = resolvedName.lastIndexOf('.');
                    if (dot >= 0) {
                        String ext = resolvedName.substring(dot + 1).toLowerCase();
                        String guessed = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
                        if (guessed != null) mime = guessed;
                    }
                }
                if (mime == null || mime.isEmpty()) mime = "application/octet-stream";
                savedMime = mime;
                int total = conn.getContentLength();

                OutputStream out;
                Uri outUri;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ContentResolver cr = getContentResolver();
                    ContentValues cv = new ContentValues();
                    cv.put(MediaStore.Downloads.DISPLAY_NAME, resolvedName);
                    cv.put(MediaStore.Downloads.MIME_TYPE, mime);
                    cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/KopruPC");
                    outUri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                    if (outUri == null) throw new Exception("İndirme dosyası oluşturulamadı.");
                    out = cr.openOutputStream(outUri);
                } else {
                    File dir = new File(getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "KopruPC");
                    if (!dir.exists()) dir.mkdirs();
                    File f = new File(dir, resolvedName);
                    outUri = FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", f);
                    out = new FileOutputStream(f);
                }
                if (out == null) throw new Exception("Çıktı akışı açılamadı.");

                long done = 0;
                byte[] buf = new byte[65536];
                try (InputStream is = conn.getInputStream(); OutputStream fos = out) {
                    int n;
                    long lastUi = 0;
                    while ((n = is.read(buf)) > 0) {
                        fos.write(buf, 0, n);
                        done += n;
                        long now = System.currentTimeMillis();
                        if (total > 0 && now - lastUi > 120) {
                            lastUi = now;
                            int pct = (int) Math.min(100, (done * 100L) / total);
                            long dmb = done;
                            handler.post(() -> {
                                progressBar.setIndeterminate(false);
                                progressBar.setProgress(pct);
                                detailLbl.setText(pct + "%  (" + formatBytes(dmb) + " / " + formatBytes(total) + ")");
                            });
                        }
                    }
                }
                savedUri = outUri;
                long finalDone = done;
                handler.post(() -> {
                    progressBar.setIndeterminate(false);
                    progressBar.setProgress(100);
                    setStatus("✓ İndirildi!", GREEN, "İndirilenler/KopruPC/" + resolvedName + "  (" + formatBytes(finalDone) + ")");
                    openBtn.setVisibility(View.VISIBLE);
                    Toast.makeText(this, "✓ İndirildi: " + resolvedName, Toast.LENGTH_LONG).show();
                });
            } catch (Exception e) {
                handler.post(() -> {
                    progressBar.setIndeterminate(false);
                    setStatus("✗ İndirme hatası", RED, String.valueOf(e.getMessage()));
                    downloadStarted = false;
                });
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }

    private void openSavedFile() {
        if (savedUri == null) return;
        try {
            Intent i = new Intent(Intent.ACTION_VIEW);
            i.setDataAndType(savedUri, savedMime);
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(i);
        } catch (Exception e) {
            Toast.makeText(this, "Bu dosyayı açacak uygulama bulunamadı. İndirilenler/KopruPC klasöründen açabilirsin.", Toast.LENGTH_LONG).show();
        }
    }

    private String parseDispositionFilename(String disp, String fallback) {
        if (disp != null) {
            try {
                int i = disp.indexOf("filename*=UTF-8''");
                if (i >= 0) {
                    String enc = disp.substring(i + 17).split(";")[0].trim().replace("\"", "");
                    return URLDecoder.decode(enc, "UTF-8");
                }
                int j = disp.indexOf("filename=");
                if (j >= 0) {
                    return disp.substring(j + 9).split(";")[0].trim().replace("\"", "");
                }
            } catch (Exception ignored) {}
        }
        return (fallback == null || fallback.isEmpty()) ? "dosya" : fallback;
    }

    private String formatBytes(long b) {
        if (b < 1024) return b + " B";
        double v = b / 1024.0;
        if (v < 1024) return String.format("%.1f KB", v);
        v /= 1024.0;
        if (v < 1024) return String.format("%.1f MB", v);
        return String.format("%.2f GB", v / 1024.0);
    }

    private void releaseNetwork() {
        if (cm != null && netCallback != null) {
            try {
                cm.unregisterNetworkCallback(netCallback);
            } catch (Exception ignored) {}
            netCallback = null;
        }
    }

    private void setStatus(String s, int color, String detail) {
        statusLbl.setText(s);
        statusLbl.setTextColor(color);
        if (detail != null) detailLbl.setText(detail);
    }

    private Button makeBtn(String text, int bg, int fg) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(fg);
        b.setAllCaps(false);
        b.setTypeface(null, Typeface.BOLD);
        b.setBackground(roundRect(bg, bg, 12));
        b.setPadding(dp(14), dp(12), dp(14), dp(12));
        return b;
    }

    private GradientDrawable roundRect(int fill, int stroke, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setStroke(dp(1), stroke);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
