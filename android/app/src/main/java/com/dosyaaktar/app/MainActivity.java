package com.dosyaaktar.app;

import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.FileProvider;

import com.journeyapps.barcodescanner.ScanContract;
import com.journeyapps.barcodescanner.ScanOptions;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {
    private static final int BG = Color.parseColor("#0b1120");
    private static final int CARD = Color.parseColor("#131c31");
    private static final int CARD2 = Color.parseColor("#1a2642");
    private static final int BORDER = Color.parseColor("#263554");
    private static final int TEXT = Color.parseColor("#f1f5f9");
    private static final int MUTED = Color.parseColor("#94a3b8");
    private static final int ACCENT = Color.parseColor("#38bdf8");
    private static final int GREEN = Color.parseColor("#22c55e");
    private static final int RED = Color.parseColor("#ef4444");
    private static final int AMBER = Color.parseColor("#f59e0b");

    private LinearLayout listContainer;
    private TextView subTitle;
    private Button updateBanner;
    private String updateBaseUrl = null;
    private String updateToken = null;
    private boolean updateChecked = false;
    private List<PcStore.PairedPc> pcs = new ArrayList<>();
    private final ExecutorService pool = Executors.newFixedThreadPool(4);
    private final Handler handler = new Handler(Looper.getMainLooper());
    private boolean active = false;

    private final Runnable autoRefresh = new Runnable() {
        @Override
        public void run() {
            if (!active) return;
            refreshAllStatus();
            handler.postDelayed(this, 8000);
        }
    };

    private final ActivityResultLauncher<ScanOptions> qrLauncher = registerForActivityResult(
            new ScanContract(),
            result -> {
                if (result.getContents() != null) {
                    handlePairingQr(result.getContents());
                }
            }
    );

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
    }

    @Override
    protected void onResume() {
        super.onResume();
        active = true;
        pcs = PcStore.loadAll(this);
        renderList();
        handler.removeCallbacks(autoRefresh);
        handler.post(autoRefresh);
    }

    @Override
    protected void onPause() {
        super.onPause();
        active = false;
        handler.removeCallbacks(autoRefresh);
    }

    private View buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setPadding(dp(16), dp(20), dp(16), dp(16));

        // Header
        LinearLayout hdr = new LinearLayout(this);
        hdr.setOrientation(LinearLayout.HORIZONTAL);
        hdr.setGravity(Gravity.CENTER_VERTICAL);
        hdr.setPadding(0, 0, 0, dp(14));

        LinearLayout titleBox = new LinearLayout(this);
        titleBox.setOrientation(LinearLayout.VERTICAL);
        titleBox.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView title = new TextView(this);
        title.setText("KPC  KopruPC");
        title.setTextColor(TEXT);
        title.setTextSize(22);
        title.setTypeface(null, Typeface.BOLD);
        titleBox.addView(title);

        subTitle = new TextView(this);
        subTitle.setText("Eşleşmiş bilgisayarların");
        subTitle.setTextColor(MUTED);
        subTitle.setTextSize(13);
        titleBox.addView(subTitle);
        hdr.addView(titleBox);

        Button refreshBtn = makeBtn("↻", CARD2, ACCENT);
        refreshBtn.setOnClickListener(v -> {
            Toast.makeText(this, "Bağlantılar kontrol ediliyor...", Toast.LENGTH_SHORT).show();
            refreshAllStatus();
        });
        hdr.addView(refreshBtn);
        root.addView(hdr);

        // Uygulama ici guncelleme cubugu (varsayilan gizli)
        updateBanner = makeBtn("⬆ Yeni Güncelleme Hazır — İndir ve Kur", AMBER, BG);
        LinearLayout.LayoutParams ulp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        ulp.bottomMargin = dp(10);
        updateBanner.setLayoutParams(ulp);
        updateBanner.setVisibility(View.GONE);
        updateBanner.setOnClickListener(v -> downloadAndInstallUpdate());
        root.addView(updateBanner);

        // PC Listesi
        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        listContainer = new LinearLayout(this);
        listContainer.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(listContainer);
        root.addView(scroll);

        // Yeni PC Eslestir Butonu
        Button pairBtn = makeBtn("+ PC Eşleştir / Dosya Al (QR)", ACCENT, BG);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(12);
        pairBtn.setLayoutParams(lp);
        pairBtn.setPadding(dp(16), dp(14), dp(16), dp(14));
        pairBtn.setTextSize(15);
        pairBtn.setOnClickListener(v -> startQrScan());
        root.addView(pairBtn);

        return root;
    }

    private void startQrScan() {
        ScanOptions opt = new ScanOptions();
        opt.setPrompt("Eşleştirme veya Hızlı Gönder QR kodunu okut");
        opt.setBeepEnabled(true);
        opt.setOrientationLocked(true);
        qrLauncher.launch(opt);
    }

    private void handlePairingQr(String raw) {
        if (raw != null && (raw.startsWith("koprupc://send") || raw.contains("/s#"))) {
            Intent i = new Intent(this, QuickReceiveActivity.class);
            i.putExtra("raw_qr", raw);
            startActivity(i);
            return;
        }
        Toast.makeText(this, "PC ile eşleşiliyor...", Toast.LENGTH_SHORT).show();
        pool.execute(() -> {
            try {
                JSONObject qr = new JSONObject(raw);
                String pairCode = qr.getString("pair_code");
                int port = qr.optInt("port", 80);
                String sfx = (port == 80) ? "" : (":" + port);
                String tunnel = qr.optString("tunnel", "");
                JSONArray ipsArr = qr.optJSONArray("ips");
                List<String> ips = new ArrayList<>();
                List<String> targets = new ArrayList<>();
                if (ipsArr != null) {
                    for (int i = 0; i < ipsArr.length(); i++) {
                        String ip = ipsArr.getString(i);
                        ips.add(ip);
                        if (ip.startsWith("192.168.137.")) targets.add(0, "http://" + ip + sfx);
                        else targets.add("http://" + ip + sfx);
                    }
                }
                if (!tunnel.isEmpty()) targets.add(tunnel);

                JSONObject req = new JSONObject();
                req.put("pair_code", pairCode);
                req.put("device_name", Build.MANUFACTURER + " " + Build.MODEL);

                JSONObject resp = null;
                String usedUrl = null;
                String lastErr = "PC'ye ulaşılamadı";
                for (String base : targets) {
                    try {
                        int timeout = base.startsWith("https://") ? 4500 : 1200;
                        JSONObject r = CryptoSync.postJson(base + "/api/pair", req, timeout);
                        if (r.optBoolean("ok", false)) {
                            resp = r;
                            usedUrl = base;
                            break;
                        } else {
                            lastErr = r.optString("error", lastErr);
                        }
                    } catch (Exception ignored) {}
                }

                if (resp == null) {
                    String err = lastErr;
                    handler.post(() -> Toast.makeText(this, "Eşleşme hatası: " + err, Toast.LENGTH_LONG).show());
                    return;
                }

                PcStore.PairedPc pc = new PcStore.PairedPc();
                pc.pcId = resp.getString("pc_id");
                pc.pcName = resp.getString("pc_name");
                pc.deviceToken = resp.getString("device_token");
                pc.syncTopic = resp.getString("sync_topic");
                pc.syncKey = resp.getString("sync_key");
                pc.ips = ips;
                pc.port = port;
                pc.tunnelUrl = tunnel;
                pc.activeUrl = usedUrl;
                pc.status = usedUrl.startsWith("https://") ? "REMOTE" : "LOCAL";

                PcStore.upsert(this, pc);
                handler.post(() -> {
                    pcs = PcStore.loadAll(this);
                    Toast.makeText(this, "✓ " + pc.pcName + " eşleşti!", Toast.LENGTH_SHORT).show();
                    openPc(pc);
                });
            } catch (Exception e) {
                handler.post(() -> Toast.makeText(this, "Geçersiz eşleştirme QR kodu!", Toast.LENGTH_LONG).show());
            }
        });
    }

    private void refreshAllStatus() {
        for (PcStore.PairedPc pc : pcs) {
            pool.execute(() -> {
                CryptoSync.probePc(pc);
                PcStore.upsert(this, pc);
                handler.post(this::renderList);
                if (!updateChecked && ("LOCAL".equals(pc.status) || "REMOTE".equals(pc.status))) {
                    checkAppUpdate(pc.activeUrl, pc.deviceToken);
                }
            });
        }
    }

    private int getCurrentVersionCode() {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (Build.VERSION.SDK_INT >= 28) return (int) pi.getLongVersionCode();
            return pi.versionCode;
        } catch (Exception e) {
            return 1;
        }
    }

    private void checkAppUpdate(String baseUrl, String token) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(baseUrl.replaceAll("/+$", "") + "/api/app/version");
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(2500);
            conn.setReadTimeout(2500);
            conn.setRequestProperty("Authorization", "Bearer " + token);
            if (conn.getResponseCode() != 200) return;
            BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            JSONObject info = new JSONObject(sb.toString());
            int remoteCode = info.optInt("versionCode", 1);
            String remoteName = info.optString("versionName", "");
            boolean avail = info.optBoolean("apk_available", false);
            updateChecked = true;
            if (avail && remoteCode > getCurrentVersionCode()) {
                updateBaseUrl = baseUrl;
                updateToken = token;
                handler.post(() -> {
                    updateBanner.setText("⬆ Yeni Güncelleme Hazır (v" + remoteName + ") — İndir ve Kur");
                    updateBanner.setVisibility(View.VISIBLE);
                });
            }
        } catch (Exception ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void downloadAndInstallUpdate() {
        if (updateBaseUrl == null || updateToken == null) return;
        updateBanner.setEnabled(false);
        updateBanner.setText("⏳ Güncelleme indiriliyor...");
        pool.execute(() -> {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(updateBaseUrl.replaceAll("/+$", "") + "/api/app/apk");
                conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(20000);
                conn.setRequestProperty("Authorization", "Bearer " + updateToken);
                if (conn.getResponseCode() != 200) throw new Exception("HTTP " + conn.getResponseCode());

                File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                if (dir != null && !dir.exists()) dir.mkdirs();
                File apkFile = new File(dir, "DosyaAktar_update.apk");
                try (InputStream is = conn.getInputStream(); FileOutputStream fos = new FileOutputStream(apkFile)) {
                    byte[] buf = new byte[32768];
                    int n;
                    while ((n = is.read(buf)) > 0) fos.write(buf, 0, n);
                }

                Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".fileprovider", apkFile);
                Intent install = new Intent(Intent.ACTION_VIEW);
                install.setDataAndType(uri, "application/vnd.android.package-archive");
                install.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                handler.post(() -> {
                    updateBanner.setEnabled(true);
                    updateBanner.setText("⬆ İndirildi — Kurulum Başlatılıyor");
                    startActivity(install);
                });
            } catch (Exception e) {
                handler.post(() -> {
                    updateBanner.setEnabled(true);
                    updateBanner.setText("⬆ Güncelleme Hatası — Tekrar Dene");
                    Toast.makeText(this, "İndirme hatası: " + e.getMessage(), Toast.LENGTH_LONG).show();
                });
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }

    private void renderList() {
        listContainer.removeAllViews();
        if (pcs.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("Henüz eşleşmiş bilgisayar yok.\n\n1. PC'de KopruPC uygulamasını aç\n2. Sağ üstten '📱 Eşleştir'e bas\n3. Aşağıdaki butondan QR kodu okut");
            empty.setTextColor(MUTED);
            empty.setTextSize(14);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(dp(20), dp(48), dp(20), dp(48));
            empty.setBackground(roundRect(CARD, BORDER, 16));
            listContainer.addView(empty);
            return;
        }

        for (PcStore.PairedPc pc : pcs) {
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setBackground(roundRect(CARD, BORDER, 14));
            card.setPadding(dp(16), dp(14), dp(16), dp(14));
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            clp.bottomMargin = dp(10);
            card.setLayoutParams(clp);

            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);

            TextView name = new TextView(this);
            name.setText("🖥  " + pc.pcName);
            name.setTextColor(TEXT);
            name.setTextSize(16);
            name.setTypeface(null, Typeface.BOLD);
            name.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            top.addView(name);

            TextView badge = new TextView(this);
            badge.setTextSize(12);
            badge.setTypeface(null, Typeface.BOLD);
            badge.setPadding(dp(10), dp(4), dp(10), dp(4));
            if ("LOCAL".equals(pc.status)) {
                badge.setText("● Yerel Ağ (" + pc.latencyMs + "ms)");
                badge.setTextColor(GREEN);
                badge.setBackground(roundRect(Color.parseColor("#142e22"), GREEN, 20));
            } else if ("REMOTE".equals(pc.status)) {
                badge.setText("● Uzaktan (" + pc.latencyMs + "ms)");
                badge.setTextColor(ACCENT);
                badge.setBackground(roundRect(Color.parseColor("#11283d"), ACCENT, 20));
            } else if ("REVOKED".equals(pc.status)) {
                badge.setText("🔒 Yetki Kaldırıldı");
                badge.setTextColor(AMBER);
                badge.setBackground(roundRect(Color.parseColor("#2e2412"), AMBER, 20));
            } else if ("CHECKING".equals(pc.status)) {
                badge.setText("Kontrol...");
                badge.setTextColor(MUTED);
                badge.setBackground(roundRect(CARD2, BORDER, 20));
            } else {
                badge.setText("○ Çevrimdışı");
                badge.setTextColor(RED);
                badge.setBackground(roundRect(Color.parseColor("#2d161b"), RED, 20));
            }
            top.addView(badge);
            card.addView(top);

            TextView info = new TextView(this);
            if (!pc.activeUrl.isEmpty()) {
                info.setText(pc.activeUrl + "  •  Bağlanmak için dokun");
                info.setTextColor(MUTED);
            } else {
                info.setText("PC kapalı veya internete bağlı değil (uzun bas = sil)");
                info.setTextColor(MUTED);
            }
            info.setTextSize(12);
            info.setPadding(0, dp(6), 0, 0);
            card.addView(info);

            card.setOnClickListener(v -> {
                if ("LOCAL".equals(pc.status) || "REMOTE".equals(pc.status)) {
                    openPc(pc);
                } else {
                    Toast.makeText(this, "PC'ye yeniden bağlanılıyor...", Toast.LENGTH_SHORT).show();
                    pool.execute(() -> {
                        CryptoSync.probePc(pc);
                        PcStore.upsert(this, pc);
                        handler.post(() -> {
                            renderList();
                            if ("LOCAL".equals(pc.status) || "REMOTE".equals(pc.status)) openPc(pc);
                            else Toast.makeText(this, "PC şu an çevrimdışı veya yetkisiz.", Toast.LENGTH_SHORT).show();
                        });
                    });
                }
            });

            card.setOnLongClickListener(v -> {
                new AlertDialog.Builder(this)
                        .setTitle(pc.pcName)
                        .setMessage("Bu bilgisayar eşleşme listesinden kaldırılsın mı?")
                        .setPositiveButton("Kaldır", (d, w) -> {
                            PcStore.remove(this, pc.pcId);
                            pcs = PcStore.loadAll(this);
                            renderList();
                        })
                        .setNegativeButton("İptal", null)
                        .show();
                return true;
            });

            listContainer.addView(card);
        }
    }

    private void openPc(PcStore.PairedPc pc) {
        Intent i = new Intent(this, ControlActivity.class);
        i.putExtra("pc_name", pc.pcName);
        i.putExtra("url", pc.activeUrl);
        i.putExtra("token", pc.deviceToken);
        i.putExtra("mode", pc.status);
        startActivity(i);
    }

    private Button makeBtn(String text, int bg, int fg) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(fg);
        b.setAllCaps(false);
        b.setTypeface(null, Typeface.BOLD);
        b.setBackground(roundRect(bg, bg, 12));
        b.setPadding(dp(14), dp(8), dp(14), dp(8));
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
