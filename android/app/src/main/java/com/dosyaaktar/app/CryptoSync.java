package com.dosyaaktar.app;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class CryptoSync {

    public static JSONObject decryptPayload(String b64Blob, String b64Key) throws Exception {
        byte[] key = Base64.decode(b64Key, Base64.DEFAULT);
        byte[] raw = Base64.decode(b64Blob.trim(), Base64.DEFAULT);
        if (raw.length < 28) throw new IllegalArgumentException("Kisa veri");
        byte[] nonce = new byte[12];
        byte[] ct = new byte[raw.length - 12];
        System.arraycopy(raw, 0, nonce, 0, 12);
        System.arraycopy(raw, 12, ct, 0, ct.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] pt = cipher.doFinal(ct);
        return new JSONObject(new String(pt, StandardCharsets.UTF_8));
    }

    public static JSONObject fetchLatestBeacon(String topic, String syncKey) {
        if (topic == null || topic.isEmpty() || syncKey == null || syncKey.isEmpty()) return null;
        HttpURLConnection conn = null;
        try {
            URL url = new URL("https://ntfy.sh/" + topic + "/json?poll=1&since=all");
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(3500);
            conn.setReadTimeout(3500);
            conn.setRequestMethod("GET");
            if (conn.getResponseCode() != 200) return null;

            BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            String line;
            String newestMsg = null;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                try {
                    JSONObject obj = new JSONObject(line);
                    if ("message".equals(obj.optString("event"))) {
                        newestMsg = obj.optString("message", "");
                    }
                } catch (Exception ignored) {}
            }
            br.close();
            if (newestMsg != null && !newestMsg.isEmpty()) {
                return decryptPayload(newestMsg, syncKey);
            }
        } catch (Exception ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
        return null;
    }

    public static class PingResult {
        public int code;
        public long ms;
        public JSONObject body;
    }

    public static PingResult ping(String baseUrl, String token, int timeoutMs) {
        PingResult res = new PingResult();
        HttpURLConnection conn = null;
        long t0 = System.currentTimeMillis();
        try {
            URL url = new URL(baseUrl.replaceAll("/+$", "") + "/api/ping");
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("Authorization", "Bearer " + token);
            res.code = conn.getResponseCode();
            res.ms = Math.max(1, System.currentTimeMillis() - t0);
            if (res.code == 200) {
                String txt = readAll(conn.getInputStream());
                res.body = new JSONObject(txt);
            }
        } catch (Exception e) {
            res.code = -1;
        } finally {
            if (conn != null) conn.disconnect();
        }
        return res;
    }

    public static JSONObject postJson(String fullUrl, JSONObject payload, int timeoutMs) throws Exception {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(fullUrl);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestMethod("POST");
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            byte[] data = payload.toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(data);
            }
            int code = conn.getResponseCode();
            InputStream is = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
            String resp = is != null ? readAll(is) : "{}";
            JSONObject obj = new JSONObject(resp);
            obj.put("_http_code", code);
            return obj;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    public static void probePc(PcStore.PairedPc pc) {
        String sfx = (pc.port == 80) ? "" : (":" + pc.port);
        List<String> localCandidates = new ArrayList<>();
        for (String ip : pc.ips) {
            if (ip.startsWith("192.168.137.")) localCandidates.add(0, "http://" + ip + sfx);
            else localCandidates.add("http://" + ip + sfx);
        }
        localCandidates.add("http://dosyaaktar.local" + sfx);

        // 1) Once yerel agi dene (hizli, 750ms timeout)
        for (String cand : localCandidates) {
            PingResult pr = ping(cand, pc.deviceToken, 750);
            if (pr.code == 200) {
                pc.status = "LOCAL";
                pc.activeUrl = cand;
                pc.latencyMs = pr.ms;
                updateIpsFromPing(pc, pr.body);
                return;
            }
            if (pr.code == 401) {
                pc.status = "REVOKED";
                pc.activeUrl = "";
                return;
            }
        }

        // 2) Yerelde ulasilamadi -> kayitli tuneli dene
        if (pc.tunnelUrl != null && pc.tunnelUrl.startsWith("https://")) {
            PingResult pr = ping(pc.tunnelUrl, pc.deviceToken, 3200);
            if (pr.code == 200) {
                pc.status = "REMOTE";
                pc.activeUrl = pc.tunnelUrl;
                pc.latencyMs = pr.ms;
                updateIpsFromPing(pc, pr.body);
                return;
            }
            if (pr.code == 401) {
                pc.status = "REVOKED";
                pc.activeUrl = "";
                return;
            }
        }

        // 3) Sifreli ntfy.sh adresinden guncel tunel URL'ini cek (ayni URL olsa da tekrar dene)
        JSONObject beacon = fetchLatestBeacon(pc.syncTopic, pc.syncKey);
        if (beacon != null) {
            String newTun = beacon.optString("url", "");
            int newPort = beacon.optInt("port", pc.port);
            pc.port = newPort;
            JSONArray ipsArr = beacon.optJSONArray("ips");
            if (ipsArr != null && ipsArr.length() > 0) {
                pc.ips.clear();
                for (int i = 0; i < ipsArr.length(); i++) pc.ips.add(ipsArr.optString(i));
            }
            if (!newTun.isEmpty()) {
                pc.tunnelUrl = newTun;
                PingResult pr = ping(pc.tunnelUrl, pc.deviceToken, 3800);
                if (pr.code == 200) {
                    pc.status = "REMOTE";
                    pc.activeUrl = pc.tunnelUrl;
                    pc.latencyMs = pr.ms;
                    updateIpsFromPing(pc, pr.body);
                    return;
                }
                if (pr.code == 401) {
                    pc.status = "REVOKED";
                    pc.activeUrl = "";
                    return;
                }
            }
        }

        pc.status = "OFFLINE";
        pc.activeUrl = "";
        pc.latencyMs = 0;
    }

    private static void updateIpsFromPing(PcStore.PairedPc pc, JSONObject body) {
        if (body == null) return;
        String name = body.optString("pc_name", "");
        if (!name.isEmpty()) pc.pcName = name;
        JSONArray ipsArr = body.optJSONArray("ips");
        if (ipsArr != null && ipsArr.length() > 0) {
            pc.ips.clear();
            for (int i = 0; i < ipsArr.length(); i++) pc.ips.add(ipsArr.optString(i));
        }
    }

    private static String readAll(InputStream is) throws Exception {
        BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) sb.append(line);
        br.close();
        return sb.toString();
    }
}
