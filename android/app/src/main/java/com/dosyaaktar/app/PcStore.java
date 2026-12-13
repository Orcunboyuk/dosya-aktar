package com.dosyaaktar.app;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

public class PcStore {
    private static final String PREF = "dosyaaktar_pcs_v1";
    private static final String KEY_LIST = "pcs";

    public static class PairedPc {
        public String pcId;
        public String pcName;
        public String deviceToken;
        public String syncTopic;
        public String syncKey;
        public List<String> ips = new ArrayList<>();
        public int port = 80;
        public String tunnelUrl = "";

        // Runtime status (not persisted)
        public String status = "CHECKING"; // CHECKING, LOCAL, REMOTE, REVOKED, OFFLINE
        public String activeUrl = "";
        public long latencyMs = 0;

        public JSONObject toJson() throws Exception {
            JSONObject o = new JSONObject();
            o.put("pcId", pcId);
            o.put("pcName", pcName);
            o.put("deviceToken", deviceToken);
            o.put("syncTopic", syncTopic);
            o.put("syncKey", syncKey);
            o.put("port", port);
            o.put("tunnelUrl", tunnelUrl == null ? "" : tunnelUrl);
            JSONArray arr = new JSONArray();
            for (String ip : ips) arr.put(ip);
            o.put("ips", arr);
            return o;
        }

        public static PairedPc fromJson(JSONObject o) throws Exception {
            PairedPc p = new PairedPc();
            p.pcId = o.optString("pcId", "");
            p.pcName = o.optString("pcName", "PC");
            p.deviceToken = o.optString("deviceToken", "");
            p.syncTopic = o.optString("syncTopic", "");
            p.syncKey = o.optString("syncKey", "");
            p.port = o.optInt("port", 80);
            p.tunnelUrl = o.optString("tunnelUrl", "");
            JSONArray arr = o.optJSONArray("ips");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    String ip = arr.optString(i, "");
                    if (!ip.isEmpty()) p.ips.add(ip);
                }
            }
            return p;
        }
    }

    public static List<PairedPc> loadAll(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE);
        String raw = sp.getString(KEY_LIST, "[]");
        List<PairedPc> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                out.add(PairedPc.fromJson(arr.getJSONObject(i)));
            }
        } catch (Exception ignored) {}
        return out;
    }

    public static void saveAll(Context ctx, List<PairedPc> list) {
        try {
            JSONArray arr = new JSONArray();
            for (PairedPc p : list) arr.put(p.toJson());
            ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)
                    .edit()
                    .putString(KEY_LIST, arr.toString())
                    .apply();
        } catch (Exception ignored) {}
    }

    public static void upsert(Context ctx, PairedPc pc) {
        List<PairedPc> list = loadAll(ctx);
        boolean found = false;
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i).pcId.equals(pc.pcId)) {
                list.set(i, pc);
                found = true;
                break;
            }
        }
        if (!found) list.add(0, pc);
        saveAll(ctx, list);
    }

    public static void remove(Context ctx, String pcId) {
        List<PairedPc> list = loadAll(ctx);
        list.removeIf(p -> p.pcId.equals(pcId));
        saveAll(ctx, list);
    }
}
