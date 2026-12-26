package com.clinic.archive;

import android.app.*;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.content.*;
import android.net.Uri;
import android.webkit.*;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import android.util.Base64;
import android.view.WindowManager;
import android.view.View;
import android.view.Gravity;
import android.widget.*;
import java.io.*;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import java.net.*;
import java.util.concurrent.*;
import javax.crypto.spec.SecretKeySpec;
public class MainActivity extends Activity {
    WebView web;
    byte[] pending;
    char[] pendingBackupPassword;
    ValueCallback<Uri[]> chooser;
    static final String ALIAS = "clinic_archive_v1";
    static final String PREFS = "clinic_security";
    static final String BACKUP_KEY = "clinic_backup_key_v1";
    static final String SALT = "pin_salt";
    static final String HASH = "pin_hash";
    static final String DEVICE_ROLE = "device_role";
    static final String PAIR_TOKEN = "pair_token";
    static final String PAIRED_DEVICE = "paired_device";
    static final String SYNCED_IDS = "synced_patient_ids";
    static final String DOCTOR_PAIR_CODE = "doctor_pair_code";
    static final String ROLE_DOCTOR = "doctor";
    static final String ROLE_RECEPTION = "reception";
    static final int SYNC_PORT = 45872;
ServerSocket syncServer;
ExecutorService syncExecutor;
volatile boolean syncRunning = false;
    static final String SYNC_IP = "sync_ip";
    static final String SYNC_CODE = "sync_code_enc";
    final Object dataLock = new Object();
    volatile int revision = 0;
    volatile boolean sessionActive = false;
    volatile long nextSendAt = 0;
    volatile String lastSyncStatus = "";
    long sendDelay = 10000;
    ScheduledExecutorService sendExecutor;
    int syncFailedAttempts = 0;
    long syncBlockedUntil = 0;
    long stoppedAt = 0;
    boolean unlocked = false, pickerInProgress = false, webLoaded = false, pinDialogShowing = false;
    int wrongAttempts = 0;
    long blockedUntil = 0;
    final Handler handler = new Handler(Looper.getMainLooper());
    final Runnable idleLock = () -> lockNow();

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE
                | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        web = new WebView(this);
        web.setVisibility(View.INVISIBLE);
        setContentView(web);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setBlockNetworkLoads(true);
        web.addJavascriptInterface(new Bridge(), "Clinic");
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) { return true; }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) {
                if (chooser != null) chooser.onReceiveValue(null);
                chooser = cb;
                pickerInProgress = true;
                handler.removeCallbacks(idleLock);
                try {
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("image/*");
                    i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    startActivityForResult(i, 3);
                } catch (Exception e) {
                    chooser.onReceiveValue(null);
                    chooser = null;
                    pickerInProgress = false;
                    scheduleIdleLock();
                }
                return true;
            }
        });
    }

    
SharedPreferences prefs() {
    return getSharedPreferences(PREFS, MODE_PRIVATE);
}

String createPairToken() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return Base64.encodeToString(bytes, Base64.NO_WRAP);
}

SecretKey pairKey() throws Exception {
    String alias = "clinic_pair_key_v1";
    KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
    ks.load(null);

    if (!ks.containsAlias(alias)) {
        KeyGenerator g = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");

        g.init(new KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build());

        g.generateKey();
    }

    return (SecretKey) ks.getKey(alias, null);
}

String getOrCreatePairToken() {
    try {
        String saved = prefs().getString(PAIR_TOKEN, "");

        if (!saved.isEmpty()) {
            byte[] all = Base64.decode(saved, Base64.NO_WRAP);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");

            c.init(Cipher.DECRYPT_MODE, pairKey(),
                new GCMParameterSpec(128, all, 0, 12));

            return new String(
                c.doFinal(all, 12, all.length - 12),
                StandardCharsets.UTF_8);
        }

        String token = createPairToken();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, pairKey());

        byte[] encrypted = c.doFinal(
            token.getBytes(StandardCharsets.UTF_8));

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(c.getIV());
        out.write(encrypted);

        if (!prefs().edit().putString(
            PAIR_TOKEN,
            Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
        ).commit()) return "";

        return token;

    } catch (Exception e) {
        return "";
    }
}

String getDeviceRole() {
    return prefs().getString(DEVICE_ROLE, "");
}

boolean saveDeviceRole(String role) {
    if (!ROLE_DOCTOR.equals(role) && !ROLE_RECEPTION.equals(role)) return false;
    boolean saved = prefs().edit().putString(DEVICE_ROLE, role).commit();
    if (saved && sessionActive) {
        stopSync();
        startSync();
    }
    return saved;
}
    boolean pinExists() { return prefs().contains(HASH) && prefs().contains(SALT); }
    String createSalt() throws Exception {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return Base64.encodeToString(salt, Base64.NO_WRAP);
    }
    String hashPin(String pin, String saltText) throws Exception {
        byte[] salt = Base64.decode(saltText, Base64.NO_WRAP);
        KeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, 150000, 256);
        byte[] hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        return Base64.encodeToString(hash, Base64.NO_WRAP);
    }
    boolean savePin(String pin) {
        try {
            String salt = createSalt();
            String hash = hashPin(pin, salt);
            return prefs().edit().putString(SALT, salt).putString(HASH, hash).commit();
        } catch (Exception e) { return false; }
    }
    boolean checkPin(String pin) {
        try {
            String salt = prefs().getString(SALT, "");
            String savedHash = prefs().getString(HASH, "");
            if (salt.isEmpty() || savedHash.isEmpty()) return false;
            return java.security.MessageDigest.isEqual(Base64.decode(savedHash, Base64.NO_WRAP),
                    Base64.decode(hashPin(pin, salt), Base64.NO_WRAP));
        } catch (Exception e) { return false; }
    }

    int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
    android.graphics.drawable.GradientDrawable rounded(int color, int radius) {
        android.graphics.drawable.GradientDrawable b = new android.graphics.drawable.GradientDrawable();
        b.setColor(color);
        b.setCornerRadius(dp(radius));
        return b;
    }
    void showPinDialog(boolean setup) {
        if (pinDialogShowing || isFinishing()) return;
        pinDialogShowing = true;
        final int green = prefs().getInt("style_main", 0xFF0B6170), white = 0xFFFFFFFF;
        final int ink = prefs().getInt("style_ink", green);
        // Limited so the keypad still fits on a phone.
        final float scale = Math.max(0.85f, Math.min(1.25f, prefs().getInt("style_size", 16) / 16f));
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundColor(green);
        root.setPadding(dp(16), dp(12), dp(16), dp(12));
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(green);
        scroll.addView(root);
        ImageView logo = new ImageView(this);
        logo.setImageResource(getApplicationInfo().icon);
        root.addView(logo, new LinearLayout.LayoutParams(dp(72), dp(72)));
        TextView title = new TextView(this);
        title.setText("Urology Clinic");
        title.setTextSize(26 * scale);
        title.setTextColor(white);
        title.setGravity(Gravity.CENTER);
        title.setTypeface(null, android.graphics.Typeface.BOLD);
        root.addView(title);
        TextView sub = new TextView(this);
        sub.setText("Patient Archive");
        sub.setTextSize(16 * scale);
        sub.setTextColor(white);
        sub.setGravity(Gravity.CENTER);
        root.addView(sub);
        TextView message = new TextView(this);
        message.setText(setup ? "إنشاء رمز الطبيب" : "أدخل رمز الدخول");
        message.setTextSize(20 * scale);
        message.setTextColor(white);
        message.setGravity(Gravity.CENTER);
        message.setPadding(0, dp(12), 0, dp(4));
        root.addView(message);
        TextView dots = new TextView(this);
        dots.setText("○ ○ ○ ○ ○ ○");
        dots.setTextSize(24 * scale);
        dots.setTextColor(white);
        dots.setGravity(Gravity.CENTER);
        root.addView(dots);
        StringBuilder pin = new StringBuilder();
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE);
        dialog.setCancelable(false);
        dialog.setContentView(scroll);
        String[] keys = {"1","2","3","4","5","6","7","8","9","مسح","0","دخول"};
        LinearLayout row = null;
        for (int i = 0; i < keys.length; i++) {
            if (i % 3 == 0) {
                row = new LinearLayout(this);
                row.setGravity(Gravity.CENTER);
                root.addView(row);
            }
            final String key = keys[i];
            Button btn = new Button(this);
            btn.setText(key);
            btn.setTextSize(22 * scale);
            btn.setTextColor(ink);
            btn.setAllCaps(false);
            btn.setBackgroundTintList(null);
            btn.setBackground(rounded(white, 18));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(88), dp(52));
            lp.setMargins(dp(4), dp(4), dp(4), dp(4));
            row.addView(btn, lp);
            btn.setOnClickListener(v -> {
                if (key.equals("مسح")) {
                    if (pin.length() > 0) pin.deleteCharAt(pin.length() - 1);
                } else if (key.equals("دخول")) {
                    if (pin.length() != 6) {
                        message.setText("أدخل 6 أرقام");
                        return;
                    }
                    if (!setup && System.currentTimeMillis() < blockedUntil) {
                        message.setText("انتظر قليلاً ثم حاول مجدداً");
                        pin.setLength(0);
                    } else {
                        boolean ok = setup ? savePin(pin.toString()) : checkPin(pin.toString());
                        if (ok) {
                            wrongAttempts = 0;
                            dialog.dismiss();
                            unlockApp();
                            return;
                        }
                        if (setup) message.setText("تعذر حفظ الرمز");
                        else {
                            wrongAttempts++;
                            if (wrongAttempts >= 5) {
                                wrongAttempts = 0;
                                blockedUntil = System.currentTimeMillis() + 30000;
                                message.setText("انتظر 30 ثانية");
                            } else message.setText("الرمز غير صحيح");
                        }
                        pin.setLength(0);
                    }
                } else if (pin.length() < 6) pin.append(key);
                String display = "";
                for (int j = 0; j < 6; j++) display += j < pin.length() ? "● " : "○ ";
                dots.setText(display);
            });
        }
        dialog.setOnDismissListener(d -> pinDialogShowing = false);
        dialog.show();
        if (dialog.getWindow() != null) {
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
            dialog.getWindow().setLayout(-1, -1);
        }
    }

    void unlockApp() {
    unlocked = true;

    if (!webLoaded) {
        web.loadUrl("file:///android_asset/index.html");
        webLoaded = true;
    }

    web.setVisibility(View.VISIBLE);
    sessionActive = true;
    startSync();
    // Refresh anything that arrived while the screen was locked.
    web.evaluateJavascript("window.dataChanged && window.dataChanged()", null);

    scheduleIdleLock();
}

void scheduleIdleLock() {
    handler.removeCallbacks(idleLock);
    if (unlocked && !pickerInProgress) {
        handler.postDelayed(idleLock, prefs().getInt("lock_minutes", 30) * 60000L);
    }
}

String getLocalIpAddress() {
    try {
        java.util.List<NetworkInterface> networks = java.util.Collections.list(
                NetworkInterface.getNetworkInterfaces());
        java.util.Collections.sort(networks, (a, b) -> {
            String an = a.getName().toLowerCase(java.util.Locale.ROOT);
            String bn = b.getName().toLowerCase(java.util.Locale.ROOT);
            boolean aw = an.startsWith("wlan") || an.startsWith("wifi") || an.startsWith("ap");
            boolean bw = bn.startsWith("wlan") || bn.startsWith("wifi") || bn.startsWith("ap");
            return Boolean.compare(bw, aw);
        });
        for (NetworkInterface network : networks) {
            if (!network.isUp() || network.isLoopback()) continue;
            java.util.Enumeration<InetAddress> addresses = network.getInetAddresses();
            while (addresses.hasMoreElements()) {
                InetAddress address = addresses.nextElement();
                if (address instanceof Inet4Address && !address.isLoopbackAddress()
                        && !address.isLinkLocalAddress()) return address.getHostAddress();
            }
        }
    } catch (Exception ignored) {}

    return "";
}
    String getOrCreateDoctorPairCode() {
        String code = prefs().getString(DOCTOR_PAIR_CODE, "");
        if (code.matches("[0-9]{16}")) return code;
        StringBuilder b = new StringBuilder();
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 16; i++) b.append(random.nextInt(10));
        code = b.toString();
        return prefs().edit().putString(DOCTOR_PAIR_CODE, code).commit() ? code : "";
    }

    byte[] deriveSyncKey(String code, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(code.toCharArray(), salt, 250000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        } finally { spec.clearPassword(); }
    }

    byte[] decryptSyncPacket(byte[] packet, String code) throws Exception {
        if (packet == null || packet.length < 44) throw new IOException("Invalid packet");
        byte[] salt = java.util.Arrays.copyOfRange(packet, 0, 16);
        byte[] iv = java.util.Arrays.copyOfRange(packet, 16, 28);
        byte[] encrypted = java.util.Arrays.copyOfRange(packet, 28, packet.length);
        SecretKeySpec secret = new SecretKeySpec(deriveSyncKey(code, salt), "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, secret, new GCMParameterSpec(128, iv));
        return cipher.doFinal(encrypted);
    }

    byte[] encryptSyncPacket(String json, String code) throws Exception {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        SecretKeySpec secret = new SecretKeySpec(deriveSyncKey(code, salt), "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, secret);
        byte[] encrypted = cipher.doFinal(json.getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(salt);
        out.write(cipher.getIV());
        out.write(encrypted);
        return out.toByteArray();
    }

    void handleSyncClient(Socket client) {
        DataOutputStream out = null;
        try {
            client.setSoTimeout(15000);
            DataInputStream in = new DataInputStream(new BufferedInputStream(client.getInputStream()));
            out = new DataOutputStream(new BufferedOutputStream(client.getOutputStream()));
            if (System.currentTimeMillis() < syncBlockedUntil) throw new IOException("Temporarily blocked");
            int size = in.readInt();
            if (size < 44 || size > 25 * 1024 * 1024) throw new IOException("Invalid size");
            byte[] packet = new byte[size];
            in.readFully(packet);
            String plain = new String(decryptSyncPacket(packet, getOrCreateDoctorPairCode()), StandardCharsets.UTF_8);
            org.json.JSONArray incoming = new org.json.JSONArray(plain);
            org.json.JSONArray ackRecords = new org.json.JSONArray();
            int accepted = 0;
            java.util.List<org.json.JSONObject> added = new java.util.ArrayList<>();
            synchronized (dataLock) {
            org.json.JSONArray existing = new org.json.JSONArray(read());
            java.util.LinkedHashMap<String, org.json.JSONObject> merged = new java.util.LinkedHashMap<>();
            for (int i = 0; i < existing.length(); i++) {
                org.json.JSONObject patient = existing.getJSONObject(i);
                String id = patient.optString("id", "");
                if (!id.isEmpty()) merged.put(id, patient);
            }
            java.util.HashSet<String> usedNumbers = new java.util.HashSet<>();
            int maxNumber = 0;
            for (org.json.JSONObject patient : merged.values()) {
                String no = patient.optString("no", "");
                if (!no.isEmpty()) usedNumbers.add(no);
                try { maxNumber = Math.max(maxNumber, Integer.parseInt(no)); } catch (Exception ignored) {}
            }
            for (int i = 0; i < incoming.length(); i++) {
                org.json.JSONObject patient = incoming.getJSONObject(i);
                String id = patient.optString("id", "");
                if (id.isEmpty()) continue;
                if (merged.containsKey(id)) {
                    // Reception edits only demographic fields; preserve the doctor's clinical history and visits.
                    org.json.JSONObject current = merged.get(id);
                    for (String field : new String[]{"name", "birth", "phone", "address", "next"}) {
                        if (patient.has(field)) current.put(field, patient.get(field));
                    }
                    merged.put(id, current);
                } else {
                    String no = patient.optString("no", "");
                    if (!no.isEmpty() && usedNumbers.contains(no)) {
                        do { maxNumber++; no = String.valueOf(maxNumber); } while (usedNumbers.contains(no));
                        patient.put("no", no);
                    }
                    String finalNo = patient.optString("no", "");
                    if (!finalNo.isEmpty()) usedNumbers.add(finalNo);
                    merged.put(id, patient);
                    added.add(patient);
                }
                org.json.JSONObject savedPatient = merged.get(id);
                org.json.JSONObject ack = new org.json.JSONObject();
                ack.put("id", id);
                ack.put("no", savedPatient.optString("no", ""));
                ackRecords.put(ack);
                accepted++;
            }
            org.json.JSONArray result = new org.json.JSONArray();
            for (org.json.JSONObject patient : added) result.put(patient);
            for (org.json.JSONObject patient : merged.values()) if (!added.contains(patient)) result.put(patient);
            write(result.toString());
            revision++;
            }
            notifyData(added.size());
            syncFailedAttempts = 0;
            syncBlockedUntil = 0;
            byte[] response = ("OK:" + accepted + ":" + ackRecords.toString()).getBytes(StandardCharsets.UTF_8);
            out.writeInt(response.length);
            out.write(response);
            out.flush();
        } catch (Exception e) {
            syncFailedAttempts++;
            if (syncFailedAttempts >= 5) {
                syncFailedAttempts = 0;
                syncBlockedUntil = System.currentTimeMillis() + 60000L;
            }
            try {
                if (out != null) {
                    byte[] response = "ERROR".getBytes(StandardCharsets.UTF_8);
                    out.writeInt(response.length);
                    out.write(response);
                    out.flush();
                }
            } catch (Exception ignored) {}
        } finally {
            try { client.close(); } catch (IOException ignored) {}
        }
    }

    synchronized void startSync() {
        if (!sessionActive) return;
        if (ROLE_DOCTOR.equals(getDeviceRole())) startDoctorServer();
        else if (ROLE_RECEPTION.equals(getDeviceRole()) && sendExecutor == null) {
            nextSendAt = 0;
            sendExecutor = Executors.newSingleThreadScheduledExecutor();
            sendExecutor.scheduleWithFixedDelay(this::autoSend, 1, 5, TimeUnit.SECONDS);
        }
    }

    synchronized void stopSync() {
        stopDoctorServer();
        if (sendExecutor != null) { sendExecutor.shutdownNow(); sendExecutor = null; }
    }

    void startDoctorServer() {
        if (syncRunning) return;
        final ServerSocket server;
        try { server = new ServerSocket(); } catch (IOException e) { return; }
        syncServer = server;
        syncRunning = true;
        syncExecutor = Executors.newSingleThreadExecutor();
        syncExecutor.execute(() -> {
            try {
                server.setReuseAddress(true);
                server.bind(new InetSocketAddress(SYNC_PORT));
                while (!server.isClosed()) {
                    try { handleSyncClient(server.accept()); }
                    catch (IOException ignored) {}
                }
            } catch (IOException ignored) {
            } finally {
                try { server.close(); } catch (IOException ignored) {}
                // An old listener must not reset the state of a newer one.
                if (syncServer == server) { syncRunning = false; syncServer = null; }
            }
        });
    }

    void stopDoctorServer() {
        syncRunning = false;
        if (syncServer != null) {
            try { syncServer.close(); } catch (IOException ignored) {}
            syncServer = null;
        }
        if (syncExecutor != null) { syncExecutor.shutdown(); syncExecutor = null; }
    }

    boolean saveSyncConfig(String ip, String code) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key());
            byte[] enc = c.doFinal(code.getBytes(StandardCharsets.UTF_8));
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(c.getIV());
            out.write(enc);
            return prefs().edit().putString(SYNC_IP, ip)
                    .putString(SYNC_CODE, Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)).commit();
        } catch (Exception e) { return false; }
    }

    String savedSyncCode() {
        try {
            String saved = prefs().getString(SYNC_CODE, "");
            if (saved.isEmpty()) return "";
            byte[] all = Base64.decode(saved, Base64.NO_WRAP);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, all, 0, 12));
            return new String(c.doFinal(all, 12, all.length - 12), StandardCharsets.UTF_8);
        } catch (Exception e) { return ""; }
    }

    void autoSend() {
        try {
            if (System.currentTimeMillis() < nextSendAt) return;
            String ip = prefs().getString(SYNC_IP, ""), code = savedSyncCode();
            if (ip.isEmpty() || code.isEmpty()) return;
            org.json.JSONArray pendingRecords = new org.json.JSONArray();
            java.util.HashMap<String, String> sent = new java.util.HashMap<>();
            synchronized (dataLock) {
                org.json.JSONArray all = new org.json.JSONArray(read());
                for (int i = 0; i < all.length(); i++) {
                    org.json.JSONObject p = all.getJSONObject(i);
                    String id = p.optString("id", "");
                    if (id.isEmpty() || p.has("deleted") || isPatientSynced(id)) continue;
                    sent.put(id, p.toString());
                    pendingRecords.put(store().inflate(p));
                }
            }
            if (sent.isEmpty()) return;
            String result = sendPatientsToDoctor(ip, code, pendingRecords.toString());
            if (!result.startsWith("OK:")) {
                nextSendAt = System.currentTimeMillis() + sendDelay;
                sendDelay = Math.min(sendDelay * 2, 60000);
                syncStatus("تعذر الوصول إلى الطبيب، ستُعاد المحاولة تلقائياً");
                return;
            }
            sendDelay = 10000;
            org.json.JSONArray acks = new org.json.JSONArray(result.split(":", 3)[2]);
            synchronized (dataLock) {
                org.json.JSONArray all = new org.json.JSONArray(read());
                for (int j = 0; j < acks.length(); j++) {
                    org.json.JSONObject ack = acks.getJSONObject(j);
                    String id = ack.getString("id");
                    for (int i = 0; i < all.length(); i++) {
                        org.json.JSONObject p = all.getJSONObject(i);
                        if (!id.equals(p.optString("id"))) continue;
                        // Edited while sending: stays pending and is sent again.
                        boolean unchanged = p.toString().equals(sent.get(id));
                        p.put("no", ack.optString("no", p.optString("no")));
                        if (unchanged) markPatientSynced(id, true);
                    }
                }
                write(all.toString());
                revision++;
            }
            syncStatus("تم الإرسال إلى الطبيب ✓");
            notifyData(0);
        } catch (Exception e) {
            syncStatus("خطأ في المزامنة");
        }
    }

    void syncStatus(String message) {
        lastSyncStatus = message;
        runOnUiThread(() -> { if (!isDestroyed()) js("syncStatus", message); });
    }

    void notifyData(int added) {
        runOnUiThread(() -> {
            if (!isDestroyed()) web.evaluateJavascript("window.dataChanged && window.dataChanged(" + added + ")", null);
        });
    }

    String sendPatientsToDoctor(String ip, String code, String json) {
        if (!sessionActive || !ROLE_RECEPTION.equals(getDeviceRole()) || ip == null ||
                !ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}") || code == null ||
                !code.matches("[0-9]{16}") || json == null) return "ERROR";
        try {
            byte[] packet = encryptSyncPacket(json, code);
            try (Socket socket = new Socket()) {
                IOException last = null;
                for (int attempt = 0; attempt < 3; attempt++) {
                    try { socket.connect(new InetSocketAddress(ip, SYNC_PORT), 7000); last = null; break; }
                    catch (IOException e) { last = e; try { Thread.sleep(700); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); throw new IOException(ie); } }
                }
                if (last != null) throw last;
                socket.setSoTimeout(20000);
                DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                out.writeInt(packet.length); out.write(packet); out.flush();
                int responseSize = in.readInt();
                if (responseSize < 1 || responseSize > 5 * 1024 * 1024) return "ERROR";
                byte[] response = new byte[responseSize];
                in.readFully(response);
                return new String(response, StandardCharsets.UTF_8);
            }
        } catch (Exception e) { return "ERROR"; }
    }

    boolean isPatientSynced(String id) {
        return prefs().getStringSet(SYNCED_IDS, java.util.Collections.emptySet()).contains(id);
    }
    synchronized boolean markPatientSynced(String id, boolean synced) {
        java.util.Set<String> ids = new java.util.HashSet<>(prefs().getStringSet(SYNCED_IDS, java.util.Collections.emptySet()));
        if (synced) ids.add(id); else ids.remove(id);
        return prefs().edit().putStringSet(SYNCED_IDS, ids).commit();
    }

     void lockNow() {
        if (!unlocked || pickerInProgress) return;
        unlocked = false;
        handler.removeCallbacks(idleLock);
        if (web != null) web.setVisibility(View.INVISIBLE);
        showPinDialog(false);
    }
    @Override public boolean dispatchTouchEvent(android.view.MotionEvent ev) {
        if (unlocked && !pickerInProgress) scheduleIdleLock();
        return super.dispatchTouchEvent(ev);
    }
    @Override protected void onStart() {
        super.onStart();
        // A short absence (screen off, another app) does not ask for the PIN again.
        if (unlocked && !pickerInProgress && stoppedAt > 0) {
            if (android.os.SystemClock.elapsedRealtime() - stoppedAt > prefs().getInt("grace_minutes", 2) * 60000L) unlocked = false;
            else web.setVisibility(View.VISIBLE);
        }
        stoppedAt = 0;
        if (!unlocked && !pickerInProgress) showPinDialog(!pinExists());
        else if (unlocked) { sessionActive = true; startSync(); scheduleIdleLock(); }
    }
    @Override protected void onStop() {
        super.onStop();
        sessionActive = false;
        stopSync();
        if (!pickerInProgress) {
            if (unlocked) stoppedAt = android.os.SystemClock.elapsedRealtime();
            handler.removeCallbacks(idleLock);
            if (web != null) web.setVisibility(View.INVISIBLE);
        }
    }

    SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(ALIAS)) {
            KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            g.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            g.generateKey();
        }
        return (SecretKey) ks.getKey(ALIAS, null);
    }
    Store storeInstance;

    // A data key kept in memory makes many small records fast; it is wrapped by the Keystore key.
    SecretKey dataKey() throws Exception {
        String saved = prefs().getString("data_key", "");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        if (!saved.isEmpty()) {
            byte[] all = Base64.decode(saved, Base64.NO_WRAP);
            c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, all, 0, 12));
            return new SecretKeySpec(c.doFinal(all, 12, all.length - 12), "AES");
        }
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        c.init(Cipher.ENCRYPT_MODE, key());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(c.getIV());
        out.write(c.doFinal(raw));
        if (!prefs().edit().putString("data_key", Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)).commit())
            throw new IOException("Cannot save key");
        return new SecretKeySpec(raw, "AES");
    }

    synchronized Store store() throws Exception {
        if (storeInstance != null) return storeInstance;
        Store st = new Store(getApplicationContext(), dataKey());
        AtomicFile old = new AtomicFile(new File(getFilesDir(), "records.enc"));
        if (old.getBaseFile().exists()) {
            byte[] all;
            try (InputStream in = old.openRead()) { all = readAll(in); }
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, all, 0, 12));
            st.migrate(c.doFinal(all, 12, all.length - 12));
        }
        return storeInstance = st;
    }

    String read() throws Exception { return store().read(); }
    void write(String data) throws Exception { store().write(data); }
    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        return out.toByteArray();
    }
    void write(String data) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        byte[] enc = c.doFinal(data.getBytes(StandardCharsets.UTF_8));
        AtomicFile f = file();
        FileOutputStream out = null;
        try {
            out = f.startWrite();
            out.write(c.getIV());
            out.write(enc);
            f.finishWrite(out);
        } catch (Exception e) {
            if (out != null) f.failWrite(out);
            throw e;
        }
    }
    byte[] encryptBackup(String data, char[] password) throws Exception {
    byte[] salt = new byte[16];
    new SecureRandom().nextBytes(salt);

    PBEKeySpec spec = new PBEKeySpec(password, salt, 300000, 256);
    byte[] rawKey;
    try {
        rawKey = SecretKeyFactory
                .getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).getEncoded();
    } finally {
        spec.clearPassword();
    }

    SecretKeySpec secret = new SecretKeySpec(rawKey, "AES");

    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE, secret);

    byte[] encrypted = cipher.doFinal(
            data.getBytes(StandardCharsets.UTF_8));

    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write("CLBK1".getBytes(StandardCharsets.US_ASCII));
    out.write(salt);
    out.write(cipher.getIV());
    out.write(encrypted);

    java.util.Arrays.fill(rawKey, (byte) 0);
    return out.toByteArray();
    }
    String decryptBackup(byte[] backup, char[] password) throws Exception {
    if (backup == null || backup.length < 49) {
        throw new IOException("Invalid backup");
    }

    byte[] magic = "CLBK1".getBytes(StandardCharsets.US_ASCII);

    for (int i = 0; i < magic.length; i++) {
        if (backup[i] != magic[i]) {
            throw new IOException("Invalid backup format");
        }
    }

    byte[] salt = java.util.Arrays.copyOfRange(backup, 5, 21);
    byte[] iv = java.util.Arrays.copyOfRange(backup, 21, 33);

    PBEKeySpec spec = new PBEKeySpec(password, salt, 300000, 256);
    byte[] rawKey;

    try {
        rawKey = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).getEncoded();
    } finally {
        spec.clearPassword();
    }

    try {
        SecretKeySpec secret = new SecretKeySpec(rawKey, "AES");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, secret,
                new GCMParameterSpec(128, iv));

        byte[] plain = cipher.doFinal(backup, 33, backup.length - 33);
        return new String(plain, StandardCharsets.UTF_8);
    } finally {
        java.util.Arrays.fill(rawKey, (byte) 0);
    }
    }
    
    void endPicker() {
        pickerInProgress = false;
        scheduleIdleLock();
    }

    EditText passwordField(String hint) {
        EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setInputType(129);
        input.setHint(hint);
        return input;
    }

    void showBackupPasswordDialog(boolean exporting) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), 0, dp(20), 0);
        EditText input = passwordField("كلمة سر النسخة الاحتياطية");
        EditText again = passwordField("أعد كتابة كلمة السر");
        box.addView(input);
        if (exporting) box.addView(again);

        AlertDialog dialog = new AlertDialog.Builder(this)
            .setTitle(exporting ? "نسخة مشفرة إلى Google Drive" : "استعادة من Google Drive")
            .setMessage(exporting
                ? "20 حرفاً على الأقل. إذا نسيتها لا يمكن استعادة النسخة. في الشاشة التالية اختر Drive."
                : "أدخل كلمة سر النسخة، ثم اختر الملف من Drive.")
            .setView(box)
            .setCancelable(false)
            .setNegativeButton("إلغاء", (d, w) -> endPicker())
            .setPositiveButton("متابعة", null)
            .create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String value = input.getText().toString();
            if (value.length() < 20) { input.setError("20 حرفاً على الأقل"); return; }
            if (exporting && !value.equals(again.getText().toString())) { again.setError("غير متطابقة"); return; }
            dialog.dismiss();
            char[] password = value.toCharArray();
            try {
                Intent i;
                if (exporting) {
                    String data;
                    synchronized (dataLock) { data = store().exportJson(); }
                    pending = encryptBackup(data, password);
                    java.util.Arrays.fill(password, '\0');
                    i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                    i.setType("application/octet-stream");
                    i.putExtra(Intent.EXTRA_TITLE, "clinic-backup-"
                            + new java.text.SimpleDateFormat("yyyy-MM-dd-HHmm", java.util.Locale.US).format(new java.util.Date())
                            + ".clbak");
                } else {
                    pendingBackupPassword = password;
                    i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    i.setType("*/*");
                }
                i.addCategory(Intent.CATEGORY_OPENABLE);
                startActivityForResult(i, exporting ? 1 : 2);
            } catch (Exception e) {
                java.util.Arrays.fill(password, '\0');
                pending = null;
                pendingBackupPassword = null;
                endPicker();
                js("notice", "Backup operation failed / فشلت العملية");
            }
        });
    }

    WebView printView;
    boolean printing = false;

    void startPrint(String html) {
        printView = new WebView(this);
        printView.getSettings().setBlockNetworkLoads(true);
        printView.setWebViewClient(new WebViewClient() {
            @Override public void onPageFinished(WebView v, String url) {
                android.print.PrintManager pm = (android.print.PrintManager) getSystemService(PRINT_SERVICE);
                if (pm == null || !unlocked) return;
                printing = true;
                pickerInProgress = true;
                handler.removeCallbacks(idleLock);
                pm.print("Clinic", v.createPrintDocumentAdapter("Clinic"), null);
            }
        });
        printView.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null);
    }

    @Override protected void onResume() {
        super.onResume();
        if (printing) { printing = false; endPicker(); }
    }

    public class Bridge {

    @JavascriptInterface
    public String localIpAddress() {
        if (!unlocked || !ROLE_DOCTOR.equals(getDeviceRole())) {
            return "";
        }
        return getLocalIpAddress();
    }

    @JavascriptInterface
    public String doctorPairCode() {
        if (!unlocked || !ROLE_DOCTOR.equals(getDeviceRole())) return "";
        return getOrCreateDoctorPairCode();
    }

    @JavascriptInterface
    public boolean setSyncConfig(String ip, String code) {
        if (!unlocked || !ROLE_RECEPTION.equals(getDeviceRole()) || ip == null || code == null
                || !ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}") || !code.matches("[0-9]{16}")) return false;
        boolean ok = saveSyncConfig(ip, code);
        if (ok) syncNow();
        return ok;
    }

    @JavascriptInterface
    public String syncIp() { return unlocked ? prefs().getString(SYNC_IP, "") : ""; }

    @JavascriptInterface
    public String syncState() { return lastSyncStatus; }

    @JavascriptInterface
    public void syncNow() {
        ScheduledExecutorService ex = sendExecutor;
        if (ex == null) return;
        nextSendAt = 0;
        try { ex.execute(MainActivity.this::autoSend); } catch (RejectedExecutionException ignored) {}
    }

    @JavascriptInterface
    public boolean isPatientSynced(String id) {
        return unlocked && ROLE_RECEPTION.equals(getDeviceRole()) && MainActivity.this.isPatientSynced(id);
    }

    @JavascriptInterface
    public boolean markPatientPending(String id) {
        return unlocked && ROLE_RECEPTION.equals(getDeviceRole()) && markPatientSynced(id, false);
    }

    @JavascriptInterface
    public String deviceRole() {
        return getDeviceRole();
    }

    @JavascriptInterface
    public boolean setInitialRole(String role) {
        if (!unlocked || !getDeviceRole().isEmpty()) return false;
        return saveDeviceRole(role);
    }

    @JavascriptInterface
    public boolean changeDeviceRole(String pin, String role) {
        if (!unlocked || System.currentTimeMillis() < blockedUntil) return false;
        if (!checkPin(pin)) {
            if (++wrongAttempts >= 5) { wrongAttempts = 0; blockedUntil = System.currentTimeMillis() + 30000; }
            return false;
        }
        wrongAttempts = 0;
        return saveDeviceRole(role);
    }

    @JavascriptInterface
    public String image(String ref) {
        if (!unlocked) return "";
        try { return store().image(ref); } catch (Exception e) { return ""; }
    }

    @JavascriptInterface
    public int lockMinutes() { return prefs().getInt("lock_minutes", 30); }

    @JavascriptInterface
    public int graceMinutes() { return prefs().getInt("grace_minutes", 2); }

    @JavascriptInterface
    public boolean setLockTimes(int lock, int grace) {
        if (!unlocked || lock < 1 || lock > 60 || grace < 0 || grace > 10) return false;
        boolean ok = prefs().edit().putInt("lock_minutes", lock).putInt("grace_minutes", grace).commit();
        if (ok) runOnUiThread(() -> scheduleIdleLock());
        return ok;
    }

    @JavascriptInterface
    public void setStyle(String main, String ink, int size) {
        if (!unlocked || main == null || ink == null) return;
        try {
            SharedPreferences.Editor e = prefs().edit()
                    .putInt("style_main", android.graphics.Color.parseColor(main))
                    .putInt("style_size", size);
            if (ink.isEmpty()) e.remove("style_ink");
            else e.putInt("style_ink", android.graphics.Color.parseColor(ink));
            e.apply();
        } catch (IllegalArgumentException ignored) {}
    }

    @JavascriptInterface
    public String lastBackup() { return String.valueOf(prefs().getLong("last_backup", 0)); }

    @JavascriptInterface
    public void printPage(String html) {
        if (!unlocked || !ROLE_DOCTOR.equals(getDeviceRole()) || html == null) return;
        runOnUiThread(() -> startPrint(html));
    }

    @JavascriptInterface
    public int revision() { return revision; }

    @JavascriptInterface
    public String load() {
        if (!unlocked) return "ERROR";
        try { return read(); } catch (Exception e) { return "ERROR"; }
    }

    @JavascriptInterface
    public boolean save(String data, int baseRevision) {
        if (!unlocked) return false;
        synchronized (dataLock) {
            // Refuse to overwrite records that arrived after the page last loaded them.
            if (baseRevision != revision) return false;
            try { write(data); revision++; return true; } catch (Exception e) { return false; }
        }
    }
        @JavascriptInterface public boolean changePin(String oldPin, String newPin) {
            if (!unlocked || oldPin == null || newPin == null ||
                    !newPin.matches("[0-9]{6}") || !checkPin(oldPin)) return false;
            return savePin(newPin);
        }
        @JavascriptInterface
        public void exportBackup() { startBackup(true); }

        @JavascriptInterface
        public void importBackup() { startBackup(false); }

        private void startBackup(boolean exporting) {
            if (!unlocked || !ROLE_DOCTOR.equals(getDeviceRole())) return;
            runOnUiThread(() -> {
                pickerInProgress = true;
                handler.removeCallbacks(idleLock);
                showBackupPasswordDialog(exporting);
            });
        }

        @JavascriptInterface
        public void exitApp() {
            runOnUiThread(() -> finish());
        }
    }
    void js(String method, String data) {
        web.evaluateJavascript("window." + method + "(" + org.json.JSONObject.quote(data) + ")", null);
    }
    @Override protected void onActivityResult(int req, int result, Intent data) {
    super.onActivityResult(req, result, data);

    if (req == 3) {
        if (chooser != null) {
            Uri[] a = null;
            if (result == RESULT_OK && data != null) {
                if (data.getClipData() != null) {
                    ClipData c = data.getClipData();
                    a = new Uri[c.getItemCount()];
                    for (int j = 0; j < a.length; j++)
                        a[j] = c.getItemAt(j).getUri();
                } else if (data.getData() != null) {
                    a = new Uri[]{data.getData()};
                }
            }
            chooser.onReceiveValue(a);
            chooser = null;
        }
        pickerInProgress = false;
        scheduleIdleLock();
        return;
    }

    final byte[] outgoing = pending;
    final char[] password = pendingBackupPassword;
    pending = null;
    pendingBackupPassword = null;
    endPicker();
    if (req != 1 && req != 2) return;
    if (result != RESULT_OK || data == null || data.getData() == null
            || !ROLE_DOCTOR.equals(getDeviceRole())) {
        if (password != null) java.util.Arrays.fill(password, '\0');
        return;
    }
    final Uri uri = data.getData();
    new Thread(() -> {
        String method = "notice", message;
        try {
            if (req == 1) {
                if (outgoing == null) throw new IOException("Nothing to export");
                try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
                    if (out == null) throw new IOException("Cannot open backup file");
                    out.write(outgoing);
                }
                prefs().edit().putLong("last_backup", System.currentTimeMillis()).apply();
                message = "تم حفظ النسخة المشفرة. تأكد من اكتمال رفعها في تطبيق Drive.";
            } else {
                if (password == null) throw new IOException("Missing backup password");
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    if (in == null) throw new IOException("Cannot open backup file");
                    message = decryptBackup(readAll(in), password);
                }
                method = "receiveBackup";
            }
        } catch (Exception e) {
            method = "notice";
            message = "فشلت العملية: تحقق من كلمة السر والملف والاتصال";
        } finally {
            if (password != null) java.util.Arrays.fill(password, '\0');
        }
        final String m = method, v = message;
        runOnUiThread(() -> {
            if (isDestroyed()) return;
            js(m, v);
            web.evaluateJavascript("window.dataChanged && window.dataChanged()", null);
        });
    }).start();
}
        @Override public void onBackPressed() {
        if (!unlocked) return;
        web.evaluateJavascript("window.goBack ? window.goBack() : false", v -> {
            if (!"true".equals(v)) super.onBackPressed();
        });
    }

    @Override protected void onDestroy() {
        handler.removeCallbacks(idleLock);

        stopSync();

        if (web != null) web.destroy();

        super.onDestroy();
    }
}
