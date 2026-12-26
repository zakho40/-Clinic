package com.clinic.archive;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.util.AtomicFile;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** One encrypted row per patient; every image is its own encrypted file. */
class Store extends SQLiteOpenHelper {
    private final SecretKey key;
    private final File images, legacy;

    Store(Context c, SecretKey key) {
        super(c, "clinic.db", null, 1);
        this.key = key;
        images = new File(c.getFilesDir(), "img");
        legacy = new File(c.getFilesDir(), "records.enc");
    }

    @Override public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE patients(id TEXT PRIMARY KEY, pos INTEGER, hash TEXT, data BLOB)");
        db.execSQL("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)");
    }
    @Override public void onUpgrade(SQLiteDatabase db, int a, int b) {}

    private byte[] seal(byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(c.getIV());
        out.write(c.doFinal(plain));
        return out.toByteArray();
    }

    private byte[] open(byte[] all) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, all, 0, 12));
        return c.doFinal(all, 12, all.length - 12);
    }

    private static String sha(String s) throws Exception {
        StringBuilder b = new StringBuilder();
        for (byte x : MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)))
            b.append(String.format(Locale.US, "%02x", x & 255));
        return b.toString();
    }

    /** Copies the old single-file records once. The old file is kept as a fallback. */
    synchronized void migrate(byte[] oldPlain) throws Exception {
        write(new String(oldPlain, StandardCharsets.UTF_8));
        if (!legacy.renameTo(new File(legacy.getPath() + ".bak"))) throw new IOException("Migration failed");
    }

    synchronized String read() throws Exception {
        JSONArray all = new JSONArray();
        try (Cursor c = getReadableDatabase().rawQuery("SELECT data FROM patients ORDER BY pos", null)) {
            while (c.moveToNext()) all.put(new JSONObject(new String(open(c.getBlob(0)), StandardCharsets.UTF_8)));
        }
        return all.toString();
    }

    /** Saves the whole list but rewrites only the patients that changed. */
    synchronized void write(String json) throws Exception {
        JSONArray all = new JSONArray(json);
        SQLiteDatabase db = getWritableDatabase();
        Map<String, String> old = new HashMap<>();
        try (Cursor c = db.rawQuery("SELECT id, hash FROM patients", null)) {
            while (c.moveToNext()) old.put(c.getString(0), c.getString(1));
        }
        boolean removed;
        db.beginTransaction();
        try {
            for (int i = 0; i < all.length(); i++) {
                JSONObject p = all.getJSONObject(i);
                String id = p.getString("id");
                extractImages(p);
                String plain = p.toString(), hash = sha(plain);
                ContentValues v = new ContentValues();
                v.put("pos", i);
                if (hash.equals(old.remove(id))) {
                    db.update("patients", v, "id=?", new String[]{id});
                } else {
                    v.put("id", id);
                    v.put("hash", hash);
                    v.put("data", seal(plain.getBytes(StandardCharsets.UTF_8)));
                    db.insertWithOnConflict("patients", null, v, SQLiteDatabase.CONFLICT_REPLACE);
                }
            }
            for (String id : old.keySet()) db.delete("patients", "id=?", new String[]{id});
            removed = !old.isEmpty();
            db.setTransactionSuccessful();
        } finally { db.endTransaction(); }
        if (removed) deleteUnusedImages();
    }

    private void extractImages(JSONObject p) throws Exception {
        JSONArray visits = p.optJSONArray("visits");
        if (visits == null) return;
        for (int i = 0; i < visits.length(); i++) {
            JSONArray list = visits.getJSONObject(i).optJSONArray("images");
            if (list == null) continue;
            for (int j = 0; j < list.length(); j++) {
                String s = list.getString(j);
                if (!s.startsWith("data:image/")) continue;
                String name = sha(s);
                if (!images.isDirectory() && !images.mkdirs()) throw new IOException("No image folder");
                File f = new File(images, name);
                if (!f.exists()) {
                    AtomicFile a = new AtomicFile(f);
                    FileOutputStream out = a.startWrite();
                    try {
                        out.write(seal(s.getBytes(StandardCharsets.UTF_8)));
                        a.finishWrite(out);
                    } catch (Exception e) { a.failWrite(out); throw e; }
                }
                list.put(j, "img:" + name);
            }
        }
    }

    synchronized String image(String ref) {
        if (ref == null || !ref.matches("img:[a-f0-9]{64}")) return "";
        try (InputStream in = new FileInputStream(new File(images, ref.substring(4)))) {
            return new String(open(MainActivity.readAll(in)), StandardCharsets.UTF_8);
        } catch (Exception e) { return ""; }
    }

    /** Puts image data back inside the records, for backup and sync. */
    synchronized JSONObject inflate(JSONObject p) throws Exception {
        JSONArray visits = p.optJSONArray("visits");
        if (visits == null) return p;
        for (int i = 0; i < visits.length(); i++) {
            JSONArray list = visits.getJSONObject(i).optJSONArray("images");
            if (list == null) continue;
            for (int j = 0; j < list.length(); j++) {
                String s = list.getString(j);
                if (!s.startsWith("img:")) continue;
                String data = image(s);
                if (data.isEmpty()) throw new IOException("Missing image");
                list.put(j, data);
            }
        }
        return p;
    }

    synchronized String exportJson() throws Exception {
        JSONArray all = new JSONArray(read());
        for (int i = 0; i < all.length(); i++) inflate(all.getJSONObject(i));
        return all.toString();
    }

    private void deleteUnusedImages() throws Exception {
        String all = read().replace("\\/", "/");
        File[] files = images.listFiles();
        if (files == null) return;
        for (File f : files) if (!all.contains("img:" + f.getName())) f.delete();
    }
}
