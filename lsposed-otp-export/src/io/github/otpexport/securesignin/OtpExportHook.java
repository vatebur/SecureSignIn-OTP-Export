package io.github.otpexport.securesignin;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import android.app.AndroidAppHelper;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * LSPosed module for Synology Secure SignIn (com.synology.securesignin).
 *
 * The app stores its OTP list encrypted with an Android-Keystore key
 * (alias SYNOKEYSTORE, via com.synology.sylib.security.KsHelper), so the
 * encrypted DataStore file cannot be decrypted by a root/Magisk process
 * running outside the app.  Instead we hook inside the app process:
 *
 *   1) BaseRepository.loadData(Context) - runs after the stored JSON has been
 *      decrypted and converted back into List<OtpData>.
 *   2) KsHelper.decryptAsStringOrThrow(...) - fallback: the decrypted JSON
 *      string, in case loadData gets inlined/renamed in a future version.
 *
 * When OTP entries are detected they are written to
 *   /sdcard/Android/data/com.synology.securesignin/files/otp_export/
 * and (Android 10+) published to
 *   /sdcard/Download/SecureSignIn_OTP/
 * as:
 *   otp_export.json        - full plain JSON with secrets
 *   otp_export_aegis.json  - Aegis Authenticator plain backup format
 *   otpauth_uris.txt       - one otpauth:// URI per line
 */
public final class OtpExportHook implements IXposedHookLoadPackage {

    private static final String TAG = "SsoOtpExport";
    private static final String TARGET_PACKAGE = "com.synology.securesignin";
    private static final String OTP_DATA_CLASS = "com.synology.securesignin.otp.OtpData";
    private static final String EXPORT_DIR_NAME = "otp_export";
    private static final String DOWNLOAD_SUBDIR = "SecureSignIn_OTP";

    /** Export only once per app process (User clicks "export" implicitly by launching the app). */
    private static final AtomicBoolean sExported = new AtomicBoolean(false);
    private static final AtomicBoolean sEarlyLoadStarted = new AtomicBoolean(false);

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!TARGET_PACKAGE.equals(lpparam.packageName)) {
            return;
        }

        XposedBridge.log(TAG + ": loaded in " + lpparam.packageName + " process=" + lpparam.processName);

        hookLoadData(lpparam);
        hookDecryptFallback(lpparam);

        // Force the OTP repository to load shortly after app start, so an export
        // happens even if the user never opens the OTP tab.
        if (TARGET_PACKAGE.equals(lpparam.processName)) {
            scheduleEarlyLoad(lpparam.classLoader);
        }
    }

    // ------------------------------------------------------------------
    // Hook 1: BaseRepository.loadData(Context): Object
    // ------------------------------------------------------------------
    private void hookLoadData(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> baseRepository = XposedHelpers.findClass(
                    "com.synology.securesignin.BaseRepository", lpparam.classLoader);

            XposedBridge.hookAllMethods(baseRepository, "loadData", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        Object result = param.getResult();
                        if (!(result instanceof List)) {
                            return;
                        }
                        Context context = null;
                        if (param.args != null && param.args.length > 0 && param.args[0] instanceof Context) {
                            context = (Context) param.args[0];
                        }
                        if (context == null) {
                            context = AndroidAppHelper.currentApplication();
                        }
                        if (context == null) {
                            return;
                        }

                        List<OtpEntry> entries = collectOtpData((List<?>) result);
                        if (!entries.isEmpty()) {
                            export(context, entries, "BaseRepository.loadData");
                        }
                    } catch (Throwable t) {
                        XposedBridge.log(TAG + ": loadData hook error: " + t);
                    }
                }
            });

            XposedBridge.log(TAG + ": hooked BaseRepository.loadData");
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": failed to hook BaseRepository.loadData: " + t);
        }
    }

    // ------------------------------------------------------------------
    // Hook 2 (fallback): KsHelper.decryptAsStringOrThrow(...)
    // ------------------------------------------------------------------
    private void hookDecryptFallback(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> ksHelper = XposedHelpers.findClass(
                    "com.synology.sylib.security.KsHelper", lpparam.classLoader);

            XC_MethodHook hook = new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        Object result = param.getResult();
                        if (!(result instanceof String)) {
                            return;
                        }
                        String json = (String) result;
                        // Only the OTP repository JSON has these three keys together.
                        if (json.length() < 32
                                || !json.contains("\"secret\"")
                                || !json.contains("\"issuer\"")
                                || !json.contains("\"label\"")) {
                            return;
                        }
                        List<OtpEntry> entries = OtpEntry.fromJson(json);
                        if (entries.isEmpty()) {
                            return;
                        }
                        Context context = AndroidAppHelper.currentApplication();
                        if (context != null) {
                            export(context, entries, "KsHelper.decryptAsStringOrThrow");
                        }
                    } catch (Throwable t) {
                        XposedBridge.log(TAG + ": decrypt hook error: " + t);
                    }
                }
            };

            XposedBridge.hookAllMethods(ksHelper, "decryptAsStringOrThrow", hook);
            XposedBridge.log(TAG + ": hooked KsHelper.decryptAsStringOrThrow");
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": failed to hook KsHelper.decryptAsStringOrThrow: " + t);
        }
    }

    // ------------------------------------------------------------------
    // Early load: touch OtpRepository.INSTANCE from a background thread.
    // Reading INSTANCE constructs BaseListViewRepository, whose lazy
    // data list immediately calls BaseRepository.loadData().
    // ------------------------------------------------------------------
    private void scheduleEarlyLoad(final ClassLoader classLoader) {
        if (!sEarlyLoadStarted.compareAndSet(false, true)) {
            return;
        }
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Thread.sleep(3000L);
                } catch (InterruptedException ignored) {
                }
                if (sExported.get()) {
                    return;
                }
                try {
                    Class<?> repoClass = XposedHelpers.findClass(
                            "com.synology.securesignin.otp.OtpRepository", classLoader);
                    Object repository = XposedHelpers.getStaticObjectField(repoClass, "INSTANCE");
                    Object data = XposedHelpers.callMethod(repository, "getDataOrEmpty");

                    List<OtpEntry> entries = collectOtpData((List<?>) data);
                    Context context = AndroidAppHelper.currentApplication();
                    if (!entries.isEmpty() && context != null) {
                        export(context, entries, "early-load");
                    }
                } catch (Throwable t) {
                    XposedBridge.log(TAG + ": early OTP load failed: " + t);
                }
            }
        }, "SsoOtpEarlyLoad");
        thread.setDaemon(true);
        thread.start();
    }

    // ------------------------------------------------------------------
    // Data collection
    // ------------------------------------------------------------------
    private static List<OtpEntry> collectOtpData(List<?> list) {
        List<OtpEntry> entries = new ArrayList<>();
        if (list == null) {
            return entries;
        }
        for (Object item : list) {
            if (item == null) {
                continue;
            }
            if (!OTP_DATA_CLASS.equals(item.getClass().getName())) {
                continue;
            }
            OtpEntry entry = OtpEntry.from(item);
            if (entry != null) {
                entries.add(entry);
            }
        }
        return entries;
    }

    private static final class OtpEntry {
        String name = "";
        String label = "";
        String issuer = "";
        String secret = "";
        String type = "totp";
        String algorithm = "SHA1";
        int digits = 6;
        long period = 30L;
        int counter = 0;

        static OtpEntry from(Object otpData) {
            try {
                OtpEntry e = new OtpEntry();
                e.name = asString(XposedHelpers.callMethod(otpData, "getName"));
                e.label = asString(XposedHelpers.callMethod(otpData, "getLabel"));
                e.issuer = asString(XposedHelpers.callMethod(otpData, "getIssuer"));
                e.secret = asString(XposedHelpers.callMethod(otpData, "getSecret"));
                e.type = asString(XposedHelpers.callMethod(otpData, "getType"));
                Object algorithm = XposedHelpers.callMethod(otpData, "getAlgorithm");
                if (algorithm != null) {
                    e.algorithm = algorithm.toString();
                }
                Object digits = XposedHelpers.callMethod(otpData, "getDigits");
                if (digits instanceof Number) {
                    e.digits = ((Number) digits).intValue();
                }
                Object period = XposedHelpers.callMethod(otpData, "getPeriod");
                if (period instanceof Number) {
                    e.period = ((Number) period).longValue();
                }
                Object counter = XposedHelpers.callMethod(otpData, "getCounter");
                if (counter instanceof Number) {
                    e.counter = ((Number) counter).intValue();
                }
                return e.normalize();
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": failed to read OtpData: " + t);
                return null;
            }
        }

        static List<OtpEntry> fromJson(String json) {
            List<OtpEntry> entries = new ArrayList<>();
            try {
                JSONArray array = new JSONArray(json);
                for (int i = 0; i < array.length(); i++) {
                    JSONObject obj = array.optJSONObject(i);
                    if (obj == null || !obj.has("secret")) {
                        continue;
                    }
                    OtpEntry e = new OtpEntry();
                    e.name = obj.optString("name", "");
                    e.label = obj.optString("label", "");
                    e.issuer = obj.optString("issuer", "");
                    e.secret = obj.optString("secret", "");
                    e.type = obj.optString("type", "totp");
                    e.algorithm = obj.optString("algorithm", "SHA1");
                    e.digits = obj.optInt("digits", 6);
                    e.period = obj.optLong("period", 30L);
                    e.counter = obj.optInt("counter", 0);
                    e = e.normalize();
                    if (e != null) {
                        entries.add(e);
                    }
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": failed to parse decrypted JSON: " + t);
            }
            return entries;
        }

        OtpEntry normalize() {
            secret = secret == null ? "" : secret.replaceAll("\\s+", "")
                    .replace("=", "").toUpperCase(Locale.US);
            if (secret.isEmpty()) {
                return null;
            }
            type = "hotp".equalsIgnoreCase(type) ? "hotp" : "totp";
            algorithm = algorithm == null ? "SHA1" : algorithm.toUpperCase(Locale.US);
            if (!"SHA1".equals(algorithm) && !"SHA256".equals(algorithm) && !"SHA512".equals(algorithm)) {
                algorithm = "SHA1";
            }
            if (digits <= 0) {
                digits = 6;
            }
            if (period <= 0) {
                period = 30L;
            }
            if (name == null) {
                name = "";
            }
            if (label == null) {
                label = "";
            }
            if (issuer == null) {
                issuer = "";
            }
            return this;
        }

        String account() {
            if (!label.isEmpty()) {
                return label;
            }
            if (!name.isEmpty()) {
                return name;
            }
            return "account";
        }

        String otpauthUri() {
            String path;
            if (issuer.isEmpty()) {
                path = Uri.encode(account());
            } else {
                path = Uri.encode(issuer) + ":" + Uri.encode(account());
            }
            StringBuilder sb = new StringBuilder();
            sb.append("otpauth://").append(type).append('/').append(path);
            sb.append("?secret=").append(secret);
            if (!issuer.isEmpty()) {
                sb.append("&issuer=").append(Uri.encode(issuer));
            }
            sb.append("&algorithm=").append(algorithm);
            sb.append("&digits=").append(digits);
            if ("hotp".equals(type)) {
                sb.append("&counter=").append(counter);
            } else {
                sb.append("&period=").append(period);
            }
            return sb.toString();
        }

        JSONObject toJson() throws Exception {
            JSONObject obj = new JSONObject();
            obj.put("name", name);
            obj.put("label", label);
            obj.put("issuer", issuer);
            obj.put("secret", secret);
            obj.put("type", type);
            obj.put("algorithm", algorithm);
            obj.put("digits", digits);
            obj.put("period", period);
            obj.put("counter", counter);
            obj.put("otpauth", otpauthUri());
            return obj;
        }

        JSONObject toAegisEntry() throws Exception {
            JSONObject obj = new JSONObject();
            obj.put("type", type);
            obj.put("uuid", UUID.randomUUID().toString());
            obj.put("name", account());
            obj.put("issuer", issuer);
            String note = (!name.isEmpty() && !name.equals(account())) ? name : "";
            obj.put("note", note);
            obj.put("favorite", false);
            obj.put("icon", JSONObject.NULL);

            JSONObject info = new JSONObject();
            info.put("secret", secret);
            info.put("algo", algorithm);
            info.put("digits", digits);
            if ("hotp".equals(type)) {
                info.put("counter", counter);
            } else {
                info.put("period", period);
            }
            obj.put("info", info);
            obj.put("groups", new JSONArray());
            return obj;
        }
    }

    // ------------------------------------------------------------------
    // Export
    // ------------------------------------------------------------------
    private static void export(final Context context, final List<OtpEntry> entries, final String source) {
        if (!sExported.compareAndSet(false, true)) {
            return;
        }
        XposedBridge.log(TAG + ": exporting " + entries.size() + " OTP entries via " + source);

        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                boolean ok = doExport(context, entries, source);
                if (!ok) {
                    sExported.set(false);
                }
            }
        }, "SsoOtpExport");
        thread.setDaemon(true);
        thread.start();
    }

    private static boolean doExport(Context context, List<OtpEntry> entries, String source) {
        int written = 0;
        File exportDir = null;
        try {
            String json = buildMainJson(entries, source);
            String aegis = buildAegisJson(entries);
            String uris = buildUriList(entries);

            File base = context.getExternalFilesDir(null);
            if (base == null) {
                base = context.getFilesDir();
            }
            exportDir = new File(base, EXPORT_DIR_NAME);
            if (!exportDir.exists() && !exportDir.mkdirs()) {
                XposedBridge.log(TAG + ": cannot create export dir " + exportDir);
            }

            writeFile(new File(exportDir, "otp_export.json"), json);
            writeFile(new File(exportDir, "otp_export_aegis.json"), aegis);
            writeFile(new File(exportDir, "otpauth_uris.txt"), uris);
            written = entries.size();

            // Also publish to the public Download folder on Android 10+.
            publishToDownloads(context, "otp_export.json", "application/json", json);
            publishToDownloads(context, "otp_export_aegis.json", "application/json", aegis);
            publishToDownloads(context, "otpauth_uris.txt", "text/plain", uris);

            final String dirPath = exportDir.getAbsolutePath();
            XposedBridge.log(TAG + ": exported " + written + " entries to " + dirPath
                    + " and Download/" + DOWNLOAD_SUBDIR);
            final int count = written;
            new Handler(Looper.getMainLooper()).post(new Runnable() {
                @Override
                public void run() {
                    try {
                        Toast.makeText(context,
                                "Secure SignIn: 已导出 " + count + " 个 OTP\n" + dirPath
                                        + "\n同时复制到 Download/" + DOWNLOAD_SUBDIR,
                                Toast.LENGTH_LONG).show();
                    } catch (Throwable ignored) {
                    }
                }
            });
            return true;
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": export failed: " + t);
            return false;
        }
    }

    private static String buildMainJson(List<OtpEntry> entries, String source) throws Exception {
        JSONObject root = new JSONObject();
        root.put("generated_at", isoNow());
        root.put("source", "Synology Secure SignIn / " + source);
        root.put("count", entries.size());
        JSONArray array = new JSONArray();
        for (OtpEntry entry : entries) {
            array.put(entry.toJson());
        }
        root.put("entries", array);
        return root.toString(2);
    }

    private static String buildAegisJson(List<OtpEntry> entries) throws Exception {
        JSONObject root = new JSONObject();
        root.put("version", 1);

        JSONObject header = new JSONObject();
        header.put("slots", JSONObject.NULL);
        header.put("params", JSONObject.NULL);
        root.put("header", header);

        JSONObject db = new JSONObject();
        db.put("version", 3);
        JSONArray array = new JSONArray();
        for (OtpEntry entry : entries) {
            array.put(entry.toAegisEntry());
        }
        db.put("entries", array);
        db.put("groups", new JSONArray());
        db.put("icons_optimized", false);
        root.put("db", db);
        return root.toString(2);
    }

    private static String buildUriList(List<OtpEntry> entries) {
        StringBuilder sb = new StringBuilder();
        for (OtpEntry entry : entries) {
            sb.append(entry.otpauthUri()).append('\n');
        }
        return sb.toString();
    }

    private static String isoNow() {
        SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(new Date());
    }

    private static void writeFile(File file, String content) throws Exception {
        FileOutputStream out = new FileOutputStream(file, false);
        try {
            out.write(content.getBytes("UTF-8"));
            out.flush();
            try {
                out.getFD().sync();
            } catch (Throwable ignored) {
            }
        } finally {
            try {
                out.close();
            } catch (Throwable ignored) {
            }
        }
    }

    private static void publishToDownloads(Context context, String displayName,
                                           String mimeType, String content) {
        if (Build.VERSION.SDK_INT < 29) {
            return;
        }
        ContentResolver resolver = context.getContentResolver();
        Uri uri = null;
        try {
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.DISPLAY_NAME, displayName);
            values.put(MediaStore.MediaColumns.MIME_TYPE, mimeType);
            values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                    Environment.DIRECTORY_DOWNLOADS + "/" + DOWNLOAD_SUBDIR);
            uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) {
                XposedBridge.log(TAG + ": MediaStore insert returned null for " + displayName);
                return;
            }
            OutputStream out = resolver.openOutputStream(uri);
            if (out != null) {
                try {
                    out.write(content.getBytes("UTF-8"));
                    out.flush();
                } finally {
                    try {
                        out.close();
                    } catch (Throwable ignored) {
                    }
                }
            }
        } catch (Throwable t) {
            XposedBridge.log(TAG + ": MediaStore publish failed for " + displayName + ": " + t);
            if (uri != null) {
                try {
                    resolver.delete(uri, null, null);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static String asString(Object value) {
        return value == null ? "" : value.toString();
    }
}
