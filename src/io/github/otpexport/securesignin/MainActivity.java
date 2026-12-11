package io.github.otpexport.securesignin;

import android.app.Activity;
import android.os.Bundle;
import android.text.method.ScrollingMovementMethod;
import android.view.ViewGroup;
import android.widget.ScrollView;
import android.widget.TextView;

public final class MainActivity extends Activity {

    private static final String INFO =
            "SecureSignIn OTP 导出模块\n\n"
                    + "用法:\n"
                    + "1. 在 LSPosed 中启用本模块，作用域勾选 “Secure SignIn” (com.synology.securesignin)。\n"
                    + "2. 强制停止 Secure SignIn，然后重新打开它。\n"
                    + "3. 模块会在应用进程内自动读取解密后的 OTP 列表并导出。\n\n"
                    + "导出文件位置:\n"
                    + "• /sdcard/Download/SecureSignIn_OTP/  (Android 10+ 可见)\n"
                    + "• /sdcard/Android/data/com.synology.securesignin/files/otp_export/\n"
                    + "  (可用 adb pull 或文件管理器获取)\n\n"
                    + "文件说明:\n"
                    + "• otp_export.json — 完整明文 JSON（含 secret）\n"
                    + "• otp_export_aegis.json — Aegis Authenticator 明文备份格式\n"
                    + "• otpauth_uris.txt — 每行一个 otpauth:// URI，可粘贴到支持的 OTP 应用\n\n"
                    + "导出成功后 Secure SignIn 内会弹出 Toast 提示。\n\n"
                    + "注意: 导出文件包含 OTP 密钥明文，导入到其他应用后请立即删除。";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        ScrollView scrollView = new ScrollView(this);
        TextView textView = new TextView(this);
        int padding = (int) (20 * getResources().getDisplayMetrics().density);
        textView.setPadding(padding, padding, padding, padding);
        textView.setText(INFO);
        textView.setTextIsSelectable(true);
        textView.setTextSize(15f);
        textView.setMovementMethod(new ScrollingMovementMethod());
        scrollView.addView(textView, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        setContentView(scrollView);
    }
}
