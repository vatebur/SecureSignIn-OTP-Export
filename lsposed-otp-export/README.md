# SecureSignIn OTP 导出（LSPosed 模块）

从 Synology Secure SignIn（`com.synology.securesignin`）中导出 OTP（TOTP / HOTP）密钥，生成可直接导入其他 OTP 应用的文件。

- 目标应用版本（已分析）：`1.3.1`（versionCode 178）
- 模块包名：`io.github.otpexport.securesignin`
- 构建产物：`SecureSignIn-OTP-Export.apk`
- **已验证环境**：OnePlus（ColorOS 17）+ Magisk 30.7 + LSPosed v2.2.1 (7912)，实测导出可用

> ⚠️ 导出文件包含 OTP 密钥**明文**。导入到其他应用后请立即删除导出文件。

---

## 为什么需要 LSPosed，而不是纯 Magisk 模块？

Secure SignIn 把 OTP 列表以 JSON 形式保存在 DataStore 中，但保存前会使用
`com.synology.sylib.security.KsHelper` 加密：

- 密钥别名：`SYNOKEYSTORE`
- 密钥由 **Android Keystore** 生成并绑定到应用 UID
- 密文保存在
  `/data/data/com.synology.securesignin/files/datastore/encryptedOtpRepository.preferences_pb`

即使 Magisk 的 root 进程能读到密文文件，也无法直接取得/使用应用 UID 的 Keystore 密钥完成解密
（Keystore 按 UID 授权，SELinux 域不匹配时会被拒绝）。因此本模块在**应用进程内部**运行，
在数据已经解密后读取：

1. 主 Hook：`com.synology.securesignin.BaseRepository.loadData(Context)`
   —— 返回值是解密并反序列化后的 `List<OtpData>`。
2. 兜底 Hook：`com.synology.sylib.security.KsHelper.decryptAsStringOrThrow(...)`
   —— 直接拿到解密后的 JSON 字符串，防止未来版本内联/重命名 `loadData`。
3. 应用启动约 3 秒后，后台线程主动读取 `OtpRepository.INSTANCE`，
   触发仓库加载，保证即使用户没有打开 OTP 页也能导出。

## 安装

1. 手机需已安装 **LSPosed**（Magisk / KernelSU / APatch 均可）。
2. 安装 APK：

   ```bash
   adb install -r SecureSignIn-OTP-Export.apk
   ```

3. 在 LSPosed 管理器中启用 **SecureSignIn OTP 导出**。
4. 作用域勾选 **Secure SignIn**（`com.synology.securesignin`）。
5. 强制停止 Secure SignIn，然后重新打开。
6. 导出成功后 Secure SignIn 内会弹出 Toast；模块桌面图标中有使用说明。

## 导出文件位置

- 公共下载目录（Android 10+，推荐）：

  ```
  /sdcard/Download/SecureSignIn_OTP/
  ```

- 应用外部私有目录（所有版本，可 `adb pull`）：

  ```
  /sdcard/Android/data/com.synology.securesignin/files/otp_export/
  ```

每次导出生成 3 个文件：

| 文件 | 内容 |
| --- | --- |
| `otp_export.json` | 完整明文 JSON，含 `name/label/issuer/secret/type/algorithm/digits/period/counter/otpauth` |
| `otp_export_aegis.json` | Aegis Authenticator 明文备份格式（`version:1`, `db.version:3`） |
| `otpauth_uris.txt` | 每行一个 `otpauth://` URI，可粘贴/逐个导入支持 URI 的应用 |

取出文件示例：

```bash
adb pull /sdcard/Download/SecureSignIn_OTP/ ./SecureSignIn_OTP
```

## 导入到其他应用

- **Aegis Authenticator**：设置 → 导入与导出 → 从文件导入 → 选择 `otp_export_aegis.json`。
- **支持 otpauth:// 的应用**：使用 `otpauth_uris.txt` 中的 URI 逐个添加，或自行转成二维码。
- **其他应用**：按需使用 `otp_export.json` 中的字段（`secret` 为 Base32）。

> 不同应用对未填充（无 `=`）Base32 的支持略有差异；本模块输出的 secret 已统一为
> 大写、去除空白和 `=` 填充。主流应用（Aegis、2FAS、Bitwarden、KeePassXC 等）均接受。

## 构建

无需 Gradle，`build.sh` 使用 `aapt2 + javac + d8 + zipalign + apksigner`。

依赖：

- JDK（已验证 JDK 24）
- Android build-tools（已验证 36.1，其中 `d8` 需为 9.x；旧版 8.2 无法解析新版 javac 输出）
- `android.jar`（API 34）
- Xposed API 82（`api-82.jar`）

默认路径可通过环境变量覆盖：

```bash
BUILD_TOOLS=/path/to/build-tools \
ANDROID_JAR=/path/to/android.jar \
XPOSED_JAR=/path/to/api-82.jar \
./build.sh
```

首次构建会生成 `keystore.jks`（密码 `otpexport`，别名 `otpexport`）用于签名。
该文件已加入 `.gitignore`，请自行保管；丢失后重新构建的 APK 签名不同，升级需先卸载旧模块。

## 输出格式示例

`otpauth_uris.txt`：

```
otpauth://totp/Example:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30
```

`otp_export_aegis.json`（节选）：

```json
{
  "version": 1,
  "header": { "slots": null, "params": null },
  "db": {
    "version": 3,
    "entries": [
      {
        "type": "totp",
        "uuid": "…",
        "name": "user@example.com",
        "issuer": "Example",
        "note": "",
        "favorite": false,
        "icon": null,
        "info": { "secret": "JBSWY3DPEHPK3PXP", "algo": "SHA1", "digits": 6, "period": 30 }
      }
    ]
  }
}
```

## 排错

- **LSPosed 日志**中过滤 `SsoOtpExport`：
  - `hooked BaseRepository.loadData`
  - `exporting N OTP entries via ...`
  - `exported N entries to ...`
- 若只看到 `failed to hook ...`，说明应用版本结构变化，需要按新版本重新定位类/方法。
- 导出文件为空/未生成：确认作用域已勾选、应用已重启、设备已解锁（Keystore 可用），
  并检查 LSPosed 日志中的异常。
- 模块只在应用进程内导出；卸载/停用模块后不会留下后台服务。

## 目录结构

```
lsposed-otp-export/
├── AndroidManifest.xml
├── assets/xposed_init
├── res/values/strings.xml
├── src/io/github/otpexport/securesignin/
│   ├── OtpExportHook.java   # 主逻辑：Hook、解析、导出
│   └── MainActivity.java    # 桌面说明页
├── build.sh
└── SecureSignIn-OTP-Export.apk
```
