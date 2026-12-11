#!/usr/bin/env bash
# Build the LSPosed module APK without Gradle.
# Requires: JDK, Android build-tools, an android.jar, and the Xposed API jar.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD_TOOLS="${BUILD_TOOLS:-/home/tools/android/bt36/android-16}"
ANDROID_JAR="${ANDROID_JAR:-/home/tools/android/android-34/android.jar}"
XPOSED_JAR="${XPOSED_JAR:-/home/tools/android/api-82.jar}"
OUT="$ROOT/build"
APK_NAME="SecureSignIn-OTP-Export.apk"

for tool in aapt2 d8 zipalign apksigner; do
    if [ ! -x "$BUILD_TOOLS/$tool" ]; then
        echo "Missing build tool: $BUILD_TOOLS/$tool" >&2
        exit 1
    fi
done
[ -f "$ANDROID_JAR" ] || { echo "Missing $ANDROID_JAR" >&2; exit 1; }
[ -f "$XPOSED_JAR" ] || { echo "Missing $XPOSED_JAR" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/compiled" "$OUT/classes" "$OUT/dex"

echo "==> aapt2 compile"
"$BUILD_TOOLS/aapt2" compile --dir "$ROOT/res" -o "$OUT/compiled/res.zip"

echo "==> aapt2 link"
"$BUILD_TOOLS/aapt2" link \
    -o "$OUT/base.apk" \
    -I "$ANDROID_JAR" \
    --manifest "$ROOT/AndroidManifest.xml" \
    -A "$ROOT/assets" \
    --min-sdk-version 21 \
    --target-sdk-version 34 \
    "$OUT/compiled/res.zip"

echo "==> javac"
find "$ROOT/src" -name '*.java' > "$OUT/sources.txt"
javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options \
    -bootclasspath "$ANDROID_JAR" \
    -classpath "$XPOSED_JAR" \
    -d "$OUT/classes" \
    @"$OUT/sources.txt"

echo "==> d8"
find "$OUT/classes" -name '*.class' > "$OUT/classes.txt"
"$BUILD_TOOLS/d8" --release --min-api 21 \
    --lib "$ANDROID_JAR" \
    --lib "$XPOSED_JAR" \
    --output "$OUT/dex" \
    $(cat "$OUT/classes.txt")

echo "==> package"
cp "$OUT/base.apk" "$OUT/unsigned.apk"
( cd "$OUT/dex" && zip -q "$OUT/unsigned.apk" classes.dex )
"$BUILD_TOOLS/zipalign" -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

KS="$ROOT/keystore.jks"
if [ ! -f "$KS" ]; then
    echo "==> generate signing key"
    keytool -genkeypair -keystore "$KS" -alias otpexport \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass otpexport -keypass otpexport \
        -dname "CN=SecureSignIn OTP Export, O=Local, C=CN" >/dev/null 2>&1
fi

echo "==> sign"
"$BUILD_TOOLS/apksigner" sign \
    --ks "$KS" \
    --ks-key-alias otpexport \
    --ks-pass pass:otpexport \
    --key-pass pass:otpexport \
    --out "$ROOT/$APK_NAME" \
    "$OUT/aligned.apk"

echo
echo "Built: $ROOT/$APK_NAME"
"$BUILD_TOOLS/apksigner" verify --print-certs "$ROOT/$APK_NAME" | head -3
