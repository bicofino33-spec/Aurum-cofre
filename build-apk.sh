#!/usr/bin/env bash
# Compila o APK sem Gradle, só com as ferramentas do Android SDK.
# Uso: ANDROID_HOME=... JAVA_HOME=... ./build-apk.sh [saida.apk]
# Assina se android/keystore.properties existir; senão gera APK sem assinatura.
set -euo pipefail
cd "$(dirname "$0")"
BT="${ANDROID_HOME:?defina ANDROID_HOME}/build-tools/35.0.0"
AJ="$ANDROID_HOME/platforms/android-35/android.jar"
export PATH="${JAVA_HOME:?defina JAVA_HOME}/bin:$PATH"
OUT="${1:-aurum-cofre.apk}"
rm -rf build-manual && mkdir -p build-manual/classes build-manual/dex
sed 's|<manifest xmlns:android="http://schemas.android.com/apk/res/android">|<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="br.cofre.hibrido" android:versionCode="13" android:versionName="1.3"><uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>|' \
  android/app/src/main/AndroidManifest.xml > build-manual/AndroidManifest.xml
"$BT/aapt2" compile --dir android/app/src/main/res -o build-manual/res.zip
"$BT/aapt2" link -o build-manual/unsigned.apk -I "$AJ" \
  --manifest build-manual/AndroidManifest.xml \
  -A android/app/src/main/assets build-manual/res.zip
javac -encoding UTF-8 -cp "$AJ" -d build-manual/classes \
  android/app/src/main/java/br/cofre/hibrido/MainActivity.java android/app/src/main/java/br/cofre/hibrido/ShareProvider.java
"$BT/d8" --lib "$AJ" --min-api 26 --output build-manual/dex \
  $(find build-manual/classes -name '*.class')
(cd build-manual/dex && zip -q ../unsigned.apk classes.dex)
"$BT/zipalign" -f -p 4 build-manual/unsigned.apk build-manual/aligned.apk
if [ -f android/keystore.properties ]; then
  # shellcheck disable=SC1091
  set -a; . android/keystore.properties; set +a
  "$BT/apksigner" sign --ks "$storeFile" --ks-pass "pass:$storePassword" \
    --ks-key-alias "$keyAlias" --key-pass "pass:$keyPassword" \
    --out "$OUT" build-manual/aligned.apk
  "$BT/apksigner" verify --verbose "$OUT"
else
  cp build-manual/aligned.apk "$OUT"
  echo "AVISO: APK sem assinatura (crie android/keystore.properties para assinar)."
fi
sha256sum "$OUT"
