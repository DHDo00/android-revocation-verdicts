#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
SDK=${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}
BT="$SDK/build-tools/35.0.1"
API="$SDK/platforms/android-35/android.jar"
d="${1:?Specify a new build directory outside the repository}"
[[ "$d" == /* ]] || { echo "Use an absolute output path" >&2; exit 2; }
: "${LAB_KEYSTORE_PASS:?Set LAB_KEYSTORE_PASS for the local test key}"
mkdir -- "$d"
keytool -genkeypair -alias lab -dname CN=URI-lab -storepass:env LAB_KEYSTORE_PASS -keypass:env LAB_KEYSTORE_PASS -keyalg RSA -keysize 2048 -validity 30 -keystore "$d/lab.p12"
for a in owner client; do
    mkdir "$d/$a"
    cp "src/$a.xml" "$d/$a/AndroidManifest.xml"
    if [[ "$a" == owner ]]; then files=(src/Files.java src/Control.java); else files=(src/Run.java src/Marker.java); fi
    javac -encoding utf8 -source 8 -target 8 -classpath "$API" -d "$d/$a" "${files[@]}"
    "$BT/d8" --lib "$API" --min-api 30 --output "$d/$a" "$d/$a"/org/sec27/duet/"$a"/*.class
    "$BT/aapt2" link -I "$API" --manifest "$d/$a/AndroidManifest.xml" -o "$d/$a/raw.apk"
    zip -qj "$d/$a/raw.apk" "$d/$a/classes.dex"
    "$BT/zipalign" 4 "$d/$a/raw.apk" "$d/$a/align.apk"
    "$BT/apksigner" sign --ks "$d/lab.p12" --ks-pass env:LAB_KEYSTORE_PASS --out "$d/$a.apk" "$d/$a/align.apk"
    "$BT/apksigner" verify "$d/$a.apk"
done
