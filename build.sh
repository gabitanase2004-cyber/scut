#!/bin/sh
# Necesită Go 1.24+. Pentru APK: apt install aapt zipalign apksigner dalvik-exchange libandroid-23-java default-jdk-headless
set -eu
cd "$(dirname "$0")"
gzip -9nkf rules/rules.json
go vet . && go test .
rm -rf out && mkdir -p out/windows out/router out/apk/gen out/apk/cls out/apk/lib/arm64-v8a
export CGO_ENABLED=0
# al treilea argument: numele sub care varianta este publicată pe GitHub
b() { go build -trimpath -ldflags "-s -w -X main.asset=${3:-$(basename "$1")} $2" -o "$1" .; }
GOOS=windows GOARCH=amd64 b out/windows/Scut.exe "-H windowsgui"
GOOS=windows GOARCH=amd64 b out/windows/scut-cli.exe ""
GOOS=linux GOARCH=arm64 b out/router/scut-arm64 ""
GOOS=linux GOARCH=arm GOARM=7 b out/router/scut-armv7 ""
GOOS=linux GOARCH=mipsle GOMIPS=softfloat b out/router/scut-mipsle ""
GOOS=linux GOARCH=mips GOMIPS=softfloat b out/router/scut-mips ""
GOOS=linux GOARCH=amd64 b out/router/scut-amd64 ""
GOOS=android GOARCH=arm64 b out/apk/lib/arm64-v8a/libscut.so "" Scut-Android.apk
SDK=${ANDROID_JAR:-/usr/lib/android-sdk/platforms/android-23/android.jar}
aapt package -f -M android/AndroidManifest.xml -S android/res -I "$SDK" -J out/apk/gen -F out/apk/u.apk
javac -nowarn -source 8 -target 8 -bootclasspath "$SDK" -encoding UTF-8 -d out/apk/cls $(find android/src out/apk/gen -name '*.java')
dalvik-exchange --dex --min-sdk-version=24 --output=out/apk/classes.dex out/apk/cls
(cd out/apk && aapt add u.apk classes.dex lib/arm64-v8a/libscut.so >/dev/null)
zipalign -f 4 out/apk/u.apk out/apk/a.apk
[ -f chei/android.jks ] || keytool -genkeypair -keystore chei/android.jks -storepass scutscut -alias scut -keyalg RSA -keysize 3072 -validity 10000 -dname CN=Scut
apksigner sign --ks chei/android.jks --ks-pass pass:scutscut --out out/Scut-Android.apk out/apk/a.apk
rm -rf out/apk out/*.idsig
cp README.md out/windows/CITESTE.md
cp README.md out/router/CITESTE.md
cp scut.init out/router/
[ -f chei/actualizare.key ] || { echo "Fără chei/actualizare.key: nu pregătesc fișierele pentru GitHub"; exit 0; }
V=$(sed -n 's/^const version = "\(.*\)"/\1/p' main.go)
mkdir -p out/lansare
cp out/windows/*.exe out/router/scut-* out/Scut-Android.apk out/lansare/
go run ./tools/semneaza chei/actualizare.key "$V" out/versiune.json out/lansare/*
mv out/versiune.json out/versiune.json.sig out/lansare/
(cd out/windows && zip -q9 ../lansare/Scut-Windows.zip *)
(cd out/router && zip -q9 ../lansare/Scut-Router.zip *)
echo "Versiunea $V este în out/lansare"
