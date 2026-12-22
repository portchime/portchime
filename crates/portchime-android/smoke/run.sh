#!/usr/bin/env bash
# Run from any directory with the Android SDK, a JDK, and an arm64 emulator.
set -euo pipefail
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:-$HOME/Library/Android/sdk}
export JAVA_HOME=${JAVA_HOME:-/Applications/Android Studio.app/Contents/jbr/Contents/Home}
tools="$sdk/build-tools/35.0.0"
platform="$sdk/platforms/android-35/android.jar"
adb=("$sdk/platform-tools/adb" -s emulator-5554)
[[ $("${adb[@]}" shell getprop ro.kernel.qemu) == 1 ]]
[[ $("${adb[@]}" shell getprop ro.product.cpu.abi) == arm64-v8a ]]

bin="$sdk/ndk/27.1.12297006/toolchains/llvm/prebuilt/darwin-x86_64/bin"
export CC_aarch64_linux_android="$bin/aarch64-linux-android29-clang"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
rustup run 1.100.1 cargo build --locked --release --target aarch64-linux-android \
    -p portchime-android --features smoke --example probe

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/classes" "$work/lib/arm64-v8a"
cp "${CARGO_TARGET_DIR:-../../../target}/aarch64-linux-android/release/examples/libprobe.so" "$work/lib/arm64-v8a/libportchime_android.so"
"$JAVA_HOME/bin/javac" --release 11 -cp "$platform" -d "$work/classes" \
    ../java/com/portchime/client/NativeBridge.java Probe.java
"$tools/d8" --lib "$platform" --min-api 29 --output "$work" "$work"/classes/com/portchime/*/*.class
"$tools/aapt2" link -I "$platform" --manifest AndroidManifest.xml -o "$work/probe.apk"
(cd "$work" && zip -q probe.apk classes.dex lib/arm64-v8a/*.so)
"$tools/zipalign" 4 "$work/probe.apk" "$work/aligned.apk"

# Sign only the disposable probe, using a key that exists for this run.
"$JAVA_HOME/bin/keytool" -genkeypair -keystore "$work/probe.p12" -storepass disposable \
    -alias probe -keyalg RSA -validity 1 -dname CN=Probe
"$tools/apksigner" sign --ks "$work/probe.p12" --ks-pass pass:disposable "$work/aligned.apk"
"${adb[@]}" install "$work/aligned.apk"
trap '"${adb[@]}" uninstall com.portchime.smoke; rm -rf "$work"' EXIT
"${adb[@]}" shell am instrument -w com.portchime.smoke/.Probe | tee "$work/result"
grep -qx 'INSTRUMENTATION_CODE: -1' "$work/result"
