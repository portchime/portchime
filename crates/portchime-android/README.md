# Android Network Context

`portchime-android` supplies the Android application context that Portchime's network interface and DNS libraries need to read the active network settings.

## Application Startup

1. Build the native library with the `android` feature to expose the startup method to the app. The default workspace build leaves the Android dependencies disabled. For an arm64 build on macOS, run the following from the repository root with the Android Native Development Kit (NDK) installed.

   ```sh
   rustup target add aarch64-linux-android --toolchain 1.100.1
   bin="${ANDROID_HOME:-$HOME/Library/Android/sdk}/ndk/27.1.12297006/toolchains/llvm/prebuilt/darwin-x86_64/bin"
   export CC_aarch64_linux_android="$bin/aarch64-linux-android29-clang"
   export AR_aarch64_linux_android="$bin/llvm-ar"
   export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
   rustup run 1.100.1 cargo build --locked --release --target aarch64-linux-android \
       -p portchime-android --features android
   ```

2. Include [java](java/) as an app source directory and package `target/aarch64-linux-android/release/libportchime_android.so` under `lib/arm64-v8a/` so that Android can load the library. Declare `INTERNET` for sockets and `ACCESS_NETWORK_STATE` for the active network settings.
3. Call `com.portchime.client.NativeBridge.initialize(applicationContext)` in `Application.onCreate()` before starting any network workers. The library retains the application for the life of the process because workers can outlive an activity. Note that `netdev` remembers a missing context, so initializing it after the first network operation can leave the process without interface information.

## Emulator Check

Run [smoke/run.sh](smoke/run.sh) with an arm64 emulator running on `emulator-5554`, Android SDK Platform 35, Build Tools 35.0.0, and a JDK. The script builds Portchime with the `network` feature so that the test exercises the Rust transport and forwarding code without the desktop host. It installs a disposable test app, verifies the context from a second thread, and forwards a request and response over loopback. It repeats the check after a second initialization and removes the test app on exit. The probe builds as a separate library so that running the check leaves the app library unchanged.
