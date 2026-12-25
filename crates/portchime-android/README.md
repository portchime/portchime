# Android Client

`portchime-android` implements the Kotlin `Portchime` interface using the Rust client for pairing, service discovery, and TCP forwarding.

## Application Startup

1. Build the native library with the `android` feature to include the portable Rust client without the desktop host. The default workspace build leaves the Android dependencies disabled. For an arm64 build on macOS, run the following from the repository root with the Android Native Development Kit (NDK) installed.

   ```sh
   rustup target add aarch64-linux-android
   bin="${ANDROID_HOME:-$HOME/Library/Android/sdk}/ndk/27.1.12297006/toolchains/llvm/prebuilt/darwin-x86_64/bin"
   export CC_aarch64_linux_android="$bin/aarch64-linux-android29-clang"
   export AR_aarch64_linux_android="$bin/llvm-ar"
   export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
   cargo build --locked --release --target aarch64-linux-android \
       -p portchime-android --features android
   ```

2. Include [java](java/) as an app source directory and package `target/aarch64-linux-android/release/libportchime_android.so` under `lib/arm64-v8a/` so that Android can load the library. Declare `INTERNET` for sockets and `ACCESS_NETWORK_STATE` for the active network settings.
3. Call `com.portchime.client.NativePortchime.initialize(applicationContext)` in `Application.onCreate()` before starting any network workers. This initializes the native library and registers a default network callback so that iroh can check its path when Android switches networks. The library retains the application for the life of the process because workers can outlive an activity. Note that `netdev` remembers a missing context, so initializing it after the first network operation can leave the process without interface information.
4. Return the `NativePortchime` singleton from the app's client factory so that the screens and foreground service share one identity and one active session. Call `start` with the 32-byte identity and a synchronous `PeerStore`. The app can clear its copy of the identity when the call returns. Note that `PeerStore.save` must commit before returning because the phone immediately reports the result to the Mac.

## Forwarding

- Pass the ten digits and the address shown below them (IP and port) for pairing, because the phone does not search for the Mac. Use the session address (IP and port) or an explicit HTTPS relay URL for service lists and forwards.
- Implement `attempt(): Boolean` on the object that the app passes to `nativePair`, so that the app can limit how many codes are entered. The native client calls it right before it uses up a code, and refuses to pair if the method is missing or returns `false`.
- A service refresh on the same route shares the open session because a relay sends traffic only to the newest endpoint for a device key. Stop the forward before switching hosts or routes.
- Wait for `stop()` to return before starting another forward so that the listener and its workers have finished. Note that cancelling a pairing after approval has reached the Mac cannot undo a save on the Mac.

## x86-64 Build

The x86-64 emulator requires a separate build because the arm64 library contains instructions for a different processor. After setting `bin` as above, run the following from the repository root and package the resulting library under `lib/x86_64/`.

```sh
rustup target add x86_64-linux-android
export CC_x86_64_linux_android="$bin/x86_64-linux-android29-clang"
export AR_x86_64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$CC_x86_64_linux_android"
cargo build --locked --release --target x86_64-linux-android \
    -p portchime-android --features android
```

## Emulator Checks

Run [smoke/run.sh](smoke/run.sh) with an arm64 emulator running on `emulator-5554`, Android SDK Platform 35, Build Tools 35.0.0, and a JDK. The script builds Portchime with the `client` feature so that the test exercises the Rust transport and forwarding code without the desktop host. It installs a disposable test app, verifies the context from a second thread, and forwards a request and response over loopback. It repeats the check after a second initialization and removes the test app on exit. The probe builds as a separate library so that running the check leaves the app library unchanged.

Include [androidTest](androidTest/) in the app's instrumentation test sources to exercise cancellation through Kotlin and the Java Native Interface (JNI). Run `com.portchime.client.NativeCancellationTest` in a separate instrumentation process because the test substitutes a disposable identity and peer store. The test waits for a packet on a silent loopback socket before cancelling each call so that a cancellation before the dial starts cannot pass the check.
