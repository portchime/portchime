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

## Pairing

1. Call `pair(code, label, address)` with the ten digits, the local name for the Mac, and the address (IP and port) shown by `portchime pair invite phone --qr`. The phone uses the address because it does not search for the Mac. The QR code supplies the same two values separated by a slash (e.g. `0745380261/192.168.1.10:52811`).
2. Implement `PeerStore.countAttempt()` so that the limit of three codes in 15 minutes survives a restart. The native client calls `PairStore.attempt()` just before sending the claim, so a failed check digit or address lookup does not count. Return zero from `countAttempt()` only after saving the time of the attempt, or return the number of minutes until another code is allowed. If a saved time is in the future, replace it with the current time and save the correction even when refusing an attempt. Otherwise, setting the clock back could extend the wait on every retry. The app replaces an empty or malformed record with three attempts at the current time, so that damage to the file neither lifts the limit nor prevents pairing indefinitely. A read or write error stops the attempt.
3. Show `Comparison.words` in order and wait for a separate decision on each screen. While the user is comparing the words, await `Comparison.interrupted` so that a cancellation or expiry on the Mac closes the comparison on the phone. Each call to `pair` has its own result, because an earlier attempt can finish while the user starts another one.
4. Call `confirm(true)` only if the user confirms all three words in order, or `confirm(false)` to cancel. Keep the words on screen until the call returns. Note that the Mac saves first, so a lost connection after approval can leave only the Mac with a saved pairing. If either device reports a missing confirmation, check the other screen and pair again with the same names if needed.

## Forwarding

- Use the session address (IP and port) or an explicit HTTPS relay URL for service lists and forwards. The pairing address lasts only for the attempt.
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

## Tests

The [app's unit tests](../../android/README.md#tests) check the Kotlin callbacks that count attempts, check names and keys, and save the Mac. From the repository root, run the following to check the Rust mapping of pairing results to Kotlin failures. The mapping runs with the portable client so that the test needs neither an emulator nor the Android runtime.

```sh
cargo test -p portchime-android --features client --test endings
```

### Emulator Checks

Run [smoke/run.sh](smoke/run.sh) with an arm64 emulator running on `emulator-5554`, Android SDK Platform 35, Build Tools 35.0.0, and a JDK. The script builds Portchime with the `client` feature so that the test exercises the Rust transport and forwarding code without the desktop host. It installs a disposable test app, verifies the context from a second thread, and forwards a request and response over loopback. It repeats the check after a second initialization and removes the test app on exit. The probe builds as a separate library so that running the check leaves the app library unchanged.

Include [androidTest](androidTest/) in the app's instrumentation test sources to exercise cancellation through Kotlin and the Java Native Interface (JNI). Run `com.portchime.client.NativeCancellationTest` in a separate instrumentation process because the test substitutes a disposable identity and peer store. The test waits for a packet on a silent loopback socket before cancelling each call so that a cancellation before the dial starts cannot pass the check.
