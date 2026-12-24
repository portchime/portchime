# Portchime for Android

The Android app pairs a phone with a Mac by QR code and makes the Mac's services available to other apps on the phone, whether both are on the same network or far apart.

**The app is an early alpha, and its security has not been independently reviewed.** There is no published download, so the app must be built from source. The [known limits](../README.md#known-limits) of Portchime also apply to the app.

## Requirements

- A phone with an arm64 processor and Android 10 or later
- A Mac that runs the Portchime host (see [Connecting Two Macs](../README.md#connecting-two-macs))
- JDK 17 or 21 (Gradle 8.14 does not support Java 25), [rustup](https://rustup.rs/), Android SDK Platform 35, and NDK 27.1.12297006 on the computer that builds the app, because Gradle also builds the [Rust library](../crates/portchime-android/README.md)

## Build and Install

1. From the repository root, add the Rust target for Android. This is only needed once.

   ```sh
   rustup target add aarch64-linux-android
   ```

2. Build the app. Set `ANDROID_HOME` to the location of the Android SDK if Gradle cannot find it.

   ```sh
   cd android
   ./gradlew assembleDebug
   ```

3. Turn on USB debugging on the phone, connect it, and find its serial number with `adb devices`. Then install the app on that device by name, because an emulator can be connected at the same time.

   ```sh
   adb -s PHONE_SERIAL install -r app/build/outputs/apk/debug/app-debug.apk
   ```

## Pair and Open a Service

1. Connect the phone to the same network as the Mac, because pairing needs a direct connection. On the Mac, start the host and create an invitation as described in [Pair the Macs](../README.md#2-pair-the-macs).
2. In the app, tap **Pair a Mac**. Enter a name for the Mac and the address read from the Mac itself, so that an invitation cannot send the phone somewhere else. Scan the QR code and tap **Verify invitation**.
3. On the Mac, run `portchime pair approve --label phone`. Compare the codes on both screens. If they match, tap **Codes match** and type the phone's code on the Mac. **If they differ, tap Codes do not match and press Enter on a blank line on the Mac.**
4. On the Mac, run `portchime grant phone code` to allow the service called `code`.
5. In the app, open **Services** for the Mac. Choose **Direct** and enter the host's session address, or choose **Relay** and enter the host's relay. Tap **Load services**, and then tap **Open** next to the service.
6. In the other app, use the address that Portchime shows (e.g. `http://127.0.0.1:13773`).

Android keeps the connection open while the notification is visible. Tap **Stop** in the notification to close it. Note that every app on the phone can reach an open port, so each service still needs its own login.

The phone's identity is encrypted with a key in the Android Keystore and is left out of backups. As such, a new phone or a new installation has to pair again. Run `portchime unpair phone` on the Mac to remove a phone that is lost or no longer in use.

## Tests

Run the lint and unit tests with Gradle. The checks need no device.

```sh
./gradlew lintDebug testDebugUnitTest
```

The device tests cover the Keystore, the notification, and the screens. Run them on an emulator, and set `ANDROID_SERIAL` to its name so that `adb` leaves a connected phone alone. **Avoid the Gradle tasks that start with `connected`**, because they can install the test app on every connected device. `NativeCancellationTest` replaces the identity of the whole process, so it runs separately.

```sh
./gradlew assembleDebug assembleDebugAndroidTest
export ANDROID_SERIAL=emulator-5554
runner=com.portchime.android.test/androidx.test.runner.AndroidJUnitRunner
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell am instrument -w -e notClass com.portchime.client.NativeCancellationTest "$runner"
adb shell am instrument -w -e class com.portchime.client.NativeCancellationTest "$runner"
```
