# Portchime for Android

The Android app pairs a phone with a Mac and makes the Mac's services available to other apps on the phone, whether both are on the same network or far apart.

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

1. Connect the phone to the same network as the Mac, because the devices connect directly while pairing. [Start the host](../README.md#1-start-the-host) on the Mac and leave it running.
2. In a second terminal in the same directory, run the following command to show a QR code, the ten digits, and the address for pairing. Leave the terminal open so that both devices can show the words. The Mac will use the name `phone` for this device.

   ```sh
   portchime pair invite phone --qr
   ```

3. In the app, tap **Pair a Mac** and enter a name for the Mac (e.g. `studio`). Tap **Scan QR code** and point the camera at the Mac's screen. The phone connects as soon as it reads the code. To pair without the camera, enter the ten digits and the address (including the port) from the same screen and tap **Connect to Mac**.
4. **Compare all three words, in this order, with the other screen.** If the words and their order are the same, tap **Words match** on the phone and type `match` on the Mac. Otherwise, tap **Cancel** and press Enter on a blank line on the Mac, because approving a different or missing set of words can pair the wrong device.
5. Pairing shares nothing by itself. On the Mac, run `portchime grant phone code` and type `phone` at the prompt to allow the service called `code`.
6. In the app, open **Services** for the Mac. Choose **Direct** and enter the address from `host run --session`, or choose **Relay** and enter the host's relay. Note that the address shown with the ten digits is only used for pairing. Tap **Load services**, and then tap **Open** next to the service.
7. In the other app, use the address that Portchime shows (e.g. `http://127.0.0.1:13773`).

The code works once and expires in five minutes. The phone can use three codes in 15 minutes, even if the app is restarted. A typing mistake caught by the check digit leaves the code in the field for correction and does not count. Note that another device on the same network can use up a code, so start again with a new code if the attempt ends early. If only one device saved the pairing, repeat the steps with the same names.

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
