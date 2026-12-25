plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

val rustRepoRoot = rootProject.file("..")
val rustTargetRoot = System.getenv("CARGO_TARGET_DIR")
    ?.takeIf { it.isNotBlank() }
    ?.let(::File)
    ?: File(rustRepoRoot, "target")
val rustArm64Lib = File(rustTargetRoot, "aarch64-linux-android/release/libportchime_android.so")
val stagedJniLibsDir = layout.buildDirectory.dir("generated/jniLibs")

android {
    namespace = "com.portchime.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.portchime.android"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-alpha"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // NativeCancellationTest replaces the process-wide NativePortchime identity and
        // peer store, so exclude it from ordinary unfiltered runs and run it in its own process.
        if (!project.hasProperty("android.testInstrumentationRunnerArguments.class")) {
            testInstrumentationRunnerArguments["notClass"] =
                "com.portchime.client.NativeCancellationTest"
        }

        ndk {
            abiFilters += "arm64-v8a"
        }
    }

    sourceSets {
        getByName("main") {
            java.srcDir(rootProject.file("../crates/portchime-android/java"))
            jniLibs.srcDir(stagedJniLibsDir)
        }
        getByName("test") {
            java.srcDir("src/testShared/java")
        }
        getByName("androidTest") {
            java.srcDir("src/testShared/java")
            java.srcDir(rootProject.file("../crates/portchime-android/androidTest"))
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

val buildRustAndroidArm64 = tasks.register<Exec>("buildRustAndroidArm64") {
    description = "Builds the portchime-android arm64 Rust library with the android feature."
    group = "build"
    workingDir = rustRepoRoot

    doFirst {
        val sdkDir = android.sdkDirectory
        val ndkVersion = "27.1.12297006"
        val prebuiltRoot = File(sdkDir, "ndk/$ndkVersion/toolchains/llvm/prebuilt")
        val hostPrebuilt = listOf("darwin-x86_64", "darwin-arm64", "linux-x86_64")
            .map { File(prebuiltRoot, "$it/bin") }
            .firstOrNull { File(it, "aarch64-linux-android29-clang").isFile }
            ?: throw GradleException(
                "Android NDK $ndkVersion clang toolchain not found under ${prebuiltRoot.absolutePath}. " +
                    "Install NDK $ndkVersion (see crates/portchime-android/README.md).",
            )

        val clang = File(hostPrebuilt, "aarch64-linux-android29-clang").absolutePath
        val ar = File(hostPrebuilt, "llvm-ar").absolutePath

        val home = System.getProperty("user.home")
        val cargoBin = File(home, ".cargo/bin")
        val currentPath = System.getenv("PATH").orEmpty()
        val combinedPath = if (cargoBin.isDirectory) {
            "${cargoBin.absolutePath}${File.pathSeparator}$currentPath"
        } else {
            currentPath
        }
        val rustup = combinedPath
            .split(File.pathSeparatorChar)
            .map { File(it, "rustup") }
            .firstOrNull { it.isFile && it.canExecute() }
            ?: throw GradleException(
                "rustup was not found on PATH or in ${cargoBin.absolutePath}. " +
                    "Install rustup and the aarch64-linux-android target " +
                    "(see crates/portchime-android/README.md).",
            )

        // Align ELF LOAD segments to 16 KB for Android 15+ 16 KB page-size devices.
        val existingRustflags = System.getenv("CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS").orEmpty()
        val pageSizeFlag = "-C link-arg=-Wl,-z,max-page-size=16384"
        val combinedRustflags = if (existingRustflags.isBlank()) {
            pageSizeFlag
        } else {
            "$existingRustflags $pageSizeFlag"
        }

        environment("PATH", combinedPath)
        environment("CC_aarch64_linux_android", clang)
        environment("AR_aarch64_linux_android", ar)
        environment("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", clang)
        environment("CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS", combinedRustflags)

        commandLine(
            // The cargo next to rustup uses the version in rust-toolchain.toml.
            File(rustup.parentFile, "cargo").absolutePath,
            "build",
            "--locked",
            "--release",
            "--target",
            "aarch64-linux-android",
            "--target-dir",
            rustTargetRoot.absolutePath,
            "-p",
            "portchime-android",
            "--features",
            "android",
        )
    }
}

val stageRustAndroidArm64 = tasks.register("stageRustAndroidArm64") {
    description = "Verifies and stages libportchime_android.so for arm64-v8a packaging."
    group = "build"
    dependsOn(buildRustAndroidArm64)
    outputs.dir(stagedJniLibsDir)
    outputs.upToDateWhen { false }

    doLast {
        val destDir = stagedJniLibsDir.get().asFile.resolve("arm64-v8a")
        val destFile = File(destDir, "libportchime_android.so")
        if (!rustArm64Lib.isFile || rustArm64Lib.length() == 0L) {
            destFile.delete()
            throw GradleException(
                "Missing native library: ${rustArm64Lib.absolutePath}. " +
                    "Build portchime-android for aarch64-linux-android as documented in crates/portchime-android/README.md.",
            )
        }
        destDir.mkdirs()
        rustArm64Lib.copyTo(destFile, overwrite = true)
    }
}

tasks.matching {
    it.name == "mergeDebugJniLibFolders" ||
        it.name == "mergeReleaseJniLibFolders" ||
        it.name == "mergeDebugAndroidTestJniLibFolders"
}.configureEach {
    dependsOn(stageRustAndroidArm64)
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.rules)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.ui.test.junit4)

    debugImplementation(libs.androidx.ui.tooling)
    debugImplementation(libs.androidx.ui.test.manifest)
}
