//! Process-wide Android context for Portchime's network workers.
#![cfg(all(target_os = "android", feature = "android"))]

mod client;
mod ending;

use std::sync::OnceLock;

use jni::JNIEnv;
use jni::objects::{GlobalRef, JClass, JObject};

#[cfg(feature = "smoke")]
pub mod smoke;

static APPLICATION: OnceLock<GlobalRef> = OnceLock::new();

fn install(env: &mut JNIEnv<'_>, application: JObject<'_>) -> jni::errors::Result<()> {
    if application.is_null() || !env.is_instance_of(&application, "android/app/Application")? {
        return env.throw_new(
            "java/lang/IllegalArgumentException",
            "Expected an Application",
        );
    }

    let vm = env.get_java_vm()?;
    let global = env.new_global_ref(application)?;
    if global.is_null() {
        return Err(jni::errors::Error::NullPtr("NewGlobalRef"));
    }
    APPLICATION.get_or_init(|| {
        // SAFETY: The VM and this global reference live for the entire process.
        // OnceLock runs this exactly once, before netdev or DNS starts. Both
        // share ndk-context and may read it from threads other than the caller.
        unsafe {
            ndk_context::initialize_android_context(
                vm.get_java_vm_pointer().cast(),
                global.as_raw().cast(),
            );
        }
        global
    });
    Ok(())
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativeBridge_install(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    application: JObject<'_>,
) {
    if install(&mut env, application).is_err() && matches!(env.exception_check(), Ok(false)) {
        let _ = env.throw_new(
            "java/lang/IllegalStateException",
            "Could not initialize the Android network context",
        );
    }
}
