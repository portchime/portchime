#![cfg(target_os = "android")]

use jni::JNIEnv;
use jni::objects::{JClass, JObject};

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_smoke_Probe_check(
    env: JNIEnv<'_>,
    _: JClass<'_>,
    application: JObject<'_>,
) {
    portchime_android::smoke::check(env, application);
}
