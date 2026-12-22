//! The application owns one identity. Synchronous JNI calls run on Kotlin's IO
//! dispatcher. Stop can interrupt a pending call without taking its lock.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, LazyLock, Mutex};

use iroh::{EndpointId, SecretKey};
use jni::objects::{GlobalRef, JByteArray, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring};
use jni::{JNIEnv, JavaVM};
use portchime::client::{Event, Failure, Portable, Reach};
use portchime::pairing::{self, Confirmation};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const INTERNAL: &str = "Internal";
const INVALID: &str = "InvalidInput";
const BUSY: &str = "Busy";
const CANCELLED: &str = "Unavailable";

struct Active {
    pin: EndpointId,
    route: Reach,
    client: Arc<Portable>,
    task: JoinHandle<()>,
}

struct Client {
    key: Option<SecretKey>,
    pending: Option<Confirmation>,
    active: Option<Active>,
}

static CLIENT: Mutex<Client> = Mutex::new(Client {
    key: None,
    pending: None,
    active: None,
});
static STOP: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::channel(false).0);
static NETWORK: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::channel(()).0);
static RUNTIME: LazyLock<std::io::Result<Runtime>> = LazyLock::new(|| {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
});

fn runtime() -> Result<&'static Runtime> {
    if super::APPLICATION.get().is_none() {
        return Err(INTERNAL);
    }
    RUNTIME.as_ref().map_err(|_| INTERNAL)
}

fn client() -> Result<std::sync::MutexGuard<'static, Client>> {
    let mut client = CLIENT.try_lock().map_err(|_| BUSY)?;
    if client
        .active
        .as_ref()
        .is_some_and(|active| active.task.is_finished())
    {
        client.active = None;
    }
    Ok(client)
}

async fn cancelled() {
    let mut stop = STOP.subscribe();
    let _ = stop.wait_for(|stopped| *stopped).await;
}

// The Android callback cannot wait for a command lock. Coalesce changes
// during a probe and drop the probe with the operation that owns its socket.
async fn with_network<F: Future>(session: &Portable, work: F) -> F::Output {
    let mut changes = NETWORK.subscribe();
    tokio::select! {
        result = work => result,
        () = async {
            while changes.changed().await.is_ok() {
                session.network_change().await;
            }
        } => unreachable!("the process owns the sender"),
    }
}

fn failure(error: Failure) -> &'static str {
    match error {
        Failure::InvalidInput => INVALID,
        Failure::Busy => BUSY,
        Failure::Unavailable => "Unavailable",
        Failure::Revoked => "Revoked",
        Failure::DeviceRemoved => "DeviceRemoved",
        Failure::PortInUse => "PortInUse",
    }
}

fn pairing_failure(error: &str) -> &'static str {
    match pairing::failure(error) {
        pairing::Failure::Expired => "Expired",
        pairing::Failure::InvalidInput => INVALID,
        pairing::Failure::PairingFailed => "PairingFailed",
        pairing::Failure::Storage => "Storage",
    }
}

// Never unwind across JNI or include an invitation, identity, or upstream
// exception text in a message displayed by the app.
fn call<T: Default>(mut env: JNIEnv<'_>, f: impl FnOnce(&mut JNIEnv<'_>) -> Result<T>) -> T {
    match catch_unwind(AssertUnwindSafe(|| f(&mut env))).unwrap_or(Err(INTERNAL)) {
        Ok(value) => value,
        Err(error) => {
            if matches!(env.exception_check(), Ok(false)) {
                let _ = env.throw_new("com/portchime/client/NativeFailure", error);
            }
            T::default()
        }
    }
}

fn text(env: &mut JNIEnv<'_>, value: JString<'_>) -> Result<String> {
    env.get_string(&value).map(Into::into).map_err(|_| INVALID)
}

fn string(env: &JNIEnv<'_>, value: &str) -> Result<jstring> {
    env.new_string(value)
        .map(|s| s.into_raw())
        .map_err(|_| INTERNAL)
}

struct Callback {
    vm: JavaVM,
    object: GlobalRef,
}

impl Callback {
    fn new(env: &JNIEnv<'_>, object: JObject<'_>) -> Result<Self> {
        Ok(Self {
            vm: env.get_java_vm().map_err(|_| INTERNAL)?,
            object: env.new_global_ref(object).map_err(|_| INTERNAL)?,
        })
    }

    fn invoke(&self, method: &str, value: &str) -> bool {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return false;
        };
        let result: jni::errors::Result<bool> = env.with_local_frame(4, |env| {
            let arg = env.new_string(value)?;
            env.call_method(
                &self.object,
                method,
                "(Ljava/lang/String;)Z",
                &[JValue::Object(&arg)],
            )?
            .z()
        });
        if result.is_err() {
            let _ = env.exception_clear();
        }
        result.unwrap_or(false)
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeStart(
    env: JNIEnv<'_>,
    _: JObject<'_>,
    identity: JByteArray<'_>,
) {
    call(env, |env| {
        runtime()?;
        let mut client = client()?;
        if client.active.is_some() || client.pending.is_some() {
            return Err(BUSY);
        }
        if env.get_array_length(&identity).map_err(|_| INVALID)? != 32 {
            return Err(INVALID);
        }
        let mut seed = Zeroizing::new([0i8; 32]);
        env.get_byte_array_region(identity, 0, &mut seed[..])
            .map_err(|_| INVALID)?;
        let bytes = Zeroizing::new(seed.map(|b| b as u8));
        client.key = Some(SecretKey::from_bytes(&bytes));
        Ok(())
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativePair(
    env: JNIEnv<'_>,
    _: JObject<'_>,
    invitation: JString<'_>,
    label: JString<'_>,
    ip: JString<'_>,
    peers: JObject<'_>,
) -> jstring {
    call(env, |env| {
        let mut client = client()?;
        if client.pending.is_some() || client.active.is_some() {
            return Err(BUSY);
        }
        let key = client.key.clone().ok_or(INTERNAL)?;
        let host = text(env, ip)?.parse().map_err(|_| INVALID)?;
        let label = text(env, label)?;
        let invitation = Zeroizing::new(text(env, invitation)?);
        let save = Arc::new(Callback::new(env, peers)?);
        let check = save.clone();
        let join = pairing::join_with_identity(
            key,
            host,
            &label,
            &invitation,
            move |pin| check.invoke("accepts", &pin.to_string()),
            move |pin| save.invoke("save", &pin.to_string()),
        );
        let confirmation = runtime()?.block_on(async {
            tokio::select! {
                biased;
                _ = cancelled() => Err(CANCELLED),
                result = join => result.map_err(pairing_failure),
            }
        })?;
        let code = string(env, confirmation.code())?;
        client.pending = Some(confirmation);
        Ok(code)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeConfirm(
    env: JNIEnv<'_>,
    _: JObject<'_>,
    matches: jboolean,
) {
    call(env, |_| {
        let pending = client()?.pending.take().ok_or("PairingFailed")?;
        let result = runtime()?.block_on(pending.confirm_until(matches != 0, cancelled()));
        if matches == 0 {
            Ok(())
        } else {
            result.map_err(pairing_failure)
        }
    })
}

fn destination(
    env: &mut JNIEnv<'_>,
    pin: JString<'_>,
    address: JString<'_>,
    relay: jboolean,
) -> Result<(EndpointId, Reach)> {
    let text_pin = text(env, pin)?;
    let host: EndpointId = text_pin.parse().map_err(|_| "Storage")?;
    if text_pin != host.to_string() {
        return Err("Storage");
    }
    let address = text(env, address)?;
    let route = if relay != 0 {
        Reach::Relay(address.parse().map_err(|_| INVALID)?)
    } else {
        Reach::Direct(address.parse().map_err(|_| INVALID)?)
    };
    Ok((host, route))
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeServices(
    env: JNIEnv<'_>,
    _: JObject<'_>,
    pin: JString<'_>,
    address: JString<'_>,
    relay: jboolean,
) -> jstring {
    call(env, |env| {
        let (pin, route) = destination(env, pin, address, relay)?;
        let client = client()?;
        if client.pending.is_some() {
            return Err(BUSY);
        }
        let session = match &client.active {
            Some(active) if active.pin == pin && active.route == route => active.client.clone(),
            Some(_) => return Err(BUSY),
            None => Arc::new(
                Portable::new(client.key.clone().ok_or(INTERNAL)?, pin, route).map_err(failure)?,
            ),
        };
        let names = runtime()?.block_on(async {
            tokio::select! {
                biased;
                _ = cancelled() => Err(CANCELLED),
                names = with_network(&session, session.services()) => names.map_err(failure),
            }
        })?;
        // The v1 service name grammar excludes newlines and empty names.
        string(env, &names.join("\n"))
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeOpen(
    env: JNIEnv<'_>,
    this: JObject<'_>,
    pin: JString<'_>,
    address: JString<'_>,
    relay: jboolean,
    service: JString<'_>,
    port: jint,
) {
    call(env, |env| {
        let mut client = client()?;
        if client.active.is_some() || client.pending.is_some() {
            return Err(BUSY);
        }
        let (pin, route) = destination(env, pin, address, relay)?;
        let name = text(env, service)?;
        let port = u16::try_from(port).map_err(|_| INVALID)?;
        let session = Arc::new(
            Portable::new(client.key.clone().ok_or(INTERNAL)?, pin, route.clone())
                .map_err(failure)?,
        );
        let notify = Callback::new(env, this)?;
        let (ready, started) = oneshot::channel();
        let worker = session.clone();
        let runtime = runtime()?;
        let task = runtime.spawn(async move {
            let ready = Mutex::new(Some(ready));
            let work = worker.open(name, port, cancelled(), |event| {
                let status = match event {
                    Event::Connected { relayed: true } => "Relayed",
                    Event::Connected { relayed: false } => "Direct",
                    Event::Connecting | Event::Offline => "Connecting",
                    _ => return,
                };
                if !notify.invoke("report", status) {
                    STOP.send_replace(true);
                }
                if matches!(event, Event::Connected { .. })
                    && let Some(tx) = ready.lock().unwrap().take()
                {
                    let _ = tx.send(Ok(()));
                }
            });
            let error = with_network(&worker, work).await.err().map(failure);
            if let Some(tx) = ready.into_inner().unwrap() {
                let _ = tx.send(Err(error.unwrap_or(CANCELLED)));
            } else if let Some(error) = error {
                notify.invoke("report", error);
            }
        });
        match runtime.block_on(started).unwrap_or(Err(INTERNAL)) {
            Ok(()) => {
                client.active = Some(Active {
                    pin,
                    route,
                    client: session,
                    task,
                });
                Ok(())
            }
            Err(error) => {
                let _ = runtime.block_on(task);
                Err(error)
            }
        }
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeNetworkChange(
    _: JNIEnv<'_>,
    _: JObject<'_>,
) {
    NETWORK.send_replace(());
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeInterrupt(
    _: JNIEnv<'_>,
    _: JObject<'_>,
) {
    STOP.send_replace(true);
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeFinishStop(
    env: JNIEnv<'_>,
    _: JObject<'_>,
) {
    call(env, |_| {
        let mut client = client()?;
        if let Some(comparison) = client.pending.take() {
            let _ = runtime()?.block_on(comparison.cancel());
        }
        if let Some(active) = client.active.take() {
            let _ = runtime()?.block_on(active.task);
        }
        STOP.send_replace(false);
        Ok(())
    })
}
