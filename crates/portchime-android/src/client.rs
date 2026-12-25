//! The application owns one identity. Synchronous JNI calls run on Kotlin's IO
//! dispatcher. Stop can interrupt a pending call without taking its lock.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, LazyLock, Mutex};

use iroh::{EndpointId, SecretKey};
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring};
use jni::{JNIEnv, JavaVM};
use portchime::client::{Event, Failure, Portable, Reach};
use portchime::pairing::{self, Ending, Operator, Store};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const INTERNAL: &str = "Internal";
const INVALID: &str = "InvalidInput";
const BUSY: &str = "Busy";
const CANCELLED: &str = "Unavailable";

struct Pending {
    vote: oneshot::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

/// The comparison on the app's screen.
struct Screen {
    words: Option<oneshot::Sender<String>>,
    vote: oneshot::Receiver<bool>,
}

impl Operator for Screen {
    async fn compare(&mut self, words: [&str; 3]) -> bool {
        if let Some(shown) = self.words.take() {
            let _ = shown.send(words.join(" "));
        }
        (&mut self.vote).await.unwrap_or(false)
    }

    async fn cancelled(&mut self) {
        cancelled().await;
    }
}

/// The app's peer store. It keeps the reason for a refusal to itself.
struct Peers(Arc<Callback>);

impl Peers {
    fn call(&self, method: &str, key: &[u8; 32]) -> bool {
        EndpointId::from_bytes(key).is_ok_and(|pin| self.0.invoke(method, Some(&pin.to_string())))
    }
}

impl Store for Peers {
    fn count(&mut self) -> std::result::Result<(), Ending> {
        // An app without this method cannot limit the attempts, so it cannot pair.
        let allowed = self.0.invoke("attempt", None);
        allowed.then_some(()).ok_or(Ending::Limit(15))
    }

    fn check(&mut self, key: &[u8; 32]) -> std::result::Result<(), Ending> {
        let accepted = self.call("accepts", key);
        accepted.then_some(()).ok_or(Ending::Conflict)
    }

    fn save(&mut self, key: &[u8; 32]) -> std::result::Result<bool, Ending> {
        let saved = self.call("save", key);
        saved.then_some(false).ok_or(Ending::NotSaved)
    }
}

struct Active {
    pin: EndpointId,
    route: Reach,
    client: Arc<Portable>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

struct Client {
    key: Option<SecretKey>,
    pending: Option<Pending>,
    active: Option<Active>,
}

static CLIENT: Mutex<Client> = Mutex::new(Client {
    key: None,
    pending: None,
    active: None,
});
static STOP: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::channel(false).0);
static NETWORK: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::channel(false).0);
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

fn client() -> std::sync::MutexGuard<'static, Client> {
    // Commands are serialized in Kotlin. The interrupt and network callbacks
    // never acquire this lock, including during cleanup after a failed call.
    let mut client = CLIENT.lock().unwrap_or_else(|error| error.into_inner());
    if client
        .pending
        .as_ref()
        .is_some_and(|pending| pending.vote.is_closed() || pending.task.is_finished())
    {
        client.pending = None;
    }
    if client
        .active
        .as_ref()
        .is_some_and(|active| active.task.is_finished())
    {
        client.active = None;
    }
    client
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
                let available = *changes.borrow_and_update();
                session.network_change(available).await;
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

fn pairing_failure(ending: Ending) -> &'static str {
    match ending {
        Ending::NotFound | Ending::Blocked => "NotFound",
        Ending::Ambiguous => "Ambiguous",
        Ending::WrongCode => "WrongCode",
        Ending::Cancelled => "Cancelled",
        Ending::CancelledLate => "CancelledLate",
        Ending::OtherCancelled => "OtherCancelled",
        Ending::Expired => "Expired",
        Ending::Limit(_) => "Limit",
        Ending::Lost => "Lost",
        Ending::LostLate => "LostLate",
        Ending::Conflict => "Conflict",
        Ending::NotSaved => "NotSaved",
        Ending::OtherFailed => "OtherFailed",
        Ending::Unconfirmed => "Unconfirmed",
        Ending::Failed("invalid code") => "InvalidCode",
        Ending::Failed(_) => "PairingFailed",
    }
}

// Never unwind across JNI or include a code, an identity, or upstream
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

    fn invoke(&self, method: &str, value: Option<&str>) -> bool {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return false;
        };
        let result: jni::errors::Result<bool> = env.with_local_frame(4, |env| {
            let Some(value) = value else {
                return env.call_method(&self.object, method, "()Z", &[])?.z();
            };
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
        let mut client = client();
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
    code: JString<'_>,
    label: JString<'_>,
    address: JString<'_>,
    peers: JObject<'_>,
) -> jstring {
    call(env, |env| {
        let mut client = client();
        if client.pending.is_some() || client.active.is_some() {
            return Err(BUSY);
        }
        let key = client.key.clone().ok_or(INTERNAL)?;
        let address = text(env, address)?.parse().map_err(|_| INVALID)?;
        let label = text(env, label)?;
        let code = Zeroizing::new(text(env, code)?);
        let binding = Arc::new(Callback::new(env, peers)?);
        let store = Peers(binding.clone());
        let (show, words) = oneshot::channel();
        let (vote, decision) = oneshot::channel();
        let screen = Screen {
            words: Some(show),
            vote: decision,
        };
        let runtime = runtime()?;
        let task = runtime.spawn(async move {
            let result = pairing::join_with_identity(key, &label, &code, address, store, screen)
                .await
                .map(drop)
                .map_err(pairing_failure);
            // The comparison can end before the app calls nativeConfirm.
            if let Err(reason) = result {
                binding.invoke("ended", Some(reason));
            }
            result
        });
        // The attempt ends by itself if the app interrupts it before this.
        let Ok(words) = runtime.block_on(words) else {
            let ended = runtime.block_on(task).map_err(|_| INTERNAL)?;
            return Err(ended.err().unwrap_or(INTERNAL));
        };
        let words = string(env, &words)?;
        client.pending = Some(Pending { vote, task });
        Ok(words)
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativePortchime_nativeConfirm(
    env: JNIEnv<'_>,
    _: JObject<'_>,
    matches: jboolean,
) {
    call(env, |_| {
        // Preserve the remote reason for the comparison still on screen.
        let pending = CLIENT
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .pending
            .take()
            .ok_or("PairingFailed")?;
        let _ = pending.vote.send(matches != 0);
        runtime()?.block_on(pending.task).map_err(|_| INTERNAL)?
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
        let client = client();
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
            let list = async {
                if client.active.is_some() {
                    // The forward already handles changes on this endpoint.
                    session.services().await
                } else {
                    with_network(&session, session.services()).await
                }
            };
            tokio::select! {
                biased;
                _ = cancelled() => Err(CANCELLED),
                names = list => names.map_err(failure),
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
        let mut client = client();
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
        let notify = Arc::new(Callback::new(env, this)?);
        let report = notify.clone();
        let (stop, stopped) = oneshot::channel();
        let (ready, started) = oneshot::channel();
        let worker = session.clone();
        let runtime = runtime()?;
        let forward = runtime.spawn(async move {
            let ready = Mutex::new(Some(ready));
            let failed = Notify::new();
            let work = worker.open(name, port, stopped, |event| {
                let status = match event {
                    Event::Connected { relayed: true } => "Relayed",
                    Event::Connected { relayed: false } => "Direct",
                    Event::Connecting | Event::Offline => "Connecting",
                    _ => return,
                };
                if !report.invoke("report", Some(status)) {
                    failed.notify_one();
                    return;
                }
                if matches!(event, Event::Connected { .. })
                    && let Some(tx) = ready.lock().unwrap().take()
                {
                    let _ = tx.send(Ok(()));
                }
            });
            let error = tokio::select! {
                biased;
                () = failed.notified() => Some(INTERNAL),
                result = with_network(&worker, work) => result.err().map(failure),
            };
            if let Some(tx) = ready.into_inner().unwrap() {
                let _ = tx.send(Err(error.unwrap_or(CANCELLED)));
            } else if let Some(error) = error {
                report.invoke("report", Some(error));
            }
        });
        let task = runtime.spawn(async move {
            if forward.await.is_err() {
                notify.invoke("report", Some(INTERNAL));
            }
        });
        let outcome = runtime.block_on(async {
            tokio::select! {
                biased;
                _ = cancelled() => Err(CANCELLED),
                result = started => result.unwrap_or(Err(INTERNAL)),
            }
        });
        match outcome {
            Ok(()) => {
                client.active = Some(Active {
                    pin,
                    route,
                    client: session,
                    stop,
                    task,
                });
                Ok(())
            }
            Err(error) => {
                drop(stop);
                let _ = runtime.block_on(task);
                Err(error)
            }
        }
    })
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_portchime_client_NativeBridge_nativeNetworkChange(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    available: jboolean,
) {
    NETWORK.send_replace(available != 0);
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
    release: jboolean,
) {
    call(env, |_| {
        STOP.send_replace(false);
        if release == 0 {
            return Ok(());
        }
        let mut client = client();
        if let Some(pending) = client.pending.take() {
            drop(pending.vote);
            let _ = runtime()?.block_on(pending.task);
        }
        if let Some(active) = client.active.take() {
            drop(active.stop);
            let _ = runtime()?.block_on(active.task);
        }
        Ok(())
    })
}
