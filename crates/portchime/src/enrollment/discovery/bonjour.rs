//! The part of Bonjour (`dns_sd.h`) that discovery uses. It belongs to
//! `libSystem`, which every macOS program links.
//!
//! A system service does the work and reports back over a socket.
//! `DNSServiceProcessResult` reads one or more reports and passes each one to a
//! callback before it returns, on the same thread. All of the unsafe code for
//! Bonjour is in this file.

use std::ffi::{CString, c_char, c_int, c_void};
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use nix::errno::Errno;
use nix::libc;
use tokio::io::{Interest, unix::AsyncFd};

use super::{Answers, Error, Offer, Result};

/// The interface index that keeps a listing on this Mac.
pub(super) const LOCAL_ONLY: u32 = u32::MAX;

const SERVICE_TYPE: &str = "_pc-pair._udp";
const DOMAIN: &str = "local.";
// DNS-SD expects each string in a TXT record to be a key and a value.
const KEY: &[u8] = b"pc=";

const ADD: u32 = 0x2;
const NO_AUTO_RENAME: u32 = 0x8;
const TXT: u16 = 16;
const IN: u16 = 1;

const NO_ERROR: i32 = 0;
const NAME_CONFLICT: i32 = -65548;
const NO_AUTH: i32 = -65555;
const POLICY_DENIED: i32 = -65570;

type ServiceRef = *mut c_void;

type RegisterReply = extern "C" fn(
    service: ServiceRef,
    flags: u32,
    error: i32,
    name: *const c_char,
    service_type: *const c_char,
    domain: *const c_char,
    context: *mut c_void,
);

type QueryRecordReply = extern "C" fn(
    service: ServiceRef,
    flags: u32,
    interface: u32,
    error: i32,
    name: *const c_char,
    record_type: u16,
    class: u16,
    length: u16,
    data: *const c_void,
    ttl: u32,
    context: *mut c_void,
);

unsafe extern "C" {
    fn DNSServiceRegister(
        service: *mut ServiceRef,
        flags: u32,
        interface: u32,
        name: *const c_char,
        service_type: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port: u16,
        length: u16,
        text: *const c_void,
        reply: RegisterReply,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceQueryRecord(
        service: *mut ServiceRef,
        flags: u32,
        interface: u32,
        name: *const c_char,
        record_type: u16,
        class: u16,
        reply: QueryRecordReply,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(service: ServiceRef) -> c_int;
    fn DNSServiceProcessResult(service: ServiceRef) -> i32;
    fn DNSServiceRefDeallocate(service: ServiceRef);
}

/// A reference that the library has initialized. Dropping it ends the request
/// and closes its socket.
struct Service(ServiceRef);

// SAFETY: The library does not tie a reference to a thread. It only requires
// that calls with the same reference never overlap. `Request` makes them with
// exclusive access, and this type is not `Sync`.
unsafe impl Send for Service {}

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: The reference is live, because only this function ends it. No
        // callback can be running, because those only run inside of
        // `Request::next`, which borrows the value that is being dropped.
        unsafe { DNSServiceRefDeallocate(self.0) }
    }
}

struct State<T> {
    /// The error code of a report that `Request::next` has not returned yet.
    report: Option<i32>,
    value: T,
}

impl<T> State<T> {
    /// The library can deliver several reports at once. This keeps an error even
    /// if a success follows it.
    fn report(&mut self, error: i32) {
        if matches!(self.report, None | Some(NO_ERROR)) {
            self.report = Some(error);
        }
    }
}

/// One registration or query, which ends when this is dropped.
///
/// Fields are dropped in this order. Tokio has to stop watching the socket
/// before the library closes it, and the callbacks have to end before the state
/// they use is freed.
pub(super) struct Request<T> {
    socket: AsyncFd<RawFd>,
    service: Service,
    state: Arc<Mutex<State<T>>>,
}

impl<T: Copy> Request<T> {
    /// `begin` starts a request with a place for the reference and a context,
    /// which is a `Mutex<State<T>>`.
    fn new(value: T, begin: impl FnOnce(*mut ServiceRef, *mut c_void) -> i32) -> Result<Self> {
        let state = Arc::new(Mutex::new(State {
            report: None,
            value,
        }));
        let mut service = std::ptr::null_mut();
        check(begin(
            &mut service,
            Arc::as_ptr(&state).cast_mut().cast::<c_void>(),
        ))?;
        let service = Service(service);
        // SAFETY: The library initialized the reference, since it reported no
        // error.
        let socket = unsafe { DNSServiceRefSockFD(service.0) };
        if socket < 0 {
            return Err(Error::Network);
        }
        // SAFETY: The library keeps this socket open until `service` is dropped,
        // which happens after this registration in `Request`. If this fails,
        // there is no registration.
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }
            .map_err(|_| Error::Network)?;
        Ok(Self {
            socket,
            service,
            state,
        })
    }

    /// Waits for the next report and returns what the callbacks have collected.
    pub async fn next(&mut self) -> Result<T> {
        loop {
            // Tokio does not count waiting for readiness as work. Without this,
            // a constant stream of answers would hold up the caller's deadline.
            tokio::task::consume_budget().await;
            let mut ready = self.socket.readable().await.map_err(|_| Error::Network)?;
            let mut socket = libc::pollfd {
                fd: *self.socket.get_ref(),
                events: libc::POLLIN,
                revents: 0,
            };
            // Tokio still reports a socket as ready after everything in it has
            // been read, and reading an empty one would block.
            // SAFETY: The pointer refers to one initialized entry.
            match Errno::result(unsafe { libc::poll(&mut socket, 1, 0) }) {
                Ok(0) => {
                    ready.clear_ready();
                    continue;
                }
                Err(Errno::EINTR) => continue,
                Err(_) => return Err(Error::Network),
                Ok(_) => {}
            }
            // SAFETY: The reference is live, and `&mut self` rules out another
            // call at the same time. The callbacks never panic and never end the
            // request.
            check(unsafe { DNSServiceProcessResult(self.service.0) })?;
            let mut state = lock(&self.state);
            if let Some(error) = state.report.take() {
                check(error)?;
                return Ok(state.value);
            }
        }
    }
}

#[cfg(test)]
impl<T> Request<T> {
    /// Closes the connection, as if the system service had restarted.
    pub fn disconnect(&self) {
        nix::sys::socket::shutdown(*self.socket.get_ref(), nix::sys::socket::Shutdown::Both)
            .unwrap();
    }
}

/// Publishes an offer. The first reply means that other devices can find it.
pub(super) fn register(interface: u32, offer: &Offer) -> Result<Request<()>> {
    let name = string(&offer.listing.number.escape_ascii().to_string())?;
    let service_type = string(SERVICE_TYPE)?;
    let domain = string(DOMAIN)?;
    // macOS would publish the name of the computer if this were missing. The
    // other device never looks it up, because the TXT record has the address.
    let [a, b, c, d, ..] = offer.listing.id;
    let host = string(&format!("{a:02x}{b:02x}{c:02x}{d:02x}.{DOMAIN}"))?;
    let text = text(offer);
    Request::new((), |service, context| {
        // SAFETY: The strings end in a zero byte, and the text has the given
        // length. The library copies all of them before it returns. `Request`
        // keeps the context alive for as long as the callback can run, and it
        // has the type that `registered` expects.
        unsafe {
            DNSServiceRegister(
                service,
                NO_AUTO_RENAME,
                interface,
                name.as_ptr(),
                service_type.as_ptr(),
                domain.as_ptr(),
                host.as_ptr(),
                offer.address.port().to_be(),
                text.len() as u16,
                text.as_ptr().cast(),
                registered,
                context,
            )
        }
    })
}

/// Looks for the offers with the digits in `answers`. Each reply returns what
/// has been found so far.
pub(super) fn query(interface: u32, answers: Answers) -> Result<Request<Answers>> {
    let name = string(&format!(
        "{}.{SERVICE_TYPE}.{DOMAIN}",
        answers.number.escape_ascii()
    ))?;
    Request::new(answers, |service, context| {
        // SAFETY: The name ends in a zero byte, and the library copies it before
        // it returns. `Request` keeps the context alive for as long as the
        // callback can run, and it has the type that `answered` expects.
        unsafe {
            DNSServiceQueryRecord(
                service,
                0,
                interface,
                name.as_ptr(),
                TXT,
                IN,
                answered,
                context,
            )
        }
    })
}

// A panic in a callback would end the program, so neither one may panic.

extern "C" fn registered(
    _service: ServiceRef,
    flags: u32,
    error: i32,
    _name: *const c_char,
    _service_type: *const c_char,
    _domain: *const c_char,
    context: *mut c_void,
) {
    // SAFETY: `register` passed a context of this type, which is still alive.
    let state = unsafe { &*context.cast::<Mutex<State<()>>>() };
    // A name that is lost later can be reported without an error.
    let lost = error == NO_ERROR && flags & ADD == 0;
    lock(state).report(if lost { NAME_CONFLICT } else { error });
}

extern "C" fn answered(
    _service: ServiceRef,
    flags: u32,
    _interface: u32,
    error: i32,
    _name: *const c_char,
    record_type: u16,
    _class: u16,
    length: u16,
    data: *const c_void,
    _ttl: u32,
    context: *mut c_void,
) {
    // SAFETY: `query` passed a context of this type, which is still alive.
    let mut state = lock(unsafe { &*context.cast::<Mutex<State<Answers>>>() });
    state.report(error);
    // The other parameters are undefined after an error. Without `ADD`, this is
    // the withdrawal of an earlier answer, which still counts toward a conflict.
    if error != NO_ERROR || flags & ADD == 0 || record_type != TXT || data.is_null() {
        return;
    }
    // SAFETY: The library passes this many bytes, which stay valid until the
    // callback returns.
    let text = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length.into()) };
    if let Some(record) = record(text) {
        state.value.add(record);
    }
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn check(error: i32) -> Result<()> {
    match error {
        NO_ERROR => Ok(()),
        NAME_CONFLICT => Err(Error::Taken),
        // The second one means that the app that started this program does not
        // declare which Bonjour services it uses.
        POLICY_DENIED | NO_AUTH => Err(Error::Blocked),
        _ => Err(Error::Network),
    }
}

fn string(text: &str) -> Result<CString> {
    CString::new(text).map_err(|_| Error::Network)
}

/// A TXT record with a single string, which starts with its length.
fn text(offer: &Offer) -> Vec<u8> {
    let record = offer.encode();
    let mut text = vec![(KEY.len() + record.len()) as u8];
    text.extend(KEY);
    text.extend(record);
    text
}

fn record(text: &[u8]) -> Option<&[u8]> {
    let (&length, text) = text.split_first()?;
    if usize::from(length) != text.len() {
        return None;
    }
    text.strip_prefix(KEY)
}
