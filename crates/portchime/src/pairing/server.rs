//! The host's side of an attempt. `pair invite` keeps one local request open for
//! as long as it lasts, and closing that request cancels it.

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;

use nix::time::{ClockId, clock_gettime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::profile::{APPROVE, BUSY, CHOOSE, CODE, ENDED, PAIRED, WORDS, choose, now, paired};
use super::*;
use crate::enrollment::Listing;
use crate::enrollment::discovery::{Announcement, Network};
use crate::enrollment::exchange::Claim;
use crate::policy::Policy;
use crate::state::{Attempt, State};
use crate::transport::{Error, pairing::Listener};

/// How long a code can be claimed, and how long the operators can compare the
/// words after that.
const WINDOW: Duration = Duration::from_secs(300);
/// A stranger can take the digits of every code that this host tries.
const TRIES: usize = 10;
/// Devices that have connected but not sent a valid claim yet.
const CANDIDATES: usize = 8;

pub(crate) struct Server {
    pub(crate) key: SecretKey,
    pub(crate) state: Arc<Policy>,
    attempt: Option<Running>,
    #[cfg(test)]
    pub(crate) window: Duration,
}

// The attempt has its own thread, so that the host stays responsive to every
// other local request.
struct Running {
    stop: watch::Sender<()>,
    worker: thread::JoinHandle<()>,
}

impl Server {
    pub fn new(key: SecretKey, state: State) -> Self {
        Self {
            key,
            state: Arc::new(Policy::new(state)),
            attempt: None,
            #[cfg(test)]
            window: WINDOW,
        }
    }

    /// Starts an attempt that ends with this request. `session` is the address
    /// that the host already uses for its sessions.
    pub fn invite(&mut self, mut request: UnixStream, session: Option<IpAddr>) {
        let (Some(name), Some(bind)) = (field(&mut request), field(&mut request)) else {
            return;
        };
        let bind = match bind.as_str() {
            "" => session,
            address => match address.parse() {
                Ok(address) => Some(address),
                Err(_) => return,
            },
        };
        if validate(&name).is_err() || request.set_nonblocking(true).is_err() {
            return;
        }
        // The attempt drops its end before it reports the result, so the next
        // command never finds it still running.
        if self.attempt.as_ref().is_some_and(|a| !a.stop.is_closed()) {
            return reject(request);
        }
        self.stop();
        let (stop, stopped) = watch::channel(());
        let identity = self.key.clone();
        let policy = self.state.clone();
        #[cfg(not(test))]
        let window = WINDOW;
        #[cfg(test)]
        let window = self.window;
        let worker = thread::Builder::new().spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let Ok(runtime) = runtime else { return };
            runtime.block_on(async move {
                let Ok(stream) = tokio::net::UnixStream::from_std(request) else {
                    return;
                };
                let mut owner = Owner { stream, stopped };
                let mut store = Saved { policy, name };
                let result = attempt(&identity, bind, window, &mut store, &mut owner).await;
                let Owner {
                    mut stream,
                    stopped,
                } = owner;
                drop(stopped);
                let (tag, text) = match result {
                    Ok(Some(known)) => (PAIRED, paired(&store.name, known)),
                    Ok(None) => (CHOOSE, String::new()),
                    Err(ending) => (ENDED, ending.text(&store.name)),
                };
                let _ = send(&mut stream, tag, &text).await;
            });
        });
        self.attempt = worker.ok().map(|worker| Running { stop, worker });
    }

    /// Cancels a running attempt and waits until it has closed its connection.
    pub(crate) fn stop(&mut self) {
        if let Some(Running { stop, worker }) = self.attempt.take() {
            drop(stop);
            let _ = worker.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Join before releasing SQLite and the directory lock, including when
        // the host stops.
        self.stop();
    }
}

fn field(request: &mut UnixStream) -> Option<String> {
    let mut length = [0];
    request.read_exact(&mut length).ok()?;
    let mut text = vec![0; length[0].into()];
    request.read_exact(&mut text).ok()?;
    String::from_utf8(text).ok()
}

fn reject(mut request: UnixStream) {
    use std::io::Write;
    let _ = request.write_all(&message(ENDED, BUSY));
}

fn message(tag: u8, text: &str) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(3 + text.len()));
    bytes.push(tag);
    bytes.extend((text.len() as u16).to_be_bytes());
    bytes.extend(text.bytes());
    bytes
}

async fn send(stream: &mut tokio::net::UnixStream, tag: u8, text: &str) -> Result<()> {
    let sent = stream.write_all(&message(tag, text)).await;
    sent.map_err(|_| Ending::Cancelled)
}

/// The operator of `pair invite`, on the other end of the local request.
struct Owner {
    stream: tokio::net::UnixStream,
    stopped: watch::Receiver<()>,
}

impl Operator for Owner {
    async fn compare(&mut self, words: [&str; 3]) -> bool {
        if send(&mut self.stream, WORDS, &words.join(" "))
            .await
            .is_err()
        {
            return false;
        }
        tokio::select! {
            biased;
            _ = self.stopped.changed() => false,
            answer = self.stream.read_u8() => matches!(answer, Ok(APPROVE)),
        }
    }

    async fn cancelled(&mut self) {
        // The command sends nothing except for its approval, so anything else
        // that arrives means that it has closed the request.
        tokio::select! {
            _ = self.stopped.changed() => {}
            _ = self.stream.read_u8() => {}
        }
    }
}

struct Saved {
    policy: Arc<Policy>,
    name: String,
}

impl Saved {
    fn wait(&self) -> Result<()> {
        match self
            .policy
            .lock()?
            .state
            .attempt_wait(Attempt::Shown, now())?
        {
            0 => Ok(()),
            minutes => Err(Ending::Limit(minutes)),
        }
    }
}

impl Store for Saved {
    fn count(&mut self) -> Result<()> {
        Ok(self
            .policy
            .lock()?
            .state
            .count_attempt(Attempt::Shown, now())?)
    }

    fn check(&mut self, key: &[u8; 32]) -> Result<()> {
        let owner = self.policy.lock()?;
        owner.state.check_peer(key, &self.name).map_err(conflict)
    }

    fn save(&mut self, key: &[u8; 32]) -> Result<bool> {
        self.policy
            .lock()?
            .save_peer(key, &self.name)
            .map_err(conflict)
    }
}

pub(super) fn conflict(error: &'static str) -> Ending {
    if error == crate::state::PEER_CONFLICT {
        Ending::Conflict
    } else {
        Ending::Failed(error)
    }
}

/// A limit that nothing can extend. This clock keeps counting while the computer
/// sleeps, and it does not follow changes to the time of day.
struct Deadline(Duration);

impl Deadline {
    #[cfg(target_os = "macos")]
    const CLOCK: ClockId = ClockId::CLOCK_MONOTONIC;
    #[cfg(target_os = "linux")]
    const CLOCK: ClockId = ClockId::CLOCK_BOOTTIME;

    fn clock() -> Duration {
        clock_gettime(Self::CLOCK)
            .expect("the system has this clock")
            .into()
    }

    fn after(window: Duration) -> Self {
        Self(Self::clock() + window)
    }

    fn check(&self) -> Result<()> {
        if Self::clock() < self.0 {
            return Ok(());
        }
        Err(Ending::Expired)
    }

    /// Timers do not run during sleep, so this looks at the clock again and again.
    async fn passed(&self) -> Ending {
        loop {
            if let Err(ending) = self.check() {
                return ending;
            }
            let left = self.0.saturating_sub(Self::clock());
            sleep(left.min(Duration::from_millis(250))).await;
        }
    }
}

/// Returns whether the other device was already saved, or `None` if the operator
/// has to choose a network first.
async fn attempt(
    identity: &SecretKey,
    bind: Option<IpAddr>,
    window: Duration,
    store: &mut Saved,
    owner: &mut Owner,
) -> Result<Option<bool>> {
    // A blocked operator should find out before anything else happens.
    store.wait()?;
    let Some(network) = choose(bind)? else {
        return Ok(None);
    };
    let key = SecretKey::generate();
    let local = key.public();
    let mut listener = Listener::bind(key, (network.address, 0).into())
        .await
        .map_err(|_| discovery::Error::Network)?;
    let result = async {
        let publish = publish(&network, local, listener.address());
        let (code, listing, mut announcement) = unless_cancelled(owner, publish).await?;
        // A problem with the network has cost nothing so far. From here on,
        // someone can guess, so the attempt has to count first.
        store.count()?;
        let text = Zeroizing::new(format!("{}{}", *code.text(), announcement.address()));
        send(&mut owner.stream, CODE, &text).await?;

        let deadline = Deadline::after(window);
        let (mut link, claim) = tokio::select! {
            biased;
            () = owner.cancelled() => Err(Ending::Cancelled),
            ending = deadline.passed() => Err(ending),
            error = announcement.serve() => Err(error.into()),
            claimed = reserve(&mut listener, &listing) => claimed,
        }?;
        // This device might have slept since the last look at the clock.
        let result = match deadline.check() {
            Ok(()) => {
                drop(announcement);
                listener.stop_accepting().await;
                host(
                    &mut link,
                    (local, identity),
                    (code, claim),
                    window,
                    store,
                    owner,
                )
                .await
            }
            Err(expired) => Err(expired),
        };
        close(&link.connection, result);
        result
    }
    .await;
    listener.close().await;
    result.map(Some)
}

/// Announces a code that nobody else on this network uses.
async fn publish(
    network: &Network,
    key: EndpointId,
    address: SocketAddr,
) -> Result<(Code, Listing, Announcement)> {
    const RANDOM: &str = "could not generate a code";
    for _ in 0..TRIES {
        let code = Code::generate().ok_or(RANDOM)?;
        // The tests for discovery use the other half of the numbers.
        #[cfg(test)]
        let code = std::iter::once(code)
            .chain(std::iter::from_fn(Code::generate))
            .find(|code| code.number()[1] >= b'5')
            .ok_or(RANDOM)?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| RANDOM)?;
        let listing = Listing {
            number: code.number(),
            id,
            // Only this device decides when the code expires, because the clocks
            // of two devices can disagree.
            expiry: now().unsigned_abs() + WINDOW.as_secs(),
            key: *key.as_bytes(),
        };
        match Announcement::start(network, Offer { listing, address }).await {
            Ok(announcement) => return Ok((code, listing, announcement)),
            Err(discovery::Error::Taken) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err("could not find an unused code on this network. Try again".into())
}

// Dropping any candidate except the winner closes its connection, whether it
// sent something else, nothing in time, or a claim that came second.
struct Candidate(Option<Connection>);

impl Drop for Candidate {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            connection.close(DONE.into(), b"");
        }
    }
}

impl Candidate {
    async fn claim(mut self, listing: Listing) -> Option<(Link, Claim)> {
        let connection = self.0.as_ref()?;
        connection.set_max_concurrent_bi_streams(1u32.into());
        let (send, mut recv) = connection.accept_bi().await.ok()?;
        let frame = read(connection, &mut recv).await.ok()?;
        let claim = Claim::read(&listing, &frame)?;
        let connection = self.0.take()?;
        Some((
            Link {
                connection,
                send,
                recv,
            },
            claim,
        ))
    }
}

/// Waits for the first valid claim. Anything else leaves the code unused.
async fn reserve(listener: &mut Listener, listing: &Listing) -> Result<(Link, Claim)> {
    let mut candidates = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(result) = candidates.join_next() => {
                if let Ok(Ok(Some(claimed))) = result {
                    return Ok(claimed);
                }
            }
            result = listener.accept() => match result {
                Ok(connection) => {
                    let candidate = Candidate(Some(connection));
                    if candidates.len() < CANDIDATES {
                        candidates.spawn(timeout(STEP, candidate.claim(*listing)));
                    }
                }
                Err(Error::Closed) => return Err(Ending::Lost),
                Err(_) => {}
            },
        }
    }
}

/// Runs the attempt on the one connection that claimed the code.
async fn host(
    link: &mut Link,
    (local, identity): (EndpointId, &SecretKey),
    (code, claim): (Code, Claim),
    window: Duration,
    store: &mut Saved,
    owner: &mut Owner,
) -> Result<bool> {
    let seed = Zeroizing::new(identity.to_bytes());
    let (exchange, frame) = Exchange::host(code, claim, link.channel(local)?, seed)?;
    let comparison = unless_cancelled(owner, link.exchange(exchange, frame)).await?;
    store.check(&comparison.peer())?;
    // The operators get the whole time, even for a code claimed at the last second.
    let deadline = Deadline::after(window);
    let approved = tokio::select! {
        biased;
        ending = deadline.passed() => Err(ending),
        approved = link.approve(comparison, true, owner) => approved,
    }?;
    deadline.check()?;
    link.save(approved, owner, store).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_deadline_passes_once_and_for_all() {
        let deadline = Deadline::after(Duration::from_millis(300));
        assert_eq!(deadline.check(), Ok(()));
        let passed = timeout(Duration::from_secs(5), deadline.passed());
        assert_eq!(passed.await, Ok(Ending::Expired));
        assert_eq!(deadline.check(), Err(Ending::Expired));
        // The system can only have been awake for a part of the time it has run.
        let awake = clock_gettime(ClockId::CLOCK_MONOTONIC).unwrap();
        assert!(Deadline::clock() >= Duration::from(awake));
    }
}
