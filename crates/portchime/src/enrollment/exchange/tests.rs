//! The reference draws are public test inputs. Only these tests read them.
//! The crate includes the real list and leaves the reference data out.

mod rejections;

use super::*;
use serde_json::Value;
use std::{cell::RefCell, collections::VecDeque, path::Path, sync::LazyLock};

fn data(name: &str) -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/enrollment/exchange/vectors");
    std::fs::read_to_string(dir.join(name)).unwrap()
}

pub(super) static INPUTS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(&data("inputs.json")).unwrap());
pub(super) static EXPECTED: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(&data("exchange.json")).unwrap());
pub(super) static REJECTIONS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(&data("rejections.json")).unwrap());
static SYNTHETIC: LazyLock<String> = LazyLock::new(|| data("synthetic.txt"));

pub(super) fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

pub(super) fn fixed<const N: usize>(value: &Value) -> [u8; N] {
    let mut raw = [0; N];
    hex::decode_to_slice(value.as_str().unwrap(), &mut raw).unwrap();
    raw
}

thread_local! {
    static DRAWS: RefCell<Option<VecDeque<&'static Value>>> = const { RefCell::new(None) };
}

pub(super) fn draw<const N: usize>() -> Option<Secret<N>> {
    DRAWS.with_borrow_mut(|queue| {
        let value = queue.as_mut()?.pop_front().expect("unexpected draw");
        Some(Secret::new(fixed(value).into()))
    })
}

pub(super) fn list() -> &'static str {
    if DRAWS.with_borrow(Option::is_some) {
        &SYNTHETIC
    } else {
        WORDS
    }
}

pub(super) fn reference<T>(run: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            DRAWS.set(None);
        }
    }
    let _reset = Reset;
    DRAWS.set(Some(VecDeque::from([
        &INPUTS["enrollment"],
        &INPUTS["I"]["nonce"],
        &INPUTS["J"]["nonce"],
        &INPUTS["J"]["draw"],
        &INPUTS["I"]["draw"],
    ])));
    run()
}

fn listing() -> Listing {
    Listing {
        number: *b"074",
        id: fixed(&INPUTS["id"]),
        expiry: INPUTS["expiry"].as_u64().unwrap(),
        key: fixed(&INPUTS["I"]["temporary"]),
    }
}

fn channel(role: Role) -> Channel {
    let [local, remote] = role.ordered(
        fixed(&INPUTS["J"]["temporary"]),
        fixed(&INPUTS["I"]["temporary"]),
    );
    Channel {
        local,
        remote,
        binding: fixed(&INPUTS["binding"]),
    }
}

fn code(name: &str) -> Code {
    Code::parse(INPUTS[name].as_str().unwrap()).unwrap()
}

fn seed(role: &str) -> Zeroizing<Key> {
    Zeroizing::new(fixed(&INPUTS[role]["seed"]))
}

fn baseline() -> &'static [Value] {
    EXPECTED["frames"]["JI/JI"].as_array().unwrap()
}

fn check_frame(index: usize, frame: &[u8], frames: &[Value]) {
    assert!(frame == bytes(&frames[index]), "frame {index}");
}

fn start(joining: Code) -> (Exchange, Exchange, Frame) {
    let listing = listing();
    let (joiner, claim) = Exchange::join(joining, &listing, channel(Role::J), seed("J")).unwrap();
    check_frame(0, &claim, baseline());
    let claim = Claim::read(&listing, &claim).unwrap();
    let (host, reserved) =
        Exchange::host(code("code"), claim, channel(Role::I), seed("I")).unwrap();
    if DRAWS.with_borrow(Option::is_some) {
        check_frame(1, &reserved, baseline());
    }
    (joiner, host, reserved)
}

fn reply(receiver: Exchange, frame: &[u8]) -> Result<(Exchange, Frame)> {
    let Step::Reply(next, sent) = receiver.receive(frame)? else {
        panic!("premature comparison")
    };
    Ok((next, sent))
}

// At each step the sender becomes the next receiver. Check every frame up
// to and including the one a rejection case will replace.
pub(super) fn through(index: usize) -> (Exchange, Exchange, Frame) {
    let (mut receiver, mut sender, mut frame) = start(code("code"));
    for n in 2..=index {
        let (next, sent) = reply(receiver, &frame).unwrap();
        check_frame(n, &sent, baseline());
        (receiver, sender, frame) = (sender, next, sent);
    }
    (receiver, sender, frame)
}

pub(super) fn compare() -> [Comparison; 2] {
    let (host, joiner, proof) = through(10);
    let Step::Compare(i, Some(last)) = host.receive(&proof).unwrap() else {
        panic!("missing host proof")
    };
    check_frame(11, &last, baseline());
    let Step::Compare(j, None) = joiner.receive(&last).unwrap() else {
        panic!("expected the joiner's comparison")
    };
    assert_eq!(j.peer(), fixed(&INPUTS["I"]["key"]));
    assert_eq!(i.peer(), fixed(&INPUTS["J"]["key"]));
    assert_eq!(j.words(), i.words());
    assert_eq!(
        j.words(),
        serde_json::from_value::<[String; 3]>(EXPECTED["words"].clone()).unwrap()
    );
    [j, i]
}

fn reorder<T>([a, b]: [T; 2], order: &str) -> [T; 2] {
    match order {
        "JI" => [a, b],
        "IJ" => [b, a],
        _ => panic!("unexpected schedule"),
    }
}

fn approve(devices: [Comparison; 2], order: &str, frames: &[Value]) -> [Approved; 2] {
    let [first, second] = reorder(devices, order);
    let (first, a) = first.approve().unwrap();
    check_frame(12, &a, frames);
    let (second, b) = second.receive(&a).unwrap().approve().unwrap();
    check_frame(13, &b, frames);
    let first = first.receive(&b).unwrap().finish().unwrap();
    let second = second.finish().unwrap();
    reorder([first, second], order)
}

#[test]
fn every_frame_matches_for_both_vote_and_save_orders() {
    let schedules = EXPECTED["frames"].as_object().unwrap();
    assert_eq!(schedules.len(), 4);
    for (schedule, values) in schedules {
        let (votes, saves) = schedule.split_once('/').unwrap();
        let frames = values.as_array().unwrap();
        assert_eq!(frames.len(), 16);
        assert_eq!(&frames[..12], &baseline()[..12]);
        let approved = approve(reference(compare), votes, frames);
        let [first, second] = reorder(approved, saves);
        let (first, a) = first.saved();
        let (second, b) = second.saved();
        check_frame(14, &a, frames);
        check_frame(15, &b, frames);
        first.confirm(&b).unwrap();
        second.confirm(&a).unwrap();
    }
}

#[test]
fn both_devices_use_the_shipped_list_with_fresh_draws() {
    let words: std::collections::HashSet<_> = WORDS.lines().collect();
    assert_eq!(words.len(), 2048);
    assert_eq!(WORDS.lines().count(), 2048);
    assert!(WORDS.ends_with('\n') && !WORDS.contains('\r'));
    assert!(
        words
            .iter()
            .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()))
    );
    // Two devices with different lists cannot pair, and it looks like a wrong
    // code. A released list may therefore only change along with the version.
    assert_eq!(
        (
            VERSION,
            hex::encode(transcript::hash(WORDS.as_bytes())).as_str()
        ),
        (
            2,
            "62e8130aeb93c1353610decc256f5350cddc06c7e309c757c21fec7b3f6848e7"
        )
    );

    let (mut j, mut i, mut frame) = start(code("code"));
    for _ in 0..4 {
        (j, frame) = reply(j, &frame).unwrap();
        (i, frame) = reply(i, &frame).unwrap();
    }
    let (j, proof) = reply(j, &frame).unwrap();
    let Step::Compare(i, Some(last)) = i.receive(&proof).unwrap() else {
        panic!()
    };
    let Step::Compare(j, None) = j.receive(&last).unwrap() else {
        panic!()
    };
    assert_eq!(j.words(), i.words());
    assert!(j.words().iter().all(|w| words.contains(w)));
    let (j, a) = j.approve().unwrap();
    let (i, b) = i.approve().unwrap();
    assert!(!j.is_complete());
    let j = j.receive(&b).unwrap();
    assert!(j.is_complete());
    let j = j.finish().unwrap();
    let i = i.receive(&a).unwrap().finish().unwrap();
    assert_eq!(j.peer(), fixed(&INPUTS["I"]["key"]));
    assert_eq!(i.peer(), fixed(&INPUTS["J"]["key"]));
    let (j, a) = j.saved();
    let (i, b) = i.saved();
    j.confirm(&b).unwrap();
    i.confirm(&a).unwrap();
}

#[test]
fn nothing_after_the_claim_repeats_in_another_attempt() {
    // Everything that goes into the two attempts is the same, except for the
    // random values. Each kind has a frame that would otherwise repeat.
    let attempt = || {
        let (mut receiver, mut sender, mut frame) = start(code("code"));
        let mut frames = vec![frame.clone()];
        for _ in 2..=10 {
            let (next, sent) = reply(receiver, &frame).unwrap();
            frames.push(sent.clone());
            (receiver, sender, frame) = (sender, next, sent);
        }
        frames
    };
    for (n, (a, b)) in attempt().iter().zip(&attempt()).enumerate() {
        assert!(a != b, "frame {}", n + 1);
    }
}

#[test]
fn the_proof_votes_and_save_cover_the_expected_inputs() {
    let (_, j, _) = reference(|| through(10));
    let Phase::Prove(statement, _) = *j.phase else {
        panic!()
    };
    assert!(statement.transcript == fixed(&EXPECTED["T"]));
    assert!(statement.encoded.as_slice() == bytes(&EXPECTED["R"]));
    let [j, i] = approve(reference(compare), "JI", baseline());
    for (device, role) in [(j, Role::J), (i, Role::I)] {
        let (_, frame) = device.saved();
        let Message::Saved(id, evidence, binding, _) = wire::receive(&frame, role).unwrap() else {
            panic!()
        };
        assert_eq!(*id, fixed(&INPUTS["enrollment"]));
        assert_eq!(*evidence, fixed(&EXPECTED["Q"]));
        assert_eq!(*binding, fixed(&EXPECTED["U"]));
    }
}
