use super::*;

#[test]
fn neither_side_accepts_a_share_before_both_commitments_or_an_opening_before_both_confirmations() {
    for (name, first) in [
        ("order.share_before_both_commits", 2),
        ("order.early_open", 6),
    ] {
        let cases = REJECTIONS["frames"][name].as_array().unwrap();
        assert_eq!(cases.len(), 2);
        for (offset, case) in cases.iter().enumerate() {
            let index = first + offset;
            assert_eq!(case["index"], index);
            // This is the same sender's genuine next frame, one round early.
            assert_eq!(case["frame"], baseline()[index + 2]);
            let (receiver, _, _) = reference(|| through(index));
            assert_eq!(
                receiver.receive(&bytes(&case["frame"])).err(),
                Some(Error::Rejected)
            );
        }
    }
}

#[test]
fn different_digits_stop_at_the_first_confirmation() {
    let (mut j, mut i, mut frame) = start(code("other_code"));
    for _ in 0..2 {
        (j, frame) = reply(j, &frame).unwrap();
        (i, frame) = reply(i, &frame).unwrap();
    }
    let (_, confirmation) = reply(j, &frame).unwrap();
    assert!(matches!(
        wire::receive(&confirmation, Role::J),
        Ok(Message::Confirm(_))
    ));
    assert_eq!(i.receive(&confirmation).err(), Some(Error::WrongCode));
}

fn changed_commitment(index: usize, change: &Value) {
    let (mut receiver, mut sender, _) = through(index);
    let mut frame = bytes(&change["frame"]);
    for n in index + 1..=6 {
        let (next, sent) = reply(receiver, &frame).unwrap();
        if n == 6 {
            let Message::Confirm(tag) = wire::receive(&sent, Role::J).unwrap() else {
                panic!("expected a confirmation")
            };
            // Only the recipient of the altered commitment sees a different
            // transcript, so either side can still have the original tag.
            assert!(*tag == fixed(&change["sent_cA"]));
            assert!(*tag != fixed(&change["expected_cA"]));
        } else {
            check_frame(n, &sent, baseline());
        }
        (receiver, sender, frame) = (sender, next, sent.to_vec());
    }
    assert_eq!(receiver.receive(&frame).err(), Some(Error::WrongCode));
}

fn changed_vote(index: usize, frame: &[u8]) {
    let [mut j, mut i] = compare();
    let first = j.approve().unwrap();
    check_frame(12, &first, baseline());
    let mut receiver = if index == 12 {
        i
    } else {
        i.receive(&first).unwrap();
        check_frame(13, &i.approve().unwrap(), baseline());
        j
    };
    assert_eq!(receiver.receive(frame), Err(Error::Rejected));
    assert_eq!(
        receiver.receive(&bytes(&baseline()[index])),
        Err(Error::Rejected)
    );
    assert!(receiver.approve().is_err());
    assert!(receiver.finish().is_err());
}

fn changed_save(index: usize, frame: &[u8]) {
    let [j, i] = approve(compare(), "JI", baseline());
    let first = j.saved().unwrap();
    let second = i.saved().unwrap();
    check_frame(14, &first, baseline());
    check_frame(15, &second, baseline());
    if index == 14 {
        assert_eq!(i.confirm(frame), Err(Error::Rejected));
    } else {
        i.confirm(&first).unwrap();
        assert_eq!(j.confirm(frame), Err(Error::Rejected));
    }
}

fn reject(name: &str, change: &Value) {
    let index = change["index"].as_u64().unwrap() as usize;
    let frame = bytes(&change["frame"]);
    assert!(frame != bytes(&baseline()[index]), "{name}");
    match index {
        0 => assert!(!claims(&listing(), &frame), "{name}"),
        2 | 3 if name.starts_with("commitment.") => changed_commitment(index, change),
        1..=10 => {
            let (receiver, _, _) = through(index);
            let error = if name.starts_with("confirm_") {
                Error::WrongCode
            } else {
                Error::Rejected
            };
            assert_eq!(
                receiver.receive(&frame).err(),
                Some(error),
                "{name} at {index}"
            );
        }
        11 => {
            let (host, joiner, proof) = through(10);
            let Step::Compare(_, Some(last)) = host.receive(&proof).unwrap() else {
                panic!()
            };
            check_frame(11, &last, baseline());
            assert_eq!(
                joiner.receive(&frame).err(),
                Some(Error::Rejected),
                "{name}"
            );
        }
        12 | 13 => changed_vote(index, &frame),
        14 | 15 => changed_save(index, &frame),
        _ => panic!("invalid frame index"),
    }
}

#[test]
fn changed_frames_stop_at_the_specified_step() {
    let mut count = 0;
    for (name, cases) in REJECTIONS["frames"].as_object().unwrap() {
        for change in cases.as_array().unwrap() {
            reference(|| reject(name, change));
            count += 1;
        }
    }
    assert_eq!(count, 114);
    let reissued = Listing::decode(&fixed(&REJECTIONS["reissued"])).unwrap();
    assert!(!claims(&reissued, &bytes(&baseline()[0])));
}

#[test]
fn the_frame_length_and_each_field_are_exact() {
    for (n, value) in baseline().iter().enumerate() {
        let role = if n % 2 == 0 { Role::J } else { Role::I };
        let accepts = |packet: &[u8]| {
            if n == 0 {
                claims(&listing(), packet)
            } else {
                wire::receive(packet, role).is_ok()
            }
        };
        let mut frame = bytes(value);
        assert!(accepts(&frame));
        for size in 0..frame.len() {
            assert!(!accepts(&frame[..size]));
        }
        assert!(wire::receive(&frame, role.other()).is_err());
        frame[4] ^= 1;
        assert!(!accepts(&frame));
        frame[4] ^= 1;
        frame.extend_from_slice(&[0, 0]);
        assert!(!accepts(&frame));
        let length = (frame.len() - 2) as u16;
        frame[..2].copy_from_slice(&length.to_be_bytes());
        assert!(!accepts(&frame));
    }
}

#[test]
fn an_attempt_needs_two_distinct_temporary_keys_and_the_listed_host() {
    for role in [Role::J, Role::I] {
        let check = |channel, listing: &Listing| {
            let result = match role {
                Role::J => Exchange::join(code("code"), listing, channel, seed("J")),
                Role::I => Exchange::host(code("code"), listing, channel, seed("I")),
            };
            assert_eq!(result.err(), Some(Error::Rejected));
        };
        let mut wrong = listing();
        wrong.number = *b"075";
        check(channel(role), &wrong);
        wrong = listing();
        wrong.key = fixed(&INPUTS["J"]["temporary"]);
        check(channel(role), &wrong);
        let permanent = if role == Role::J {
            &INPUTS["J"]["key"]
        } else {
            &INPUTS["I"]["key"]
        };
        for key in [[0; 32], [0xff; 32], listing().key, fixed(permanent)] {
            let mut ch = channel(role);
            match role {
                Role::J => ch.local = key,
                Role::I => ch.remote = key,
            }
            check(ch, &listing());
        }
    }
    let (j, _, _) = start(code("code"));
    let id = listing().id;
    assert_eq!(
        j.receive(&send(b"reserved", Role::I, &[&id, &id])).err(),
        Some(Error::Rejected)
    );
}

#[test]
fn a_missing_or_repeated_vote_prevents_completion() {
    let [mut j, mut i] = reference(compare);
    let vote = j.approve().unwrap();
    i.receive(&vote).unwrap();
    assert!(i.finish().is_err());
    assert!(j.finish().is_err());

    let [mut j, mut i] = reference(compare);
    let a = j.approve().unwrap();
    let b = i.approve().unwrap();
    j.receive(&b).unwrap();
    i.receive(&a).unwrap();
    assert!(j.approve().is_err());
    assert!(i.receive(&a).is_err());
    assert!(j.finish().is_err());
    assert!(i.finish().is_err());
}

#[test]
fn a_save_is_sent_once_and_has_no_route() {
    let [j, i] = approve(reference(compare), "JI", baseline());
    let first = j.saved().unwrap();
    let mut second = i.saved().unwrap();
    assert!(i.saved().is_err());
    assert!(i.confirm(&first).is_err());
    // A syntactically valid IPv4 route is still outside this exchange.
    second.pop();
    second.extend_from_slice(&[7, 4, 192, 0, 2, 1, 1, 1]);
    let length = (second.len() - 2) as u16;
    second[..2].copy_from_slice(&length.to_be_bytes());
    assert!(j.confirm(&second).is_err());
}

#[test]
fn a_valid_opening_cannot_pair_a_device_with_itself() {
    let listing = listing();
    let (mut j, claim) =
        Exchange::join(code("code"), &listing, channel(Role::J), seed("J")).unwrap();
    assert!(claims(&listing, &claim));
    let (mut i, mut frame) =
        Exchange::host(code("code"), &listing, channel(Role::I), seed("J")).unwrap();
    for _ in 0..3 {
        (j, frame) = reply(j, &frame).unwrap();
        (i, frame) = reply(i, &frame).unwrap();
    }
    let (_, opening) = reply(j, &frame).unwrap();
    assert!(matches!(
        wire::receive(&opening, Role::J),
        Ok(Message::Open(..))
    ));
    assert_eq!(i.receive(&opening).err(), Some(Error::Rejected));
}

#[test]
fn permanent_and_temporary_keys_require_full_point_validation() {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};

    for (n, low) in EIGHT_TORSION.iter().enumerate() {
        assert!(transcript::validate(low.compress().as_bytes()).is_err());
        let key = (ED25519_BASEPOINT_POINT + low).compress();
        assert_eq!(transcript::validate(key.as_bytes()).is_ok(), n == 0);
    }
    let mut out_of_range = [0xff; 32];
    out_of_range[0] = 0xed;
    out_of_range[31] = 0x7f;
    assert!(transcript::validate(&out_of_range).is_err());
}
