use super::super::{
    Message, Phase, send,
    tests::{EXPECTED, INPUTS, REJECTIONS, bytes, compare, fixed, reference, through},
    wire,
};
use super::*;
use pakery_spake2::transcript::derive_key_schedule;

#[test]
fn the_password_and_every_session_key_match_the_reference() {
    let fields = observe::capture(|| {
        reference(compare);
    });
    assert!(observe::disabled());
    for name in [
        "password_salt",
        "scrypt",
        "scalar_input",
        "TT",
        "Ka",
        "KcA",
        "KcB",
        "Ke",
        "W",
    ] {
        assert!(fields[name].as_slice() == bytes(&EXPECTED[name]), "{name}");
    }
    // Inspect the bytes Pakery actually authenticated. RFC 9382 uses 64-bit
    // little-endian lengths here, even for the two Portchime identities.
    let mut tt = fields["TT"].as_slice();
    for name in ["identity_J", "identity_I", "pA", "pB", "K", "w"] {
        let len = u64::from_le_bytes(tt[..8].try_into().unwrap()) as usize;
        let (value, tail) = tt[8..].split_at(len);
        assert!(value == bytes(&EXPECTED[name]), "{name}");
        tt = tail;
    }
    assert!(tt.is_empty());
    assert_eq!(
        indices(&fields["W"]),
        serde_json::from_value::<[usize; 3]>(EXPECTED["indices"].clone()).unwrap()
    );
}

#[test]
fn a_changed_context_or_spake2_transcript_cannot_confirm() {
    let mut cases = 0;
    for group in ["contexts", "transcripts"] {
        for (name, change) in REJECTIONS[group].as_object().unwrap() {
            let (tt, aad) = if group == "contexts" {
                let altered = input(
                    b"confirmation",
                    &[
                        &bytes(&change["C"]),
                        &bytes(&EXPECTED["M_J"]),
                        &bytes(&EXPECTED["M_I"]),
                    ],
                );
                (bytes(&EXPECTED["TT"]), altered)
            } else {
                (
                    bytes(&change["TT"]),
                    Zeroizing::new(bytes(&EXPECTED["AAD"])),
                )
            };
            let output = derive_key_schedule::<Suite>(&Zeroizing::new(tt), &aad, true).unwrap();
            let altered = Pending(Role::J, output);
            let tag = altered.first().unwrap();
            assert!(*tag == fixed(&change["cA"]), "{name}");
            let (host, _, _) = reference(|| through(6));
            let frame = send(b"confirm", Role::J, &[tag]);
            assert_eq!(host.receive(&frame).err(), Some(Error::WrongCode), "{name}");
            cases += 1;
        }
    }
    assert_eq!(cases, 20);
}

#[test]
fn both_sides_bind_the_same_commitments_and_confirmations() {
    let (j, i, frame) = reference(|| through(7));
    let aad = input(
        b"confirmation",
        &[
            &bytes(&EXPECTED["C"]),
            &bytes(&EXPECTED["M_J"]),
            &bytes(&EXPECTED["M_I"]),
        ],
    );
    assert!(aad.as_slice() == bytes(&EXPECTED["AAD"]));
    let Message::Confirm(tag) = wire::receive(&frame, Role::I).unwrap() else {
        panic!()
    };
    assert!(*tag == fixed(&EXPECTED["cB"]));
    let Phase::Confirm(joiner, _, pending) = *j.phase else {
        panic!()
    };
    let Phase::Open(host, _, confirmed) = *i.phase else {
        panic!()
    };
    assert!(j.attempt.method.as_slice() == bytes(&EXPECTED["D"]));
    assert!(i.attempt.method == j.attempt.method);
    assert!(joiner.aad == aad && host.aad == aad);
    assert!(confirmed.tags == [fixed(&EXPECTED["cA"]), fixed(&EXPECTED["cB"])]);
    assert!(pending.confirm(tag).unwrap().tags == confirmed.tags);

    let (host, _, _) = reference(|| through(6));
    let Phase::Confirm(_, _, pending) = *host.phase else {
        panic!()
    };
    assert!(pending.first().is_err());
}

#[test]
fn the_mapping_rejects_zero_and_the_indices_keep_repeated_words() {
    assert!(reduce(&bytes(&INPUTS["zero_mapping"])).is_err());
    assert!(reduce(&[1; 47]).is_err());
    assert!(reduce(&[1; 49]).is_err());
    for (w, expected) in INPUTS["extraction"].as_object().unwrap() {
        let expected: [usize; 3] = serde_json::from_value(expected.clone()).unwrap();
        assert_eq!(indices(&hex::decode(w).unwrap()), expected);
    }
}
