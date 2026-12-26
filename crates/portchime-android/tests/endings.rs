// Exercise the same mapping as JNI in the workspace's client tests without
// loading the Android runtime or bringing networking into the default tests.
#[path = "../src/ending.rs"]
mod ending;

use portchime::pairing::Ending;

#[test]
fn pairing_endings_reach_the_corresponding_kotlin_failures() {
    for (ending, failure) in [
        (Ending::NotFound, "NotFound"),
        (Ending::Blocked, "NotFound"),
        (Ending::Ambiguous, "Ambiguous"),
        (Ending::WrongCode, "WrongCode"),
        (Ending::Cancelled, "Cancelled"),
        (Ending::CancelledLate, "CancelledLate"),
        (Ending::OtherCancelled, "OtherCancelled"),
        (Ending::Expired, "Expired"),
        (Ending::Limit(1), "Limit"),
        (Ending::Lost, "Lost"),
        (Ending::NoAnswer, "Lost"),
        (Ending::LostLate, "LostLate"),
        (Ending::Conflict, "Conflict"),
        (Ending::NotSaved, "NotSaved"),
        (Ending::OtherFailed, "OtherFailed"),
        (Ending::Unconfirmed, "Unconfirmed"),
        (Ending::Failed("invalid code"), "InvalidCode"),
        (Ending::Failed("private text"), "PairingFailed"),
    ] {
        assert_eq!(ending::pairing_failure(ending), failure, "{ending:?}");
    }
}
