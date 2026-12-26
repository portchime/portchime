use portchime::pairing::Ending;

pub(crate) fn pairing_failure(ending: Ending) -> &'static str {
    match ending {
        Ending::NotFound | Ending::Blocked => "NotFound",
        Ending::Ambiguous => "Ambiguous",
        Ending::WrongCode => "WrongCode",
        Ending::Cancelled => "Cancelled",
        Ending::CancelledLate => "CancelledLate",
        Ending::OtherCancelled => "OtherCancelled",
        Ending::Expired => "Expired",
        Ending::Limit(_) => "Limit",
        Ending::Lost | Ending::NoAnswer => "Lost",
        Ending::LostLate => "LostLate",
        Ending::Conflict => "Conflict",
        Ending::NotSaved => "NotSaved",
        Ending::OtherFailed => "OtherFailed",
        Ending::Unconfirmed => "Unconfirmed",
        Ending::Failed("invalid code") => "InvalidCode",
        Ending::Failed(_) => "PairingFailed",
    }
}
