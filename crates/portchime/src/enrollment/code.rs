//! The ten digits that one operator reads from the host and types on the other
//! device.

use super::Secret;

/// Three public digits that find the host, six secret ones, and a check digit.
pub(crate) struct Code(Secret<10>);

impl Code {
    /// `None` means that the system could not supply random digits.
    // Only a computer shows a code.
    #[cfg(any(feature = "desktop", test))]
    pub fn generate() -> Option<Self> {
        let mut digits = Secret::new([b'0'; 10].into());
        // Local discovery uses 000 to 099. Discard the last six byte values
        // so that each decimal digit has exactly 25 possible draws.
        for digit in &mut digits[1..9] {
            loop {
                getrandom::fill(std::slice::from_mut(digit)).ok()?;
                if *digit < 250 {
                    *digit = b'0' + *digit % 10;
                    break;
                }
            }
        }
        digits[9] = check_digit(digits.first_chunk().unwrap());
        Some(Self(digits))
    }

    /// Spaces are ignored. A typing mistake usually fails the check digit here,
    /// before anything leaves the device and without using up an attempt.
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > 64 {
            return None;
        }
        let mut bytes = text.bytes().filter(|&b| b != b' ');
        let mut digits = Secret::new([0; 10].into());
        for digit in digits.iter_mut() {
            *digit = bytes.next().filter(u8::is_ascii_digit)?;
        }
        if bytes.next().is_some()
            || digits[0] != b'0'
            || digits[9] != check_digit(digits.first_chunk().unwrap())
        {
            return None;
        }
        Some(Self(digits))
    }

    /// The only digits that may ever be published.
    pub fn number(&self) -> [u8; 3] {
        *self.0.first_chunk().unwrap()
    }

    pub(super) fn secret(&self) -> &[u8; 6] {
        self.0[3..9].try_into().unwrap()
    }

    /// Grouped for reading aloud, for example `074 538 0261`.
    #[cfg(any(feature = "desktop", test))]
    pub fn text(&self) -> zeroize::Zeroizing<String> {
        let mut text = zeroize::Zeroizing::new(String::with_capacity(12));
        for (i, &digit) in self.0.iter().enumerate() {
            if matches!(i, 3 | 6) {
                text.push(' ');
            }
            text.push(char::from(digit));
        }
        text
    }
}

// Luhn doubles every other digit, starting immediately left of the check digit.
fn check_digit(digits: &[u8; 9]) -> u8 {
    let mut sum = 0;
    for (i, byte) in digits.iter().enumerate() {
        let digit = byte - b'0';
        let value = if i % 2 == 0 { 2 * digit } else { digit };
        sum += if value > 9 { value - 9 } else { value };
    }
    b'0' + (10 - sum % 10) % 10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_preserves_leading_zeros_in_both_parts() {
        let code = Code::parse(" 074 001234 9 ").unwrap();
        assert_eq!(code.number(), *b"074");
        assert_eq!(code.secret(), b"001234");
        assert_eq!(code.text().as_str(), "074 001 2349");
        assert_eq!(
            Code::parse("0745380261").unwrap().text().as_str(),
            "074 538 0261"
        );
        assert!(Code::parse("0999999998").is_some());
        assert!(Code::parse(&format!("{:64}", "0000000000")).is_some());
        assert!(Code::parse(&format!("{:65}", "0000000000")).is_none());
    }

    #[test]
    fn only_ten_ascii_digits_with_a_local_number_and_check_digit_are_valid() {
        for text in [
            "",
            "000000000",
            "00000000000",
            "0000000001",
            "000000000\u{ff10}",
            "0000000000\n",
            "000\t0000000",
            "000-000-0000",
            "1000000008",
        ] {
            assert!(Code::parse(text).is_none());
        }
        for i in 0..10 {
            let mut changed = *b"0745380261";
            changed[i] = b'0' + (changed[i] - b'0' + 1) % 10;
            assert!(Code::parse(std::str::from_utf8(&changed).unwrap()).is_none());
        }
    }

    #[test]
    fn generated_codes_can_be_typed_as_shown_and_use_every_digit() {
        let mut seen = [[false; 10]; 10];
        for _ in 0..1000 {
            let code = Code::generate().unwrap();
            let copy = Code::parse(&code.text()).unwrap();
            assert!(copy.0 == code.0);
            for (place, digit) in seen.iter_mut().zip(code.0.iter()) {
                place[usize::from(digit - b'0')] = true;
            }
        }
        // The first digit is always zero. A digit that is missing from any
        // other place by chance is far less likely than a hardware error.
        assert!(seen[1..].iter().flatten().all(|&used| used));
    }
}
