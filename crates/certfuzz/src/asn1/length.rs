// SPDX-License-Identifier: Apache-2.0
//! Length forms and length-octet encoding (X.690 8.1.3).

/// How the length octets are written.
///
/// Every value is encodable. A long form whose length-of-length would not
/// fit in the initial octet is clamped to 127 length octets, which makes the
/// initial octet `0xFF`, the value X.690 8.1.3.5 c) reserves; that is how
/// the reserved value is produced. Larger requests are not representable
/// here and need `Body::Raw`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LengthForm {
    /// Short form up to 127, minimal long form above (DER).
    #[default]
    Minimal,
    /// Long form with `max(octets, needed)` length octets (extra octets are
    /// leading zeros), clamped to 127.
    Long {
        /// Requested number of length octets.
        octets: u8,
    },
    /// Initial octet `0x80`; the two end-of-contents zero octets follow the
    /// contents iff `eoc`.
    Indefinite {
        /// Whether end-of-contents octets are emitted.
        eoc: bool,
    },
    /// Declares this length whatever the actual contents length is,
    /// written in the minimal definite form.
    Declared(u64),
}

/// Largest number of length octets one initial octet can announce.
const MAX_LENGTH_OCTETS: u8 = 127;

fn needed_octets(value: u64) -> u8 {
    let n = value
        .to_be_bytes()
        .iter()
        .skip_while(|b| **b == 0)
        .count()
        .max(1);
    u8::try_from(n).unwrap_or(8)
}

fn long_octets(value: u64, requested: u8) -> u8 {
    requested.max(needed_octets(value)).min(MAX_LENGTH_OCTETS)
}

impl LengthForm {
    /// Number of length octets for contents of `contents_len` octets.
    pub(super) fn len(self, contents_len: u64) -> usize {
        match self {
            LengthForm::Minimal => minimal_len(contents_len),
            LengthForm::Long { octets } => 1 + usize::from(long_octets(contents_len, octets)),
            LengthForm::Indefinite { .. } => 1,
            LengthForm::Declared(n) => minimal_len(n),
        }
    }

    /// Appends the length octets for contents of `contents_len` octets.
    pub(super) fn write(self, contents_len: u64, out: &mut Vec<u8>) {
        match self {
            LengthForm::Minimal => write_minimal(contents_len, out),
            LengthForm::Long { octets } => {
                write_long(contents_len, long_octets(contents_len, octets), out);
            }
            LengthForm::Indefinite { .. } => out.push(0x80),
            LengthForm::Declared(n) => write_minimal(n, out),
        }
    }

    /// Number of end-of-contents octets that follow the contents.
    pub(super) fn trailer_len(self) -> usize {
        match self {
            LengthForm::Indefinite { eoc: true } => 2,
            _ => 0,
        }
    }

    /// Appends the end-of-contents octets, if any.
    pub(super) fn write_trailer(self, out: &mut Vec<u8>) {
        out.extend(std::iter::repeat_n(0, self.trailer_len()));
    }
}

fn minimal_len(value: u64) -> usize {
    if value < 128 {
        1
    } else {
        1 + usize::from(needed_octets(value))
    }
}

fn write_minimal(value: u64, out: &mut Vec<u8>) {
    if value < 128 {
        out.push(value.to_be_bytes()[7]);
    } else {
        write_long(value, needed_octets(value), out);
    }
}

fn write_long(value: u64, octets: u8, out: &mut Vec<u8>) {
    out.push(0x80 | octets);
    let octets = usize::from(octets);
    out.extend(std::iter::repeat_n(0, octets.saturating_sub(8)));
    out.extend(
        value
            .to_be_bytes()
            .iter()
            .skip(8usize.saturating_sub(octets)),
    );
}
