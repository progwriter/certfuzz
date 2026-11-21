// SPDX-License-Identifier: Apache-2.0
//! The on-disk choice format, version 1: the replay contract.
//!
//! Binary, little-endian:
//!
//! ```text
//! "CFCS" | u16 version (1) | uleb128 count | count x (u8 kind | payload)
//!   kind 0 Integer: uleb128 value
//!   kind 1 Boolean: u8, 0 or 1
//!   kind 2 Bytes:   uleb128 length | bytes
//! ```
//!
//! The decoders are strict (one encoding per sequence: no trailing bytes,
//! no non-minimal numbers) and bounded by [`DecodeLimits`] checked before
//! anything is allocated; they return errors and never panic. Constraints
//! are not stored; the generator supplies them on replay.
//!
//! The text form is one choice per line after a `certfuzz choices v1`
//! header: `i <decimal>`, `b 0` or `b 1`, `x <lowercase hex>` (a bare `x`
//! is the empty string). It has no comments or blank lines, and every line
//! must be exactly as the writer would emit it, except that the last line
//! may omit its newline.

use super::choice::Choice;

/// The format version this module reads and writes.
pub const FORMAT_VERSION: u16 = 1;

const MAGIC: &[u8; 4] = b"CFCS";
const TEXT_HEADER: &str = "certfuzz choices v1";
const TAG_INTEGER: u8 = 0;
const TAG_BOOLEAN: u8 = 1;
const TAG_BYTES: u8 = 2;

/// Bounds a decoder enforces on untrusted input.
///
/// The defaults are looser than those of [`Budget`](super::Budget) (16 MiB
/// of bytes against 1 MiB) on purpose: decoding bounds what a file may make
/// the process read, the budget bounds what a generator may build. A
/// sequence that decodes can therefore still overrun when replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Most choices accepted.
    pub max_choices: usize,
    /// Most bytes accepted in [`Choice::Bytes`] payloads, summed.
    pub max_bytes: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_choices: 1 << 20,
            max_bytes: 1 << 24,
        }
    }
}

/// Why binary input is not a valid choice sequence.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The input does not start with `CFCS`.
    #[error("not a certfuzz choice sequence (bad magic)")]
    BadMagic,
    /// A version this decoder does not know.
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u16),
    /// The input ends before the sequence does.
    #[error("offset {offset}: unexpected end of input")]
    Truncated {
        /// Where more input was needed.
        offset: usize,
    },
    /// A number with redundant leading zero groups.
    #[error("offset {offset}: non-minimal number")]
    NonMinimalNumber {
        /// Where the number starts.
        offset: usize,
    },
    /// A number above `u64::MAX`.
    #[error("offset {offset}: number does not fit in 64 bits")]
    NumberOverflow {
        /// Where the number starts.
        offset: usize,
    },
    /// A kind tag that is not 0, 1 or 2.
    #[error("offset {offset}: unknown choice kind {tag}")]
    UnknownKind {
        /// Where the tag is.
        offset: usize,
        /// The tag.
        tag: u8,
    },
    /// A boolean byte other than 0 or 1.
    #[error("offset {offset}: invalid boolean {value}")]
    InvalidBoolean {
        /// Where the byte is.
        offset: usize,
        /// The byte.
        value: u8,
    },
    /// More choices than [`DecodeLimits::max_choices`].
    #[error("more than {limit} choices")]
    TooManyChoices {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// More payload bytes than [`DecodeLimits::max_bytes`].
    #[error("more than {limit} bytes of payload")]
    TooManyBytes {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// Input after the last choice.
    #[error("offset {offset}: trailing bytes")]
    TrailingBytes {
        /// Where the extra input starts.
        offset: usize,
    },
}

/// Encodes `choices` in the binary form.
#[must_use]
pub fn encode_binary(choices: &[Choice]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    write_uleb128(&mut out, to_u64(choices.len()));
    for choice in choices {
        match choice {
            Choice::Integer(v) => {
                out.push(TAG_INTEGER);
                write_uleb128(&mut out, *v);
            }
            Choice::Boolean(v) => {
                out.push(TAG_BOOLEAN);
                out.push(u8::from(*v));
            }
            Choice::Bytes(b) => {
                out.push(TAG_BYTES);
                write_uleb128(&mut out, to_u64(b.len()));
                out.extend_from_slice(b);
            }
        }
    }
    out
}

/// Decodes the binary form. See the module documentation for what is
/// rejected.
///
/// # Errors
///
/// A [`DecodeError`] describing the first problem found.
pub fn decode_binary(data: &[u8], limits: &DecodeLimits) -> Result<Vec<Choice>, DecodeError> {
    let mut r = Reader { data, pos: 0 };
    let magic = r.take(MAGIC.len())?;
    if magic != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    let version = r.take(2)?;
    let version = u16::from_le_bytes([version[0], version[1]]);
    if version != FORMAT_VERSION {
        return Err(DecodeError::UnsupportedVersion(version));
    }
    let count = r.uleb128()?;
    if count > to_u64(limits.max_choices) {
        return Err(DecodeError::TooManyChoices {
            limit: limits.max_choices,
        });
    }
    // Every choice takes at least two bytes, so this also bounds the
    // allocation by the input size.
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    if count > r.remaining() / 2 {
        return Err(DecodeError::Truncated { offset: data.len() });
    }
    let mut choices = Vec::with_capacity(count);
    let mut total_bytes = 0_usize;
    for _ in 0..count {
        let tag_at = r.pos;
        let choice = match r.byte()? {
            TAG_INTEGER => Choice::Integer(r.uleb128()?),
            TAG_BOOLEAN => {
                let at = r.pos;
                match r.byte()? {
                    0 => Choice::Boolean(false),
                    1 => Choice::Boolean(true),
                    value => return Err(DecodeError::InvalidBoolean { offset: at, value }),
                }
            }
            TAG_BYTES => {
                let len = r.uleb128()?;
                if len > to_u64(limits.max_bytes.saturating_sub(total_bytes)) {
                    return Err(DecodeError::TooManyBytes {
                        limit: limits.max_bytes,
                    });
                }
                // Within the byte limit, so it fits in usize.
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                total_bytes += len;
                Choice::Bytes(r.take(len)?.to_vec())
            }
            tag => {
                return Err(DecodeError::UnknownKind {
                    offset: tag_at,
                    tag,
                });
            }
        };
        choices.push(choice);
    }
    if r.remaining() > 0 {
        return Err(DecodeError::TrailingBytes { offset: r.pos });
    }
    Ok(choices)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.remaining() {
            return Err(DecodeError::Truncated {
                offset: self.data.len(),
            });
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    /// A minimal unsigned LEB128 number of at most 64 bits.
    fn uleb128(&mut self) -> Result<u64, DecodeError> {
        let start = self.pos;
        let mut value = 0_u64;
        for i in 0..10_u32 {
            let b = self.byte()?;
            let group = u64::from(b & 0x7f);
            if i == 9 && group > 1 {
                return Err(DecodeError::NumberOverflow { offset: start });
            }
            value |= group << (7 * i);
            if b & 0x80 == 0 {
                if i > 0 && group == 0 {
                    return Err(DecodeError::NonMinimalNumber { offset: start });
                }
                return Ok(value);
            }
        }
        Err(DecodeError::NumberOverflow { offset: start })
    }
}

fn write_uleb128(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let low = u8::try_from(v & 0x7f).unwrap_or(0x7f);
        v >>= 7;
        if v == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// `usize` is at most 64 bits on every supported target.
fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// What is wrong with one line of the text form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextErrorKind {
    /// The first line is not `certfuzz choices v1`.
    #[error("expected header \"certfuzz choices v1\"")]
    BadHeader,
    /// An empty line.
    #[error("empty line")]
    EmptyLine,
    /// The line does not start with `i `, `b ` or `x`.
    #[error("unknown choice kind")]
    UnknownKind,
    /// Not a canonical decimal number that fits in 64 bits.
    #[error("invalid integer")]
    InvalidInteger,
    /// Not `0` or `1`.
    #[error("invalid boolean")]
    InvalidBoolean,
    /// Not an even number of lowercase hex digits.
    #[error("invalid hex")]
    InvalidHex,
    /// More choices than [`DecodeLimits::max_choices`].
    #[error("too many choices")]
    TooManyChoices,
    /// More payload bytes than [`DecodeLimits::max_bytes`].
    #[error("too many bytes of payload")]
    TooManyBytes,
}

/// A problem in the text form, with its 1-based line number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {kind}")]
pub struct TextError {
    /// The line, counting from 1.
    pub line: usize,
    /// What is wrong with it.
    pub kind: TextErrorKind,
}

/// Encodes `choices` in the text form.
#[must_use]
pub fn encode_text(choices: &[Choice]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::from(TEXT_HEADER);
    out.push('\n');
    for choice in choices {
        match choice {
            Choice::Integer(v) => {
                out.push_str("i ");
                out.push_str(&v.to_string());
            }
            Choice::Boolean(v) => out.push_str(if *v { "b 1" } else { "b 0" }),
            Choice::Bytes(b) => {
                out.push('x');
                if !b.is_empty() {
                    out.push(' ');
                }
                for byte in b {
                    out.push(char::from(HEX[usize::from(byte >> 4)]));
                    out.push(char::from(HEX[usize::from(byte & 0xf)]));
                }
            }
        }
        out.push('\n');
    }
    out
}

/// Parses the text form. This format is certfuzz's own and trivial, so it
/// is parsed by hand.
///
/// # Errors
///
/// A [`TextError`] for the first bad line.
pub fn parse_text(text: &str, limits: &DecodeLimits) -> Result<Vec<Choice>, TextError> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = body.split('\n').enumerate().map(|(i, l)| (i + 1, l));
    let err = |line, kind| Err(TextError { line, kind });
    match lines.next() {
        Some((_, TEXT_HEADER)) => {}
        _ => return err(1, TextErrorKind::BadHeader),
    }
    let mut choices = Vec::new();
    let mut total_bytes = 0_usize;
    for (n, line) in lines {
        if choices.len() >= limits.max_choices {
            return err(n, TextErrorKind::TooManyChoices);
        }
        let choice = match line.split_once(' ') {
            _ if line.is_empty() => return err(n, TextErrorKind::EmptyLine),
            None if line == "x" => Choice::Bytes(Vec::new()),
            Some(("i", digits)) => match parse_decimal(digits) {
                Some(v) => Choice::Integer(v),
                None => return err(n, TextErrorKind::InvalidInteger),
            },
            Some(("b", "0")) => Choice::Boolean(false),
            Some(("b", "1")) => Choice::Boolean(true),
            Some(("b", _)) => return err(n, TextErrorKind::InvalidBoolean),
            Some(("x", hex)) => {
                if hex.len() / 2 > limits.max_bytes.saturating_sub(total_bytes) {
                    return err(n, TextErrorKind::TooManyBytes);
                }
                match parse_hex(hex) {
                    Some(bytes) if !bytes.is_empty() => {
                        total_bytes += bytes.len();
                        Choice::Bytes(bytes)
                    }
                    _ => return err(n, TextErrorKind::InvalidHex),
                }
            }
            _ => return err(n, TextErrorKind::UnknownKind),
        };
        choices.push(choice);
    }
    Ok(choices)
}

/// A decimal `u64` with no sign, no leading zeros and no whitespace.
fn parse_decimal(s: &str) -> Option<u64> {
    let canonical = !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'));
    if canonical { s.parse().ok() } else { None }
}

/// Lowercase hex pairs.
fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::rng::Rng;
    use super::*;

    fn len_u64<T>(s: &[T]) -> u64 {
        u64::try_from(s.len()).expect("a slice length fits in u64")
    }

    fn sample() -> Vec<Choice> {
        vec![
            Choice::Integer(300),
            Choice::Boolean(true),
            Choice::Bytes(vec![0xab, 0xcd]),
        ]
    }

    fn rich() -> Vec<Choice> {
        vec![
            Choice::Integer(0),
            Choice::Integer(127),
            Choice::Integer(128),
            Choice::Integer(u64::MAX),
            Choice::Boolean(false),
            Choice::Boolean(true),
            Choice::Bytes(vec![]),
            Choice::Bytes((0..=255).collect()),
        ]
    }

    fn limits() -> DecodeLimits {
        DecodeLimits::default()
    }

    fn decode(data: &[u8]) -> Result<Vec<Choice>, DecodeError> {
        decode_binary(data, &limits())
    }

    #[test]
    fn binary_golden_vectors() {
        assert_eq!(encode_binary(&[]), b"CFCS\x01\x00\x00");
        assert_eq!(
            encode_binary(&sample()),
            b"CFCS\x01\x00\x03\x00\xac\x02\x01\x01\x02\x02\xab\xcd"
        );
        assert_eq!(
            encode_binary(&[Choice::Integer(u64::MAX)]),
            b"CFCS\x01\x00\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01"
        );
        assert_eq!(
            encode_binary(&[Choice::Boolean(false), Choice::Bytes(vec![7; 128])])[..9],
            *b"CFCS\x01\x00\x02\x01\x00"
        );
        assert_eq!(decode(b"CFCS\x01\x00\x00"), Ok(vec![]));
        assert_eq!(
            decode(b"CFCS\x01\x00\x03\x00\xac\x02\x01\x01\x02\x02\xab\xcd"),
            Ok(sample())
        );
    }

    #[test]
    fn binary_round_trips() {
        for choices in [vec![], sample(), rich()] {
            assert_eq!(decode(&encode_binary(&choices)), Ok(choices));
        }
    }

    #[test]
    fn binary_truncation_at_every_offset_is_an_error() {
        for choices in [sample(), rich()] {
            let full = encode_binary(&choices);
            for len in 0..full.len() {
                assert!(decode(&full[..len]).is_err(), "prefix of {len} bytes");
            }
        }
    }

    #[test]
    fn binary_rejects_specific_malformations() {
        let e = |data: &[u8]| decode(data).unwrap_err();
        assert_eq!(e(b"XFCS\x01\x00\x00"), DecodeError::BadMagic);
        assert_eq!(e(b"CFCS\x02\x00\x00"), DecodeError::UnsupportedVersion(2));
        assert_eq!(e(b"CFCS\x00\x00\x00"), DecodeError::UnsupportedVersion(0));
        assert_eq!(e(b"CFCS\x01\x01\x00"), DecodeError::UnsupportedVersion(257));
        assert_eq!(
            e(b"CFCS\x01\x00\x00\x00"),
            DecodeError::TrailingBytes { offset: 7 }
        );
        assert_eq!(
            e(b"CFCS\x01\x00\x80\x00"),
            DecodeError::NonMinimalNumber { offset: 6 }
        );
        assert_eq!(
            e(b"CFCS\x01\x00\x01\x00\x80\x00"),
            DecodeError::NonMinimalNumber { offset: 8 }
        );
        assert_eq!(
            e(b"CFCS\x01\x00\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02"),
            DecodeError::NumberOverflow { offset: 8 }
        );
        assert_eq!(
            e(b"CFCS\x01\x00\x01\x00\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80\x01"),
            DecodeError::NumberOverflow { offset: 8 }
        );
        assert_eq!(
            e(b"CFCS\x01\x00\x01\x03\x00"),
            DecodeError::UnknownKind { offset: 7, tag: 3 }
        );
        assert_eq!(
            e(b"CFCS\x01\x00\x01\x01\x02"),
            DecodeError::InvalidBoolean {
                offset: 8,
                value: 2
            }
        );
        assert_eq!(
            e(b"CFCS\x01\x00\x01\x02\x05ab"),
            DecodeError::Truncated { offset: 11 }
        );
    }

    #[test]
    fn binary_limits_are_enforced_before_allocating() {
        let tight = DecodeLimits {
            max_choices: 2,
            max_bytes: 3,
        };
        let three = encode_binary(&[Choice::Integer(1), Choice::Integer(2), Choice::Integer(3)]);
        assert_eq!(
            decode_binary(&three, &tight),
            Err(DecodeError::TooManyChoices { limit: 2 })
        );
        let bytes = encode_binary(&[Choice::Bytes(vec![0; 2]), Choice::Bytes(vec![0; 2])]);
        assert_eq!(
            decode_binary(&bytes, &tight),
            Err(DecodeError::TooManyBytes { limit: 3 })
        );
        let ok = encode_binary(&[Choice::Bytes(vec![0; 2]), Choice::Bytes(vec![0; 1])]);
        assert!(decode_binary(&ok, &tight).is_ok());
        // A claimed length of 2^62 bytes or choices in a few bytes of input.
        let huge = b"CFCS\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\x3f";
        assert_eq!(
            decode(huge),
            Err(DecodeError::TooManyChoices { limit: 1 << 20 })
        );
        let unlimited = DecodeLimits {
            max_choices: usize::MAX,
            max_bytes: usize::MAX,
        };
        assert!(matches!(
            decode_binary(huge, &unlimited),
            Err(DecodeError::Truncated { .. })
        ));
        let long = b"CFCS\x01\x00\x01\x02\xff\xff\xff\xff\xff\xff\xff\xff\x3f";
        assert!(matches!(
            decode_binary(long, &unlimited),
            Err(DecodeError::Truncated { .. })
        ));
    }

    #[test]
    fn binary_garbage_never_panics_and_accepted_input_is_canonical() {
        let mut rng = Rng::new(0x5eed);
        let seeds = [encode_binary(&sample()), encode_binary(&rich())];
        for i in 0..20_000_u32 {
            let mut data = if i % 2 == 0 {
                let mut d = seeds[usize::try_from(i / 2 % 2).unwrap()].clone();
                for _ in 0..1 + i % 3 {
                    let at = usize::try_from(rng.integer_in(0, len_u64(&d) - 1)).unwrap();
                    d[at] = u8::try_from(rng.integer_in(0, 255)).unwrap();
                }
                d
            } else {
                let mut d = b"CFCS\x01\x00".to_vec();
                let len = usize::try_from(rng.integer_in(0, 12)).unwrap();
                rng.fill(&mut d, len);
                d
            };
            if i % 7 == 0 {
                data.truncate(usize::try_from(rng.integer_in(0, len_u64(&data))).unwrap());
            }
            if let Ok(choices) = decode(&data) {
                assert_eq!(encode_binary(&choices), data);
            }
        }
    }

    #[test]
    fn text_golden_vectors() {
        assert_eq!(encode_text(&[]), "certfuzz choices v1\n");
        assert_eq!(
            encode_text(&sample()),
            "certfuzz choices v1\ni 300\nb 1\nx abcd\n"
        );
        assert_eq!(
            encode_text(&[
                Choice::Bytes(vec![]),
                Choice::Boolean(false),
                Choice::Integer(0)
            ]),
            "certfuzz choices v1\nx\nb 0\ni 0\n"
        );
        assert_eq!(
            parse_text("certfuzz choices v1\ni 300\nb 1\nx abcd\n", &limits()),
            Ok(sample())
        );
    }

    #[test]
    fn text_round_trips() {
        for choices in [vec![], sample(), rich()] {
            assert_eq!(parse_text(&encode_text(&choices), &limits()), Ok(choices));
        }
    }

    #[test]
    fn text_accepts_a_missing_final_newline() {
        assert_eq!(
            parse_text("certfuzz choices v1\nb 1", &limits()),
            Ok(vec![Choice::Boolean(true)])
        );
        assert_eq!(parse_text("certfuzz choices v1", &limits()), Ok(vec![]));
    }

    #[test]
    fn text_rejects_specific_malformations() {
        let h = "certfuzz choices v1\n";
        let e = |s: String| parse_text(&s, &limits()).unwrap_err();
        let at = |line, kind| TextError { line, kind };
        use TextErrorKind::*;
        assert_eq!(e(String::new()), at(1, BadHeader));
        assert_eq!(e("certfuzz choices v2\n".into()), at(1, BadHeader));
        assert_eq!(e("certfuzz choices v1 \n".into()), at(1, BadHeader));
        assert_eq!(e("certfuzz choices v1\r\n".into()), at(1, BadHeader));
        assert_eq!(e("\ncertfuzz choices v1\n".into()), at(1, BadHeader));
        assert_eq!(e(format!("{h}\n")), at(2, EmptyLine));
        assert_eq!(e(format!("{h}b 1\n\nb 1\n")), at(3, EmptyLine));
        assert_eq!(e(format!("{h}b 1\n\n")), at(3, EmptyLine));
        assert_eq!(e(format!("{h}y 1\n")), at(2, UnknownKind));
        assert_eq!(e(format!("{h}i\n")), at(2, UnknownKind));
        assert_eq!(e(format!("{h}b\n")), at(2, UnknownKind));
        assert_eq!(e(format!("{h}I 1\n")), at(2, UnknownKind));
        assert_eq!(e(format!("{h}# note\n")), at(2, UnknownKind));
        for bad in [
            "",
            "+1",
            "-1",
            "01",
            "1 ",
            " 1",
            "1_0",
            "0x1",
            "18446744073709551616",
            "１",
        ] {
            assert_eq!(e(format!("{h}i {bad}\n")), at(2, InvalidInteger), "{bad:?}");
        }
        assert_eq!(
            parse_text(&format!("{h}i 18446744073709551615"), &limits()),
            Ok(vec![Choice::Integer(u64::MAX)])
        );
        for bad in ["", "2", "true", "1 ", "01"] {
            assert_eq!(e(format!("{h}b {bad}\n")), at(2, InvalidBoolean), "{bad:?}");
        }
        for bad in ["", "a", "AB", "0g", "ab ", "0x00", "ab cd", "é"] {
            assert_eq!(e(format!("{h}x {bad}\n")), at(2, InvalidHex), "{bad:?}");
        }
        assert_eq!(e(format!("{h}x \n")), at(2, InvalidHex));
        assert_eq!(e(format!("{h}x  \n")), at(2, InvalidHex));
    }

    #[test]
    fn text_limits_are_enforced() {
        let tight = DecodeLimits {
            max_choices: 2,
            max_bytes: 3,
        };
        let h = "certfuzz choices v1\n";
        assert_eq!(
            parse_text(&format!("{h}b 0\nb 0\nb 0\n"), &tight),
            Err(TextError {
                line: 4,
                kind: TextErrorKind::TooManyChoices
            })
        );
        assert_eq!(
            parse_text(&format!("{h}x 0102\nx 0304\n"), &tight),
            Err(TextError {
                line: 3,
                kind: TextErrorKind::TooManyBytes
            })
        );
        assert!(parse_text(&format!("{h}x 0102\nx 03\n"), &tight).is_ok());
    }

    #[test]
    fn text_garbage_never_panics_and_accepted_input_is_canonical() {
        let mut rng = Rng::new(0xfeed);
        let alphabet = b"ibx 019af\n\r+-";
        let seed = encode_text(&rich()).into_bytes();
        for i in 0..20_000_u32 {
            let mut data = if i % 2 == 0 {
                seed.clone()
            } else {
                b"certfuzz choices v1\n".to_vec()
            };
            for _ in 0..1 + i % 4 {
                let at = usize::try_from(rng.integer_in(0, len_u64(&data))).unwrap();
                let b = alphabet
                    [usize::try_from(rng.integer_in(0, len_u64(alphabet.as_slice()) - 1)).unwrap()];
                if at < data.len() && i % 3 == 0 {
                    data[at] = b;
                } else {
                    data.insert(at, b);
                }
            }
            let Ok(text) = String::from_utf8(data) else {
                continue;
            };
            if let Ok(choices) = parse_text(&text, &limits()) {
                let canonical = encode_text(&choices);
                assert!(
                    text == canonical || format!("{text}\n") == canonical,
                    "{text:?}"
                );
            }
        }
    }

    #[test]
    fn text_and_binary_describe_the_same_sequence() {
        let choices = rich();
        let from_text = parse_text(&encode_text(&choices), &limits()).unwrap();
        let from_binary = decode(&encode_binary(&choices)).unwrap();
        assert_eq!(from_text, from_binary);
    }
}
