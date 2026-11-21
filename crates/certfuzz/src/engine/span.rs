// SPDX-License-Identifier: Apache-2.0
//! The span table: which runs of choices belong to which generator.

/// A stable label for a kind of span, the 64-bit FNV-1a hash of a name.
///
/// Labels are compile-time constants:
/// `const SEQUENCE: SpanLabel = SpanLabel::from_name("asn1.sequence");`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpanLabel(pub u64);

impl SpanLabel {
    /// Hashes `name` with FNV-1a (64 bit).
    #[must_use]
    pub const fn from_name(name: &str) -> Self {
        const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        let bytes = name.as_bytes();
        let mut hash = OFFSET;
        let mut i = 0;
        while i < bytes.len() {
            // `u64::from` is not callable in a const fn; the widening is lossless.
            hash ^= bytes[i] as u64;
            hash = hash.wrapping_mul(PRIME);
            i += 1;
        }
        Self(hash)
    }
}

/// One span: the choices `start..end` drawn between a `start_span` and its
/// `stop_span`.
///
/// Spans are stored in the order they were started, so a parent always
/// precedes its children and `parent` is an index into that table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// Index of the first choice in the span.
    pub start: usize,
    /// Index one past the last choice in the span.
    pub end: usize,
    /// What kind of span this is.
    pub label: SpanLabel,
    /// Number of enclosing spans.
    pub depth: usize,
    /// Index of the enclosing span in the table.
    pub parent: Option<usize>,
    /// Whether the generator discarded the span's value (a rejected filter
    /// attempt, say), so the shrinker may drop it freely.
    pub discarded: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_match_fnv1a_reference_vectors() {
        // Published FNV-1a 64-bit values (draft-eastlake-fnv and the FNV
        // reference test suite).
        assert_eq!(SpanLabel::from_name("").0, 0xcbf2_9ce4_8422_2325);
        assert_eq!(SpanLabel::from_name("a").0, 0xaf63_dc4c_8601_ec8c);
        assert_eq!(SpanLabel::from_name("foobar").0, 0x8594_4171_f739_67e8);
    }

    #[test]
    fn labels_are_usable_in_const_context() {
        const L: SpanLabel = SpanLabel::from_name("asn1.sequence");
        assert_eq!(L, SpanLabel::from_name("asn1.sequence"));
        assert_ne!(L, SpanLabel::from_name("asn1.set"));
    }
}
