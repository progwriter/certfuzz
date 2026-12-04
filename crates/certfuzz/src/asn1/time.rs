// SPDX-License-Identifier: Apache-2.0
//! Constructors and content deviations for UTCTime and GeneralizedTime.
//!
//! Clause numbers refer to ITU-T X.690 (02/2021) and X.680 (02/2021) and were
//! checked against their text.
//!
//! [`deviate_time`] edits a node carrying the universal tag of its type;
//! [`deviate_time_as`] takes the type as a [`TimeKind`] and also accepts an
//! implicitly tagged node (see [`implicit`](super::implicit)).

use super::content::TIME_MALFORMED;
use super::deviation::{
    DeviationError, contents_as, contents_of, number, primitive, replace_contents,
};
use super::label::{Label, LabelKind, Visibility};
use super::node::Node;

pub(super) const MISSING_SECONDS: Label = Label {
    id: "asn1.time.missing-seconds",
    clause: &[
        ".duvet/specifications/itu/x690.md#11-7-2",
        ".duvet/specifications/itu/x690.md#11-8-2",
    ],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const OFFSET_INSTEAD_OF_Z: Label = Label {
    id: "asn1.time.offset-instead-of-z",
    clause: &[
        ".duvet/specifications/itu/x690.md#11-7-1",
        ".duvet/specifications/itu/x690.md#11-8-1",
    ],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const NO_ZONE: Label = Label {
    id: "asn1.time.no-zone",
    clause: &[
        ".duvet/specifications/itu/x690.md#11-7-1",
        ".duvet/specifications/itu/x690.md#11-8-1",
    ],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const UTC_NO_ZONE: Label = Label {
    id: "asn1.time.utc-no-zone",
    clause: &[".duvet/specifications/itu/x680.md#47-3"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const LOWERCASE_Z: Label = Label {
    id: "asn1.time.lowercase-z",
    clause: &[
        ".duvet/specifications/itu/x680.md#46-3",
        ".duvet/specifications/itu/x680.md#47-3",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const UTC_FRACTION: Label = Label {
    id: "asn1.time.utc-fraction",
    clause: &[".duvet/specifications/itu/x680.md#47-3"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const FRACTION_TRAILING_ZERO: Label = Label {
    id: "asn1.time.fraction-trailing-zero",
    clause: &[".duvet/specifications/itu/x690.md#11-7-3"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const COMMA_SEPARATOR: Label = Label {
    id: "asn1.time.comma-separator",
    clause: &[".duvet/specifications/itu/x690.md#11-7-4"],
    kind: LabelKind::BerNotDer,
    visibility: Visibility::Bytes,
};
pub(super) const HOUR_24: Label = Label {
    id: "asn1.time.hour-24",
    clause: &[
        ".duvet/specifications/itu/x680.md#46-2",
        ".duvet/specifications/itu/x680.md#47-3",
    ],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};
pub(super) const SECOND_60: Label = Label {
    id: "asn1.time.second-60",
    clause: &[".duvet/specifications/itu/x680.md#47-3"],
    kind: LabelKind::InvalidBer,
    visibility: Visibility::Bytes,
};

/// The time type of a node, for [`deviate_time_as`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeKind {
    /// UTCTime.
    Utc,
    /// GeneralizedTime.
    Generalized,
}

impl TimeKind {
    pub(super) fn number(self) -> u32 {
        match self {
            TimeKind::Utc => number::UTC_TIME,
            TimeKind::Generalized => number::GENERALIZED_TIME,
        }
    }
}

/// A civil date and time of day in UTC. Fields are formatted as given
/// (modulo the width of their field) and not checked for calendar validity:
/// month 13 is a legitimate request for a malformed certificate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CivilTime {
    /// Year, four digits in GeneralizedTime; UTCTime keeps `year % 100`.
    /// Which century a two-digit year means is a profile decision (RFC
    /// 5280), not made here.
    pub year: u16,
    /// Month, 1..=12 when valid.
    pub month: u8,
    /// Day of month, 1..=31 when valid.
    pub day: u8,
    /// Hour, 0..=23 when valid.
    pub hour: u8,
    /// Minute, 0..=59 when valid.
    pub minute: u8,
    /// Second, 0..=59 when valid.
    pub second: u8,
    /// Fraction of the second in nanoseconds (taken modulo 10^9). Only
    /// GeneralizedTime has fractions; UTCTime ignores this field.
    pub nanos: u32,
}

/// Content deviations of UTCTime and GeneralizedTime. They edit the text of
/// the current contents and are not applicable when the text does not have
/// the shape (digits where the digits are expected, a trailing `Z` where one
/// is needed) the deviation relies on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeDeviation {
    /// Remove the seconds (and any fraction): `YYMMDDHHMMZ`. Drops earlier
    /// labels about the seconds and the fraction.
    MissingSeconds,
    /// Replace the trailing `Z` by the offset `+0000`.
    OffsetInsteadOfZ,
    /// Remove the trailing `Z`, which makes the time local. BER allows
    /// that for GeneralizedTime but not for UTCTime, whose zone is `Z` or an
    /// offset, so the label depends on the kind.
    NoZone,
    /// Replace the trailing `Z` by `z`.
    LowercaseZ,
    /// UTCTime only: add the fraction `.5` after the seconds.
    UtcFraction,
    /// GeneralizedTime only: add a trailing zero to the fraction, or the
    /// fraction `.0` if there is none.
    TrailingFractionZero,
    /// GeneralizedTime only: `,` instead of `.` before the fraction. Not
    /// applicable without a fraction.
    CommaSeparator,
    /// Replace hour, minute and second by `240000` and drop any fraction.
    /// Invalid for both types: GeneralizedTime excludes midnight at the end
    /// of a day (X.680 46.2) and UTCTime limits the hour to 00 to 23
    /// (X.680 47.3). Drops earlier labels about the seconds and the
    /// fraction.
    Hour24,
    /// UTCTime only: seconds of `60`, which X.680 47.3 limits to 00 to 59.
    /// Not applicable to GeneralizedTime, whose string follows ISO 8601
    /// (X.680 46.3) and so can carry a leap second. The fraction is kept.
    Second60,
    /// Replace the month by `13`, which is no month (X.680 46.3, 47.3).
    Malformed,
}

impl TimeDeviation {
    /// The label this deviation records on a node of the given kind.
    pub fn label(&self, kind: TimeKind) -> Label {
        match self {
            //~ .duvet/specifications/itu/x690.md#11-7-2
            //~ type=test
            //% The seconds element shall always be present.
            //~ .duvet/specifications/itu/x690.md#11-8-2
            //~ type=test
            //% The seconds element shall always be present.
            TimeDeviation::MissingSeconds => MISSING_SECONDS,
            //~ .duvet/specifications/itu/x690.md#11-7-1
            //~ type=test
            //% The encoding shall terminate with a "Z"
            //~ .duvet/specifications/itu/x690.md#11-8-1
            //~ type=test
            //% The encoding shall terminate with "Z"
            TimeDeviation::OffsetInsteadOfZ => OFFSET_INSTEAD_OF_Z,
            //~ .duvet/specifications/itu/x680.md#47-3
            //~ type=test
            //% 1) the character Z; or
            TimeDeviation::NoZone if kind == TimeKind::Utc => UTC_NO_ZONE,
            //~ .duvet/specifications/itu/x690.md#11-7-1
            //~ type=test
            //% The encoding shall terminate with a "Z"
            //~ .duvet/specifications/itu/x690.md#11-8-1
            //~ type=test
            //% The encoding shall terminate with "Z"
            TimeDeviation::NoZone => NO_ZONE,
            //~ .duvet/specifications/itu/x680.md#46-3
            //~ type=test
            //% upper-case letter Z; or
            //~ .duvet/specifications/itu/x680.md#47-3
            //~ type=test
            //% 1) the character Z; or
            TimeDeviation::LowercaseZ => LOWERCASE_Z,
            //~ .duvet/specifications/itu/x680.md#47-3
            //~ type=test
            //% 2) the six digits hhmmss where hh and mm are as in 1) above, and ss is seconds (00 to 59); and
            TimeDeviation::UtcFraction => UTC_FRACTION,
            //~ .duvet/specifications/itu/x690.md#11-7-3
            //~ type=test
            //% The fractional-seconds elements, if present, shall omit all trailing zeros;
            TimeDeviation::TrailingFractionZero => FRACTION_TRAILING_ZERO,
            //~ .duvet/specifications/itu/x690.md#11-7-4
            //~ type=test
            //% The decimal point element, if present, shall be the point option
            TimeDeviation::CommaSeparator => COMMA_SEPARATOR,
            //~ .duvet/specifications/itu/x680.md#46-2
            //~ type=test
            //% a) a local time of day, including midnight at the start of a day, but excluding midnight at the end of a day, to
            //~ .duvet/specifications/itu/x680.md#47-3
            //~ type=test
            //% 1) the four digits hhmm where hh is hour (00 to 23) and mm is minutes (00 to 59); or
            TimeDeviation::Hour24 => HOUR_24,
            //~ .duvet/specifications/itu/x680.md#47-3
            //~ type=test
            //% 2) the six digits hhmmss where hh and mm are as in 1) above, and ss is seconds (00 to 59); and
            TimeDeviation::Second60 => SECOND_60,
            TimeDeviation::Malformed => TIME_MALFORMED,
        }
    }
}

/// Appends the low `width` decimal digits of `value`, zero padded.
fn push_digits(out: &mut Vec<u8>, value: u32, width: u32) {
    for place in (0..width).rev() {
        let digit = value / 10u32.pow(place) % 10;
        out.push(b'0' + u8::try_from(digit).expect("a decimal digit is below 10"));
    }
}

fn push_date_time(out: &mut Vec<u8>, time: &CivilTime, year_width: u32) {
    push_digits(out, u32::from(time.year), year_width);
    for field in [time.month, time.day, time.hour, time.minute, time.second] {
        push_digits(out, u32::from(field), 2);
    }
}

//~ .duvet/specifications/itu/x690.md#11-8-2
//~ type=implementation
//% The seconds element shall always be present.
/// UTCTime `YYMMDDHHMMSSZ` (X.690 11.8).
pub fn utc_time(time: &CivilTime) -> Node {
    let mut text = Vec::with_capacity(13);
    push_date_time(&mut text, time, 2);
    text.push(b'Z');
    primitive(number::UTC_TIME, text)
}

//~ .duvet/specifications/itu/x690.md#11-7-2
//~ type=implementation
//% The seconds element shall always be present.
//~ .duvet/specifications/itu/x690.md#11-7-3
//~ type=implementation
//% The fractional-seconds elements, if present, shall omit all trailing zeros; if the elements correspond to 0, they shall
//% be wholly omitted, and the decimal point element also shall be omitted.
/// GeneralizedTime `YYYYMMDDHHMMSS[.f]Z` (X.690 11.7): the fraction has no
/// trailing zeros, is omitted when zero, and uses `.`.
pub fn generalized_time(time: &CivilTime) -> Node {
    let mut text = Vec::with_capacity(25);
    push_date_time(&mut text, time, 4);
    let mut fraction = Vec::with_capacity(9);
    push_digits(&mut fraction, time.nanos % 1_000_000_000, 9);
    while fraction.last() == Some(&b'0') {
        fraction.pop();
    }
    if !fraction.is_empty() {
        text.push(b'.');
        text.extend_from_slice(&fraction);
    }
    text.push(b'Z');
    primitive(number::GENERALIZED_TIME, text)
}

/// A UTCTime with a content deviation, applied to [`utc_time`]`(time)`.
pub fn utc_time_with(time: &CivilTime, deviation: TimeDeviation) -> Result<Node, DeviationError> {
    let mut node = utc_time(time);
    deviate_time(&mut node, deviation)?;
    Ok(node)
}

/// A GeneralizedTime with a content deviation, applied to
/// [`generalized_time`]`(time)`.
pub fn generalized_time_with(
    time: &CivilTime,
    deviation: TimeDeviation,
) -> Result<Node, DeviationError> {
    let mut node = generalized_time(time);
    deviate_time(&mut node, deviation)?;
    Ok(node)
}

/// The text after the seconds with a fraction (`.` or `,` and digits) cut
/// out.
fn zone_of(rest: &[u8]) -> &[u8] {
    match rest {
        [b'.' | b',', fraction @ ..] => {
            let digits = fraction.iter().take_while(|b| b.is_ascii_digit()).count();
            fraction.get(digits..).unwrap_or_default()
        }
        other => other,
    }
}

/// Applies a deviation to a primitive universal UTCTime or GeneralizedTime
/// node.
pub fn deviate_time(node: &mut Node, deviation: TimeDeviation) -> Result<(), DeviationError> {
    let kind = match node.tag.number {
        number::UTC_TIME => TimeKind::Utc,
        number::GENERALIZED_TIME => TimeKind::Generalized,
        _ => return Err(DeviationError::WrongType),
    };
    contents_of(node, &[kind.number()])?;
    apply_time(node, kind, deviation)
}

/// Applies a deviation to a primitive node whose underlying type is `kind`,
/// whatever its tag class (an implicitly tagged time, say). A universal
/// node must have the tag of `kind`. The UTCTime or GeneralizedTime rules
/// follow `kind`.
pub fn deviate_time_as(
    node: &mut Node,
    kind: TimeKind,
    deviation: TimeDeviation,
) -> Result<(), DeviationError> {
    apply_time(node, kind, deviation)
}

fn apply_time(
    node: &mut Node,
    kind: TimeKind,
    deviation: TimeDeviation,
) -> Result<(), DeviationError> {
    let current = contents_as(node, kind.number())?;
    let is_utc = kind == TimeKind::Utc;
    // Index of the seconds digits; everything before it must be digits.
    let seconds_at = if is_utc { 10 } else { 12 };
    let Some((date_time, rest)) = current
        .split_at_checked(seconds_at + 2)
        .filter(|(head, _)| head.iter().all(u8::is_ascii_digit))
    else {
        return Err(DeviationError::NotApplicable);
    };
    let (&last, before_last) = current.split_last().ok_or(DeviationError::NotApplicable)?;
    let with_last = |last: &[u8]| [before_last, last].concat();
    let contents = match deviation {
        TimeDeviation::MissingSeconds => [
            date_time.get(..seconds_at).unwrap_or_default(),
            zone_of(rest),
        ]
        .concat(),
        TimeDeviation::OffsetInsteadOfZ if last == b'Z' => with_last(b"+0000"),
        TimeDeviation::NoZone if last == b'Z' => before_last.to_vec(),
        TimeDeviation::LowercaseZ if last == b'Z' => with_last(b"z"),
        TimeDeviation::UtcFraction if is_utc && rest == b"Z" => [date_time, b".5Z"].concat(),
        TimeDeviation::TrailingFractionZero if !is_utc && last == b'Z' => {
            let extra: &[u8] = if rest.first() == Some(&b'.') {
                b"0Z"
            } else {
                b".0Z"
            };
            with_last(extra)
        }
        TimeDeviation::CommaSeparator if !is_utc && rest.first() == Some(&b'.') => {
            let mut contents = current.to_vec();
            if let Some(separator) = contents.get_mut(seconds_at + 2) {
                *separator = b',';
            }
            contents
        }
        TimeDeviation::Hour24 => {
            let date = date_time.get(..seconds_at - 4).unwrap_or_default();
            [date, b"240000", zone_of(rest)].concat()
        }
        TimeDeviation::Second60 if is_utc => {
            [date_time.get(..seconds_at).unwrap_or_default(), b"60", rest].concat()
        }
        TimeDeviation::Malformed => {
            let month = seconds_at - 8;
            let mut contents = current.to_vec();
            contents.splice(month..month + 2, *b"13");
            contents
        }
        _ => return Err(DeviationError::NotApplicable),
    };
    replace_contents(node, contents, deviation.label(kind))?;
    if matches!(
        deviation,
        TimeDeviation::MissingSeconds | TimeDeviation::Hour24
    ) {
        node.content_labels
            .retain(|label| !SECONDS_LABELS.contains(&label.id));
    }
    Ok(())
}

/// Labels that describe the seconds or the fraction, which `MissingSeconds`
/// and `Hour24` replace.
const SECONDS_LABELS: [&str; 4] = [
    SECOND_60.id,
    UTC_FRACTION.id,
    FRACTION_TRAILING_ZERO.id,
    COMMA_SEPARATOR.id,
];

#[cfg(test)]
mod tests {
    use super::super::deviation::{der, universal};
    use super::super::integer_u64;
    use super::super::node::Body;
    use super::super::path::collect_labels;
    use super::super::tag::Class;
    use super::*;

    fn time(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> CivilTime {
        CivilTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanos: 0,
        }
    }

    fn text(node: &Node) -> String {
        match &node.body {
            Body::Primitive(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            _ => panic!("expected a primitive node"),
        }
    }

    #[test]
    fn utc_time_matches_the_x690_examples() {
        // X.690 11.8.4
        let node = utc_time(&time(1992, 6, 22, 12, 34, 21));
        assert_eq!(text(&node), "920622123421Z");
        assert_eq!(der(&node)[..2], [0x17, 0x0D]);
        assert_eq!(
            text(&utc_time(&time(1992, 5, 21, 0, 0, 0))),
            "920521000000Z"
        );
        assert_eq!(
            text(&utc_time(&time(1992, 7, 22, 13, 21, 0))),
            "920722132100Z"
        );
    }

    #[test]
    fn utc_time_keeps_two_year_digits_and_ignores_the_fraction() {
        let mut t = time(2050, 1, 2, 3, 4, 5);
        t.nanos = 5;
        assert_eq!(text(&utc_time(&t)), "500102030405Z");
        assert_eq!(text(&utc_time(&time(2007, 1, 2, 3, 4, 5))), "070102030405Z");
        assert_eq!(
            text(&utc_time(&time(1999, 12, 31, 23, 59, 59))),
            "991231235959Z"
        );
        assert!(utc_time(&t).content_labels.is_empty());
    }

    #[test]
    fn generalized_time_matches_the_x690_examples() {
        // X.690 11.7.5
        assert_eq!(
            text(&generalized_time(&time(1992, 5, 21, 0, 0, 0))),
            "19920521000000Z"
        );
        assert_eq!(
            text(&generalized_time(&time(1992, 6, 22, 12, 34, 21))),
            "19920622123421Z"
        );
        let mut t = time(1992, 7, 22, 13, 21, 0);
        t.nanos = 300_000_000;
        let node = generalized_time(&t);
        assert_eq!(text(&node), "19920722132100.3Z");
        assert_eq!(der(&node)[..2], [0x18, 0x11]);
    }

    #[test]
    fn generalized_time_fraction_has_no_trailing_zeros() {
        let mut t = time(2024, 2, 29, 1, 2, 3);
        for (nanos, expected) in [
            (1, "20240229010203.000000001Z"),
            (520_000_000, "20240229010203.52Z"),
            (999_999_999, "20240229010203.999999999Z"),
            (1_000_000_000, "20240229010203Z"),
            (0, "20240229010203Z"),
        ] {
            t.nanos = nanos;
            assert_eq!(text(&generalized_time(&t)), expected);
        }
    }

    #[test]
    fn out_of_range_fields_are_formatted_modulo_their_width() {
        let t = time(10_000, 123, 0, 99, 100, 255);
        assert_eq!(text(&generalized_time(&t)), "00002300990055Z");
    }

    fn deviated(deviation: TimeDeviation) -> String {
        text(&utc_time_with(&time(1992, 5, 20, 0, 0, 0), deviation).unwrap())
    }

    #[test]
    fn utc_deviations_edit_the_text() {
        assert_eq!(deviated(TimeDeviation::Hour24), "920520240000Z");
        assert_eq!(deviated(TimeDeviation::MissingSeconds), "9205200000Z");
        assert_eq!(
            deviated(TimeDeviation::OffsetInsteadOfZ),
            "920520000000+0000"
        );
        assert_eq!(deviated(TimeDeviation::NoZone), "920520000000");
        assert_eq!(deviated(TimeDeviation::LowercaseZ), "920520000000z");
        assert_eq!(deviated(TimeDeviation::UtcFraction), "920520000000.5Z");
        assert_eq!(deviated(TimeDeviation::Second60), "920520000060Z");
        assert_eq!(deviated(TimeDeviation::Malformed), "921320000000Z");
        assert_eq!(
            utc_time_with(&time(1992, 5, 20, 0, 0, 0), TimeDeviation::Malformed)
                .unwrap()
                .content_labels,
            [TIME_MALFORMED]
        );
    }

    #[test]
    fn utc_time_deviations_match_the_x690_invalid_examples() {
        // X.690 11.8.5
        let node = utc_time_with(&time(1992, 7, 22, 13, 21, 0), TimeDeviation::MissingSeconds);
        assert_eq!(text(&node.unwrap()), "9207221321Z");
    }

    fn generalized(nanos: u32, deviation: TimeDeviation) -> Result<String, DeviationError> {
        let mut t = time(1992, 7, 22, 13, 21, 0);
        t.nanos = nanos;
        generalized_time_with(&t, deviation).map(|node| text(&node))
    }

    #[test]
    fn generalized_deviations_match_the_x690_invalid_examples() {
        // X.690 11.7.5
        let mut t = time(1992, 6, 22, 12, 34, 21);
        let node = generalized_time_with(&t, TimeDeviation::TrailingFractionZero).unwrap();
        assert_eq!(text(&node), "19920622123421.0Z");
        t = time(1992, 5, 20, 0, 0, 0);
        let node = generalized_time_with(&t, TimeDeviation::Hour24).unwrap();
        assert_eq!(text(&node), "19920520240000Z");
        assert_eq!(
            generalized(300_000_000, TimeDeviation::TrailingFractionZero).unwrap(),
            "19920722132100.30Z"
        );
    }

    #[test]
    fn generalized_deviations_edit_the_text() {
        assert_eq!(
            generalized(300_000_000, TimeDeviation::CommaSeparator).unwrap(),
            "19920722132100,3Z"
        );
        assert_eq!(
            generalized(300_000_000, TimeDeviation::MissingSeconds).unwrap(),
            "199207221321Z"
        );
        assert_eq!(
            generalized(300_000_000, TimeDeviation::OffsetInsteadOfZ).unwrap(),
            "19920722132100.3+0000"
        );
        assert_eq!(
            generalized(0, TimeDeviation::NoZone).unwrap(),
            "19920722132100"
        );
        assert_eq!(
            generalized(0, TimeDeviation::LowercaseZ).unwrap(),
            "19920722132100z"
        );
        assert_eq!(
            generalized(5, TimeDeviation::Second60),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(
            generalized(0, TimeDeviation::Malformed).unwrap(),
            "19921322132100Z"
        );
        let mut thirteen = generalized_time(&time(1992, 13, 22, 13, 21, 0));
        assert_eq!(
            deviate_time(&mut thirteen, TimeDeviation::Malformed),
            Err(DeviationError::NotApplicable)
        );
    }

    #[test]
    fn deviations_record_their_labels_and_kinds() {
        let cases = [
            (
                TimeDeviation::MissingSeconds,
                LabelKind::BerNotDer,
                "asn1.time.missing-seconds",
            ),
            (
                TimeDeviation::OffsetInsteadOfZ,
                LabelKind::BerNotDer,
                "asn1.time.offset-instead-of-z",
            ),
            (
                TimeDeviation::NoZone,
                LabelKind::InvalidBer,
                "asn1.time.utc-no-zone",
            ),
            (
                TimeDeviation::LowercaseZ,
                LabelKind::InvalidBer,
                "asn1.time.lowercase-z",
            ),
            (
                TimeDeviation::Hour24,
                LabelKind::InvalidBer,
                "asn1.time.hour-24",
            ),
            (
                TimeDeviation::Second60,
                LabelKind::InvalidBer,
                "asn1.time.second-60",
            ),
        ];
        for (deviation, kind, id) in cases {
            let node = utc_time_with(&time(2020, 1, 1, 1, 1, 1), deviation).unwrap();
            assert_eq!(node.content_labels.len(), 1);
            assert_eq!(node.content_labels[0].id, id);
            assert_eq!(node.content_labels[0].kind, kind);
        }
        let node =
            generalized_time_with(&time(2020, 1, 1, 1, 1, 1), TimeDeviation::NoZone).unwrap();
        assert_eq!(node.content_labels.len(), 1);
        assert_eq!(node.content_labels[0].id, "asn1.time.no-zone");
        assert_eq!(node.content_labels[0].kind, LabelKind::BerNotDer);
        assert_eq!(UTC_FRACTION.kind, LabelKind::InvalidBer);
        assert_eq!(FRACTION_TRAILING_ZERO.kind, LabelKind::BerNotDer);
        assert_eq!(COMMA_SEPARATOR.kind, LabelKind::BerNotDer);
    }

    #[test]
    fn type_specific_deviations_do_not_apply_to_the_other_type() {
        let t = time(2020, 1, 1, 1, 1, 1);
        for deviation in [
            TimeDeviation::TrailingFractionZero,
            TimeDeviation::CommaSeparator,
        ] {
            assert_eq!(
                utc_time_with(&t, deviation),
                Err(DeviationError::NotApplicable)
            );
        }
        assert_eq!(
            generalized_time_with(&t, TimeDeviation::UtcFraction),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(
            generalized_time_with(&t, TimeDeviation::CommaSeparator),
            Err(DeviationError::NotApplicable)
        );
        // ISO 8601 permits a leap second, so X.680 46.3 does not forbid 60.
        assert_eq!(
            generalized_time_with(&t, TimeDeviation::Second60),
            Err(DeviationError::NotApplicable)
        );
    }

    #[test]
    fn time_labels_cite_the_x680_clauses_they_break() {
        assert_eq!(
            HOUR_24.clause,
            [
                ".duvet/specifications/itu/x680.md#46-2",
                ".duvet/specifications/itu/x680.md#47-3"
            ]
        );
        assert_eq!(SECOND_60.clause, [".duvet/specifications/itu/x680.md#47-3"]);
        assert_eq!(
            LOWERCASE_Z.clause,
            [
                ".duvet/specifications/itu/x680.md#46-3",
                ".duvet/specifications/itu/x680.md#47-3"
            ]
        );
        assert_eq!(
            UTC_FRACTION.clause,
            [".duvet/specifications/itu/x680.md#47-3"]
        );
        assert_eq!(
            UTC_NO_ZONE.clause,
            [".duvet/specifications/itu/x680.md#47-3"]
        );
        assert_eq!(HOUR_24.kind, LabelKind::InvalidBer);
        assert_eq!(SECOND_60.kind, LabelKind::InvalidBer);
    }

    #[test]
    fn deviations_not_applicable_to_malformed_text_leave_the_node_unchanged() {
        let mut node = utc_time(&time(2020, 1, 1, 1, 1, 1));
        deviate_time(&mut node, TimeDeviation::NoZone).unwrap();
        let before = node.clone();
        for deviation in [
            TimeDeviation::NoZone,
            TimeDeviation::OffsetInsteadOfZ,
            TimeDeviation::LowercaseZ,
            TimeDeviation::UtcFraction,
        ] {
            assert_eq!(
                deviate_time(&mut node, deviation),
                Err(DeviationError::NotApplicable)
            );
        }
        let mut short = utc_time(&time(2020, 1, 1, 1, 1, 1));
        deviate_time(&mut short, TimeDeviation::MissingSeconds).unwrap();
        assert_eq!(
            deviate_time(&mut short, TimeDeviation::MissingSeconds),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(
            deviate_time(&mut short, TimeDeviation::Hour24),
            Err(DeviationError::NotApplicable)
        );
        let mut empty = Node::new(short.tag, Body::Primitive(Vec::new()));
        assert_eq!(
            deviate_time(&mut empty, TimeDeviation::Second60),
            Err(DeviationError::NotApplicable)
        );
        assert_eq!(node.content_labels.len(), before.content_labels.len());
    }

    #[test]
    fn hour_24_drops_the_fraction() {
        assert_eq!(
            generalized(300_000_000, TimeDeviation::Hour24).unwrap(),
            "19920722240000Z"
        );
        assert_eq!(
            generalized(0, TimeDeviation::MissingSeconds).unwrap(),
            "199207221321Z"
        );
    }

    #[test]
    fn deviations_that_change_nothing_are_not_applicable_and_record_nothing() {
        for deviation in [TimeDeviation::Hour24, TimeDeviation::Second60] {
            let mut node = utc_time(&time(2020, 1, 1, 1, 1, 1));
            deviate_time(&mut node, deviation).unwrap();
            let before = node.clone();
            assert_eq!(
                deviate_time(&mut node, deviation),
                Err(DeviationError::NotApplicable)
            );
            assert_eq!(node, before);
        }
        let mut node = utc_time(&time(2020, 1, 1, 1, 1, 0));
        deviate_time(&mut node, TimeDeviation::Second60).unwrap();
        assert_eq!(text(&node), "200101010160Z");
        let mut node = utc_time(&time(2020, 1, 1, 0, 0, 0));
        deviate_time(&mut node, TimeDeviation::Second60).unwrap();
        deviate_time(&mut node, TimeDeviation::Hour24).unwrap();
        assert_eq!(text(&node), "200101240000Z");
    }

    #[test]
    fn rewriting_the_seconds_drops_labels_about_them() {
        let mut t = time(2020, 1, 1, 1, 1, 1);
        t.nanos = 500_000_000;
        let mut node = generalized_time_with(&t, TimeDeviation::CommaSeparator).unwrap();
        deviate_time(&mut node, TimeDeviation::OffsetInsteadOfZ).unwrap();
        deviate_time(&mut node, TimeDeviation::MissingSeconds).unwrap();
        let ids: Vec<_> = node.content_labels.iter().map(|l| l.id).collect();
        assert_eq!(
            ids,
            ["asn1.time.offset-instead-of-z", "asn1.time.missing-seconds"]
        );
        let mut node = utc_time(&t);
        deviate_time(&mut node, TimeDeviation::Second60).unwrap();
        deviate_time(&mut node, TimeDeviation::MissingSeconds).unwrap();
        assert_eq!(node.content_labels, [MISSING_SECONDS]);
    }

    fn retagged(mut node: Node, class: Class, number: u32) -> Node {
        node.tag.class = class;
        node.tag.number = number;
        node
    }

    #[test]
    fn deviate_time_as_edits_a_node_by_the_kind_given() {
        let t = time(2020, 1, 2, 3, 4, 5);
        let mut node = retagged(utc_time(&t), Class::ContextSpecific, 1);
        assert_eq!(
            deviate_time(&mut node, TimeDeviation::NoZone),
            Err(DeviationError::WrongType)
        );
        deviate_time_as(&mut node, TimeKind::Utc, TimeDeviation::NoZone).unwrap();
        assert_eq!(text(&node), "200102030405");
        assert_eq!(node.content_labels, [UTC_NO_ZONE]);

        let mut node = retagged(generalized_time(&t), Class::Application, 4);
        let mut as_utc = node.clone();
        assert_eq!(
            deviate_time_as(&mut as_utc, TimeKind::Utc, TimeDeviation::CommaSeparator),
            Err(DeviationError::NotApplicable)
        );
        deviate_time_as(&mut node, TimeKind::Generalized, TimeDeviation::NoZone).unwrap();
        assert_eq!(node.content_labels, [NO_ZONE]);
    }

    #[test]
    fn deviate_time_as_checks_the_universal_tag_and_the_form() {
        let t = time(2020, 1, 2, 3, 4, 5);
        let mut node = utc_time(&t);
        let before = node.clone();
        assert_eq!(
            deviate_time_as(&mut node, TimeKind::Generalized, TimeDeviation::NoZone),
            Err(DeviationError::WrongType)
        );
        assert_eq!(node, before);
        let mut node = integer_u64(1);
        assert_eq!(
            deviate_time_as(&mut node, TimeKind::Utc, TimeDeviation::NoZone),
            Err(DeviationError::WrongType)
        );
        let mut node = retagged(utc_time(&t), Class::ContextSpecific, 1);
        node.body = Body::Constructed(Vec::new());
        let before = node.clone();
        assert_eq!(
            deviate_time_as(&mut node, TimeKind::Utc, TimeDeviation::NoZone),
            Err(DeviationError::WrongType)
        );
        assert_eq!(node, before);
    }

    #[test]
    fn deviate_time_rejects_other_node_types() {
        let mut node = integer_u64(1);
        assert_eq!(
            deviate_time(&mut node, TimeDeviation::NoZone),
            Err(DeviationError::WrongType)
        );
    }

    #[test]
    fn collect_labels_reports_the_time_label_at_its_path() {
        let t = time(2020, 1, 1, 1, 1, 1);
        let root = Node::new(
            universal(16, true),
            Body::Constructed(vec![
                utc_time(&t),
                generalized_time_with(&t, TimeDeviation::Hour24).unwrap(),
            ]),
        );
        let labels = collect_labels(&root);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].0.0, [1]);
        assert_eq!(labels[0].1, HOUR_24);
    }
}
