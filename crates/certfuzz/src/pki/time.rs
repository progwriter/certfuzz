// SPDX-License-Identifier: Apache-2.0
//! Certificate times and validity (RFC 5280 4.1.2.5) and their violations.

use super::ViolationError;
use crate::asn1::{
    CivilTime, Label, LabelKind, Node, Visibility, generalized_time, sequence, utc_time,
};

/// The last year RFC 5280 encodes as UTCTime.
const LAST_UTC_YEAR: u16 = 2049;
/// The first year UTCTime can name unambiguously: its two digits mean
/// 1950 to 2049.
const FIRST_YEAR: u16 = 1950;
const LAST_YEAR: u16 = 9999;

pub(super) const UTC_AFTER_2049: Label = Label {
    id: "pki.time.utc-after-2049",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const GENERALIZED_BEFORE_2050: Label = Label {
    id: "pki.time.generalized-before-2050",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
/// `ValidDer`: 4.1.2.5 defines the validity period as the time "from
/// notBefore through notAfter, inclusive" and has no keyword for an order
/// of the two; a notBefore after the notAfter is an empty period.
pub(super) const VALIDITY_REVERSED: Label = Label {
    id: "pki.validity.reversed",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};
pub(super) const FRACTIONAL_SECONDS: Label = Label {
    id: "pki.time.fractional-seconds",
    clause: &["https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.2"],
    kind: LabelKind::ValidDer,
    visibility: Visibility::Schema,
};

/// Why a time could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    /// The year is before 1950, which UTCTime cannot name, or after 9999.
    #[error("year {0} is outside 1950..=9999")]
    Year(u16),
    /// The month is not in 1..=12.
    #[error("month {0} is outside 1..=12")]
    Month(u8),
    /// The day is not a day of its month.
    #[error("day {day} is not in month {month} of year {year}")]
    Day {
        /// The year, which decides February.
        year: u16,
        /// The month.
        month: u8,
        /// The day.
        day: u8,
    },
    /// The hour is not in 0..=23.
    #[error("hour {0} is outside 0..=23")]
    Hour(u8),
    /// The minute is not in 0..=59.
    #[error("minute {0} is outside 0..=59")]
    Minute(u8),
    /// The second is not in 0..=59; a leap second has no encoding in this
    /// profile.
    #[error("second {0} is outside 0..=59")]
    Second(u8),
    /// The fraction is a second or more.
    #[error("{0} nanoseconds are a second or more")]
    Nanos(u32),
}

pub(super) fn days_in_month(year: u16, month: u8) -> u8 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The date of a number of days since 1970-01-01 (`civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// A time in a certificate. The year decides the type: UTCTime through
/// 2049, GeneralizedTime from 2050.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Time {
    civil: CivilTime,
}

impl Time {
    /// A time at `civil` (UTC). Its fractional seconds, if any, are used
    /// only by [`TimeViolation::FractionalSeconds`].
    ///
    /// # Errors
    ///
    /// A [`TimeError`] if a field is out of range: the year outside
    /// 1950..=9999, a month, day (of its month, with Gregorian leap years),
    /// hour, minute or second that does not exist, or a fraction of a second
    /// or more. Such values are the business of the `asn1` builders, not of
    /// a conforming time.
    pub fn new(civil: CivilTime) -> Result<Self, TimeError> {
        let CivilTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanos,
        } = civil;
        if !(FIRST_YEAR..=LAST_YEAR).contains(&year) {
            return Err(TimeError::Year(year));
        }
        if !(1..=12).contains(&month) {
            return Err(TimeError::Month(month));
        }
        if !(1..=days_in_month(year, month)).contains(&day) {
            return Err(TimeError::Day { year, month, day });
        }
        if hour > 23 {
            return Err(TimeError::Hour(hour));
        }
        if minute > 59 {
            return Err(TimeError::Minute(minute));
        }
        if second > 59 {
            return Err(TimeError::Second(second));
        }
        if nanos >= 1_000_000_000 {
            return Err(TimeError::Nanos(nanos));
        }
        Ok(Self { civil })
    }

    /// The civil time.
    pub fn civil(&self) -> &CivilTime {
        &self.civil
    }

    /// This time `days` days later, at the same time of day (a day is 86400
    /// seconds; there are no leap seconds). The fraction of a second is
    /// kept.
    ///
    /// # Errors
    ///
    /// [`TimeError::Year`] if the result is after the year 9999.
    pub fn add_days(&self, days: u32) -> Result<Self, TimeError> {
        let CivilTime {
            year, month, day, ..
        } = self.civil;
        let total =
            days_from_civil(i64::from(year), i64::from(month), i64::from(day)) + i64::from(days);
        let (year, month, day) = civil_from_days(total);
        let year = u16::try_from(year).map_err(|_| TimeError::Year(u16::MAX))?;
        Self::new(CivilTime {
            year,
            month: u8::try_from(month).map_err(|_| TimeError::Month(u8::MAX))?,
            day: u8::try_from(day).map_err(|_| TimeError::Day {
                year,
                month: 0,
                day: u8::MAX,
            })?,
            ..self.civil
        })
    }

    /// Seconds since 1970-01-01T00:00:00Z, without the fraction of a
    /// second.
    pub fn unix_seconds(&self) -> i64 {
        let CivilTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
            ..
        } = self.civil;
        let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
    }

    /// The time `seconds` after 1970-01-01T00:00:00Z.
    ///
    /// # Errors
    ///
    /// [`TimeError::Year`] if the year is outside 1950..=9999.
    pub fn from_unix_seconds(seconds: i64) -> Result<Self, TimeError> {
        let days = seconds.div_euclid(86_400);
        let rest = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let narrow = |value: i64| u8::try_from(value).map_err(|_| TimeError::Second(u8::MAX));
        Self::new(CivilTime {
            year: u16::try_from(year).map_err(|_| TimeError::Year(u16::MAX))?,
            month: narrow(month)?,
            day: narrow(day)?,
            hour: narrow(rest / 3600)?,
            minute: narrow(rest % 3600 / 60)?,
            second: narrow(rest % 60)?,
            nanos: 0,
        })
    }

    /// This time `seconds` later (earlier if negative), without a
    /// fraction of a second.
    ///
    /// # Errors
    ///
    /// [`TimeError::Year`] if the result is outside 1950..=9999.
    pub fn add_seconds(&self, seconds: i64) -> Result<Self, TimeError> {
        Self::from_unix_seconds(self.unix_seconds() + seconds)
    }

    fn whole_seconds(&self) -> CivilTime {
        CivilTime {
            nanos: 0,
            ..self.civil
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
    //= type=implementation
    //# CAs conforming to this profile MUST always encode certificate
    //# validity dates through the year 2049 as UTCTime; certificate validity
    //# dates in 2050 or later MUST be encoded as GeneralizedTime.
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.1
    //= type=implementation
    //# For the purposes of this profile, UTCTime values MUST be expressed in
    //# Greenwich Mean Time (Zulu) and MUST include seconds (i.e., times are
    //# YYMMDDHHMMSSZ), even where the number of seconds is zero.
    //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.2
    //= type=implementation
    //# For the purposes of this profile, GeneralizedTime values MUST be
    //# expressed in Greenwich Mean Time (Zulu) and MUST include seconds
    //# (i.e., times are YYYYMMDDHHMMSSZ), even where the number of seconds
    //# is zero.  GeneralizedTime values MUST NOT include fractional seconds.
    /// The UTCTime or GeneralizedTime of this time, without fractional
    /// seconds.
    pub fn to_node(&self) -> Node {
        if self.civil.year <= LAST_UTC_YEAR {
            utc_time(&self.civil)
        } else {
            generalized_time(&self.whole_seconds())
        }
    }

    /// The time with a violation applied, carrying its labels.
    ///
    /// # Errors
    ///
    /// [`ViolationError::NotApplicable`] if the time does not suit the
    /// violation (see [`TimeViolation`]).
    pub fn to_node_with(&self, violation: TimeViolation) -> Result<Node, ViolationError> {
        let year = self.civil.year;
        let (mut node, labels) = match violation {
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
            //= type=test
            //# certificate validity
            //# dates in 2050 or later MUST be encoded as GeneralizedTime.
            TimeViolation::UtcAfter2049 if year > LAST_UTC_YEAR => {
                (utc_time(&self.civil), vec![UTC_AFTER_2049])
            }
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
            //= type=test
            //# CAs conforming to this profile MUST always encode certificate
            //# validity dates through the year 2049 as UTCTime;
            TimeViolation::GeneralizedBefore2050 if year <= LAST_UTC_YEAR => (
                generalized_time(&self.whole_seconds()),
                vec![GENERALIZED_BEFORE_2050],
            ),
            //= https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5.2
            //= type=test
            //# GeneralizedTime values MUST NOT include fractional seconds.
            TimeViolation::FractionalSeconds if self.civil.nanos != 0 => {
                let mut labels = vec![FRACTIONAL_SECONDS];
                if year <= LAST_UTC_YEAR {
                    labels.push(GENERALIZED_BEFORE_2050);
                }
                (generalized_time(&self.civil), labels)
            }
            _ => return Err(ViolationError::NotApplicable),
        };
        node.content_labels.extend(labels);
        Ok(node)
    }
}

/// A way to break the rules of RFC 5280 4.1.2.5 on the type of a time.
/// Every result is valid DER.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeViolation {
    /// UTCTime for a year after 2049 (its two digits then read as a year
    /// in 1950..=2049). Needs a year of 2050 or later.
    UtcAfter2049,
    /// GeneralizedTime for a year through 2049. Needs such a year.
    GeneralizedBefore2050,
    /// GeneralizedTime with a fraction of a second, which also breaks the
    /// rule on years through 2049 (both labels then apply). Needs nanoseconds
    /// that are not a whole second.
    FractionalSeconds,
}

/// The validity of a certificate: two times, `notBefore` and `notAfter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Validity {
    /// The start of the validity period.
    pub not_before: Time,
    /// The end of the validity period.
    pub not_after: Time,
}

impl Validity {
    /// The `Validity` SEQUENCE.
    pub fn to_node(&self) -> Node {
        validity(self.not_before.to_node(), self.not_after.to_node())
    }
}

/// A `Validity` SEQUENCE of two time nodes, such as ones with violations.
pub fn validity(not_before: Node, not_after: Node) -> Node {
    sequence(vec![not_before, not_after])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{
        Body, EncodeLimits, Limits, TimeKind, collect_labels, decode_time, encode, parse,
    };

    fn at(year: u16, nanos: u32) -> Time {
        Time::new(CivilTime {
            year,
            month: 6,
            day: 15,
            hour: 12,
            minute: 30,
            second: 45,
            nanos,
        })
        .expect("year in range")
    }

    #[test]
    fn unix_seconds_and_back_follow_the_gregorian_calendar() {
        // Timestamps from python's datetime.
        let cases: [(u16, u8, u8, u8, u8, u8, i64); 6] = [
            (1970, 1, 1, 0, 0, 0, 0),
            (2000, 3, 1, 0, 0, 0, 951_868_800),
            (2026, 3, 15, 0, 0, 0, 1_773_532_800),
            (2038, 1, 19, 3, 14, 8, 2_147_483_648),
            (1999, 12, 31, 23, 59, 59, 946_684_799),
            (2100, 2, 28, 12, 0, 1, 4_107_499_201),
        ];
        for (year, month, day, hour, minute, second, seconds) in cases {
            let civil = CivilTime {
                year,
                month,
                day,
                hour,
                minute,
                second,
                nanos: 0,
            };
            let time = Time::new(civil).expect("a date");
            assert_eq!(time.unix_seconds(), seconds, "{civil:?}");
            assert_eq!(Time::from_unix_seconds(seconds), Ok(time));
        }
        let time = at(2024, 0);
        assert_eq!(time.add_seconds(86_400 * 366), time.add_days(366));
        assert_eq!(
            time.add_seconds(-1).map(|t| t.civil().second),
            Ok(44),
            "a second back"
        );
        assert!(Time::from_unix_seconds(-1_000_000_000_000).is_err());
    }

    #[test]
    fn adding_days_follows_the_gregorian_calendar() {
        // Dates added with python's datetime.
        type Date = (u16, u8, u8);
        let cases: [(Date, u32, Date); 11] = [
            ((2024, 2, 28), 1, (2024, 2, 29)),
            ((2024, 2, 28), 2, (2024, 3, 1)),
            ((2023, 12, 31), 1, (2024, 1, 1)),
            ((2049, 12, 31), 1, (2050, 1, 1)),
            ((2000, 1, 1), 36525, (2100, 1, 1)),
            ((1999, 3, 1), 365, (2000, 2, 29)),
            ((2060, 1, 1), 3650, (2069, 12, 29)),
            ((2100, 2, 28), 1, (2100, 3, 1)),
            ((1950, 1, 1), 0, (1950, 1, 1)),
            ((2024, 2, 29), 366, (2025, 3, 1)),
            ((9999, 1, 1), 364, (9999, 12, 31)),
        ];
        for ((year, month, day), days, (y, m, d)) in cases {
            let civil = CivilTime {
                year,
                month,
                day,
                hour: 12,
                minute: 30,
                second: 45,
                nanos: 7,
            };
            let later = Time::new(civil)
                .expect("valid")
                .add_days(days)
                .expect("in range");
            let want = CivilTime {
                year: y,
                month: m,
                day: d,
                ..civil
            };
            assert_eq!(later.civil(), &want, "{year}-{month}-{day} + {days}");
        }
        assert!(at(9999, 0).add_days(365).is_err());
    }

    fn text(node: &Node) -> String {
        match &node.body {
            Body::Primitive(c) => String::from_utf8(c.clone()).expect("ascii"),
            _ => unreachable!("a time is primitive"),
        }
    }

    fn ids(node: &Node) -> Vec<&'static str> {
        collect_labels(node).iter().map(|(_, l)| l.id).collect()
    }

    fn assert_der_valid_without_facts(node: &Node) {
        let bytes = encode(node, &EncodeLimits::default()).expect("encodes");
        let parsed = parse(&bytes, Limits::default()).expect("parses");
        assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
    }

    #[test]
    fn utc_time_through_2049_and_generalized_time_from_2050() {
        let node = at(2049, 0).to_node();
        assert_eq!(text(&node), "490615123045Z");
        assert_eq!(node.tag.number, 23);
        let node = at(2050, 0).to_node();
        assert_eq!(text(&node), "20500615123045Z");
        assert_eq!(node.tag.number, 24);
        assert_eq!(text(&at(1950, 0).to_node()), "500615123045Z");
        assert_eq!(text(&at(9999, 0).to_node()), "99990615123045Z");
        for year in [1950, 1999, 2000, 2049, 2050, 2100, 9999] {
            let node = at(year, 0).to_node();
            assert!(ids(&node).is_empty(), "{year}");
            assert_der_valid_without_facts(&node);
        }
    }

    #[test]
    fn a_conforming_time_has_no_fractional_seconds() {
        let node = at(2051, 500_000_000).to_node();
        assert_eq!(text(&node), "20510615123045Z");
        let kind = TimeKind::Generalized;
        assert!(decode_time(text(&node).as_bytes(), kind).valid);
    }

    #[test]
    fn years_outside_1950_to_9999_are_rejected() {
        let civil = |year| CivilTime {
            year,
            month: 1,
            day: 1,
            ..CivilTime::default()
        };
        assert_eq!(Time::new(civil(1949)), Err(TimeError::Year(1949)));
        assert_eq!(Time::new(civil(10_000)), Err(TimeError::Year(10_000)));
        assert!(Time::new(civil(1950)).is_ok());
    }

    #[test]
    fn fields_that_do_not_exist_are_rejected() {
        let base = CivilTime {
            year: 2023,
            month: 6,
            day: 15,
            hour: 12,
            minute: 30,
            second: 45,
            nanos: 0,
        };
        let with = |f: &dyn Fn(&mut CivilTime)| {
            let mut civil = base;
            f(&mut civil);
            Time::new(civil)
        };
        assert!(Time::new(base).is_ok());
        assert_eq!(with(&|c| c.month = 13), Err(TimeError::Month(13)));
        assert_eq!(with(&|c| c.month = 0), Err(TimeError::Month(0)));
        assert_eq!(
            with(&|c| c.day = 0),
            Err(TimeError::Day {
                year: 2023,
                month: 6,
                day: 0
            })
        );
        assert_eq!(
            with(&|c| c.day = 31),
            Err(TimeError::Day {
                year: 2023,
                month: 6,
                day: 31
            })
        );
        assert_eq!(with(&|c| c.hour = 24), Err(TimeError::Hour(24)));
        assert_eq!(with(&|c| c.minute = 60), Err(TimeError::Minute(60)));
        assert_eq!(with(&|c| c.second = 60), Err(TimeError::Second(60)));
        assert_eq!(
            with(&|c| c.nanos = 1_000_000_000),
            Err(TimeError::Nanos(1_000_000_000))
        );
        assert!(with(&|c| c.nanos = 999_999_999).is_ok());
        assert!(with(&|c| (c.hour, c.minute, c.second) = (23, 59, 59)).is_ok());
    }

    #[test]
    fn the_day_is_checked_against_its_month_and_gregorian_leap_years() {
        let on = |year, month, day| {
            Time::new(CivilTime {
                year,
                month,
                day,
                ..CivilTime::default()
            })
            .is_ok()
        };
        assert!(!on(2023, 2, 30));
        assert!(!on(2024, 2, 30));
        assert!(!on(2023, 2, 29));
        assert!(on(2024, 2, 29));
        assert!(!on(2100, 2, 29), "2100 is not a leap year");
        assert!(on(2000, 2, 29), "2000 is a leap year");
        assert!(!on(2400 + 100, 2, 29));
        assert!(on(2400, 2, 29));
        assert!(on(2023, 1, 31) && !on(2023, 4, 31) && on(2023, 4, 30));
        assert!(on(2023, 12, 31) && !on(2023, 11, 31));
    }

    #[test]
    fn utc_after_2049_writes_two_digits_and_the_label() {
        let node = at(2050, 0)
            .to_node_with(TimeViolation::UtcAfter2049)
            .unwrap();
        assert_eq!(node.tag.number, 23);
        assert_eq!(text(&node), "500615123045Z");
        assert_eq!(ids(&node), ["pki.time.utc-after-2049"]);
        assert_der_valid_without_facts(&node);
        assert_eq!(
            at(2049, 0).to_node_with(TimeViolation::UtcAfter2049),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn generalized_before_2050_writes_a_four_digit_year_and_the_label() {
        let node = at(2049, 0)
            .to_node_with(TimeViolation::GeneralizedBefore2050)
            .unwrap();
        assert_eq!(node.tag.number, 24);
        assert_eq!(text(&node), "20490615123045Z");
        assert_eq!(ids(&node), ["pki.time.generalized-before-2050"]);
        assert_der_valid_without_facts(&node);
        assert_eq!(
            at(2050, 0).to_node_with(TimeViolation::GeneralizedBefore2050),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn fractional_seconds_are_generalized_time_with_a_fraction() {
        let node = at(2060, 500_000_000)
            .to_node_with(TimeViolation::FractionalSeconds)
            .unwrap();
        assert_eq!(text(&node), "20600615123045.5Z");
        assert_eq!(ids(&node), ["pki.time.fractional-seconds"]);
        assert_der_valid_without_facts(&node);
        let early = at(2030, 120_000_000)
            .to_node_with(TimeViolation::FractionalSeconds)
            .unwrap();
        assert_eq!(text(&early), "20300615123045.12Z");
        assert_eq!(
            ids(&early),
            [
                "pki.time.fractional-seconds",
                "pki.time.generalized-before-2050"
            ]
        );
        assert_eq!(
            at(2060, 0).to_node_with(TimeViolation::FractionalSeconds),
            Err(ViolationError::NotApplicable)
        );
    }

    #[test]
    fn validity_is_a_sequence_of_two_times() {
        let v = Validity {
            not_before: at(2049, 0),
            not_after: at(2051, 0),
        };
        let node = v.to_node();
        let Body::Constructed(children) = &node.body else {
            panic!("a SEQUENCE");
        };
        assert_eq!(children.len(), 2);
        assert_eq!(children[0].tag.number, 23);
        assert_eq!(children[1].tag.number, 24);
        assert_der_valid_without_facts(&node);
    }

    #[test]
    fn labels_are_schema_der_with_rfc_5280_targets() {
        for label in [UTC_AFTER_2049, GENERALIZED_BEFORE_2050, FRACTIONAL_SECONDS] {
            assert_eq!(label.kind, LabelKind::ValidDer);
            assert_eq!(label.visibility, Visibility::Schema);
            assert!(
                label.clause[0]
                    .starts_with("https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5")
            );
        }
    }
}
