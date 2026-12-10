// SPDX-License-Identifier: Apache-2.0
//! The violation table: for every label certfuzz can put on a case, the rule
//! it breaks, who the rule binds, what a conforming target does with a case
//! that breaks it, and how a case gets the label.
//!
//! Owns [`violations`], one [`Violation`] row per label id, grouped by the
//! area that produces the label (`asn1`, `certificate`, `br`, `chain`
//! submodules). The rows index the generators, they do not replace them: a
//! row says which catalog entry, encoding deviation, chain defect or graph
//! extra produces its label ([`Trigger`]), and a test resolves it. Must not
//! contain a builder, a verdict of a target or a way to run one: the
//! expectation is what the specification asks for, and `diff` compares it
//! with what targets did.
//!
//! The six `asn1.reader.*` labels have no row: they are facts the reader
//! reports about bytes it was given, and nothing generates them.
//!
//! Expectations follow the label's [`LabelKind`](crate::asn1::LabelKind):
//! bytes that are not BER are rejected by parse, with verify left to the
//! library (it may decode before it verifies or not at all), and by path
//! unless a chain draws them, where the case decides; BER that
//! DER forbids and rules above the encoding that bind only the issuer are
//! left to the target ([`Expected::Either`]), since RFC 5280 does not make
//! the relying party enforce them. Rows deviate from that where the rule
//! binds the relying party (a signature that does not verify) and where the
//! chain generator knows what reachability does with the violation; each
//! such row says why. A deviation inside the `extnValue` of an extension
//! that RFC 5280 4.2 does not require targets to recognise is expected to
//! be left to the target too, which a row cannot say: the matrix decides it
//! from where the deviation sits.

use std::sync::OnceLock;

use super::{EdgeDefect, ExtraKind};

mod asn1;
mod br;
mod certificate;
mod chain;

/// How strongly the specification asks for the rule a row names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleLevel {
    /// MUST, MUST NOT or SHALL, or a rule that the ASN.1 of the profile
    /// states without a keyword.
    Must,
    /// SHOULD, SHOULD NOT, RECOMMENDED or NOT RECOMMENDED.
    Should,
    /// An encoding rule of X.690 or X.680, which says "shall" of the
    /// encoder.
    Encoding,
    /// Not a broken rule: a condition the generator set up on purpose (a
    /// bridge, a policy that is asserted, an authority key identifier that
    /// names a decoy) so that a validator is asked what it does with it.
    Stimulus,
}

/// Whom the rule binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    /// The CA that issues the certificate.
    Issuer,
    /// The relying party that processes it.
    RelyingParty,
    /// Both.
    Both,
}

/// A behaviour of a target that its verdict on a case may depend on. `diff`
/// maps each to the contract's feature of the same meaning; this layer
/// cannot name the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetFeature {
    /// The target, or its adapter, rejects bytes after the certificate.
    RejectsTrailingData,
}

/// What a conforming target answers to a case that breaks a rule, in one
/// operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected {
    /// It rejects: the rule binds the relying party, or the bytes are not
    /// BER.
    Reject,
    /// It accepts: the violation is benign for this operation (a stale
    /// signature does not stop a parser).
    Accept,
    /// The specification leaves it to the target. A target that declares
    /// the feature is expected to reject; one that does not may do either.
    Either(Option<TargetFeature>),
}

/// The expected verdict in each operation of the parse and verify
/// differential and of the path differential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expect {
    /// Decode the certificate.
    pub parse: Expected,
    /// Check its signature against the issuer's key.
    pub verify: Expected,
    /// Validate a chain that holds it. For a violation a chain draws, the
    /// verdict follows what reachability does with it; for a defect or an
    /// extra of the chain generator it is [`Expected::Either`], because the
    /// case's own expectation decides.
    pub path: Expected,
}

const LEFT_TO_TARGET: Expected = Expected::Either(None);

impl Expect {
    /// Left to the target in every operation: a rule that binds the issuer
    /// only, or BER that DER forbids.
    pub const EITHER: Expect = Expect {
        parse: LEFT_TO_TARGET,
        verify: LEFT_TO_TARGET,
        path: LEFT_TO_TARGET,
    };
    /// Not a decodable certificate that no chain draws: parse and path reject, and verify is
    /// left to the library, which may decode before it verifies or not at
    /// all.
    pub const UNDECODABLE: Expect = Expect {
        parse: Expected::Reject,
        verify: LEFT_TO_TARGET,
        path: Expected::Reject,
    };
    /// A signature that must not verify. Whether the certificate decodes
    /// is left to the target, which may read the signature value early.
    pub const SIGNATURE_REJECTED: Expect = Expect {
        parse: LEFT_TO_TARGET,
        verify: Expected::Reject,
        path: Expected::Reject,
    };
    /// Not a decodable certificate, drawn on a certificate of a chain: parse
    /// rejects, verify is left to the library, and the path is left to the
    /// case, whose expectation does not model what a validator does with
    /// bytes it cannot decode.
    pub const UNDECODABLE_IN_CHAIN: Expect = Expect {
        parse: Expected::Reject,
        verify: LEFT_TO_TARGET,
        path: LEFT_TO_TARGET,
    };
    /// A well-formed certificate that a chain may or may not accept, as the
    /// chain's expectation says.
    pub const CHAIN: Expect = Expect {
        parse: Expected::Accept,
        verify: Expected::Accept,
        path: LEFT_TO_TARGET,
    };
}

/// How a case gets a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// The entry of the [`catalog`](super::catalog) whose label is the
    /// row's id.
    Entry,
    /// The entry of the [`br_catalog`](super::br_catalog) whose label is
    /// the row's id.
    BrEntry,
    /// The encoding deviation of [`deviations`](super::deviations) with
    /// this id, at a node the case picks.
    Deviation(&'static str),
    /// Not a draw of its own: decided from the tree, the graph or the
    /// context (a certificate check finds it in whatever was built), or
    /// added with another violation (`pki.signature.stale` comes with every
    /// deviation after signing).
    Implied,
    /// The chain defect, which adds the label to its edge.
    Edge(EdgeDefect),
    /// The graph extra of this kind.
    Extra(ExtraKind),
}

/// A label, the rule it breaks and what a conforming target does about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation {
    /// The id of the label, as in [`Label::id`](crate::asn1::Label::id).
    pub id: &'static str,
    /// How strongly the specification asks for the rule.
    pub level: RuleLevel,
    /// Whom the rule binds.
    pub party: Party,
    /// What a conforming target answers, per operation.
    pub expect: Expect,
    /// How a case gets the label. Empty for a label nothing generates.
    pub triggers: &'static [Trigger],
}

impl Violation {
    const fn new(
        id: &'static str,
        level: RuleLevel,
        party: Party,
        expect: Expect,
        triggers: &'static [Trigger],
    ) -> Self {
        Self {
            id,
            level,
            party,
            expect,
            triggers,
        }
    }
}

/// Every label a case can carry, one row each, in the order of the areas:
/// `asn1`, the single certificate (`pki.*`), the Baseline Requirements and
/// the chain.
#[must_use]
pub fn violations() -> &'static [Violation] {
    static ALL: OnceLock<Vec<Violation>> = OnceLock::new();
    ALL.get_or_init(|| [asn1::ROWS, certificate::ROWS, br::ROWS, chain::ROWS].concat())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::pki::{
        BR_LABELS, BR_NOT_CHECKED, CHECKED, EXCLUDED, br_catalog, br_level, catalog, deviations,
    };

    /// The ids of the labels written as `id: "…"` in the source of the
    /// crate; `cargo xtask duvet` checks the literals properly.
    fn defined_ids() -> Vec<String> {
        fn walk(dir: &std::path::Path, ids: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).expect("the source directory") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    walk(&path, ids);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).expect("a source file");
                    for line in text.lines() {
                        if let Some(rest) = line.trim().strip_prefix("id: \"")
                            && let Some(id) = rest.split('"').next()
                            && ["asn1.", "pki.", "br."].iter().any(|p| id.starts_with(p))
                        {
                            ids.push(id.to_owned());
                        }
                    }
                }
            }
        }
        let mut ids = Vec::new();
        walk(
            std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")),
            &mut ids,
        );
        ids
    }

    fn row_ids() -> Vec<&'static str> {
        violations().iter().map(|v| v.id).collect()
    }

    fn has(row: &Violation, trigger: Trigger) -> bool {
        row.triggers.contains(&trigger)
    }

    fn has_kind(row: &Violation, kind: fn(&Trigger) -> bool) -> bool {
        row.triggers.iter().any(kind)
    }

    #[test]
    fn every_label_has_one_row_but_the_reader_facts() {
        let defined = defined_ids();
        let unique: BTreeSet<&str> = defined.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), defined.len(), "a label is defined twice");
        let facts: BTreeSet<&str> = unique
            .iter()
            .copied()
            .filter(|id| id.starts_with("asn1.reader."))
            .collect();
        assert_eq!(facts.len(), 6, "{facts:?}");
        let ids = row_ids();
        let rows: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(rows.len(), ids.len(), "a label has two rows");
        let labelled: BTreeSet<&str> = unique.difference(&facts).copied().collect();
        assert_eq!(rows, labelled);
    }

    #[test]
    fn the_rows_of_an_area_are_of_its_labels() {
        for (area, prefix) in [("asn1", "asn1."), ("br", "br."), ("chain", "pki.chain.")] {
            let rows = match area {
                "asn1" => asn1::ROWS,
                "br" => br::ROWS,
                _ => chain::ROWS,
            };
            assert!(rows.iter().all(|v| v.id.starts_with(prefix)), "{area}");
        }
        assert!(
            certificate::ROWS
                .iter()
                .all(|v| v.id.starts_with("pki.") && !v.id.starts_with("pki.chain."))
        );
    }

    /// The entries of the catalogs exist only with the key families they
    /// are about.
    #[cfg(all(
        feature = "ed25519",
        feature = "ec",
        feature = "rsa",
        feature = "ml-dsa",
        feature = "dsa",
        feature = "weak-crypto"
    ))]
    mod with_every_family {
        use super::*;
        use crate::pki::{EdgeDefect, ExtraKind};

        #[test]
        fn every_trigger_is_live_and_every_generator_has_a_row() {
            let by_entry: BTreeMap<&str, usize> =
                catalog().iter().fold(BTreeMap::new(), |mut m, e| {
                    *m.entry(e.label.id).or_default() += 1;
                    m
                });
            let by_br: BTreeMap<&str, usize> =
                br_catalog().iter().fold(BTreeMap::new(), |mut m, e| {
                    *m.entry(e.label.id).or_default() += 1;
                    m
                });
            let deviation_ids: BTreeSet<&str> = deviations().iter().map(|d| d.id).collect();
            let mut deviated = BTreeSet::new();
            let mut defects = BTreeSet::new();
            let mut extras = BTreeSet::new();
            for row in violations() {
                for trigger in row.triggers {
                    match *trigger {
                        Trigger::Entry => {
                            assert_eq!(by_entry.get(row.id), Some(&1), "{}", row.id);
                        }
                        Trigger::BrEntry => {
                            assert_eq!(by_br.get(row.id), Some(&1), "{}", row.id);
                        }
                        Trigger::Deviation(id) => {
                            assert!(deviation_ids.contains(id), "{}: {id}", row.id);
                            deviated.insert(id);
                        }
                        Trigger::Implied => {}
                        Trigger::Edge(defect) => {
                            assert_eq!(defect.label().id, row.id, "{defect:?}");
                            assert!(defects.insert(format!("{defect:?}")), "{defect:?}");
                        }
                        Trigger::Extra(kind) => {
                            assert_eq!(kind.label().id, row.id, "{kind:?}");
                            assert!(extras.insert(format!("{kind:?}")), "{kind:?}");
                        }
                    }
                }
            }
            for entry in catalog() {
                let row = violations().iter().find(|v| v.id == entry.label.id);
                assert!(
                    row.is_some_and(|v| has(v, Trigger::Entry)),
                    "{} has no row with the trigger Entry",
                    entry.label.id
                );
            }
            for entry in br_catalog() {
                let row = violations().iter().find(|v| v.id == entry.label.id);
                assert!(
                    row.is_some_and(|v| has(v, Trigger::BrEntry)),
                    "{}",
                    entry.label.id
                );
            }
            assert_eq!(deviated, deviation_ids, "a deviation no row names");
            let all_defects: BTreeSet<String> =
                EdgeDefect::ALL.iter().map(|d| format!("{d:?}")).collect();
            assert_eq!(defects, all_defects);
            let all_extras: BTreeSet<String> =
                ExtraKind::ALL.iter().map(|k| format!("{k:?}")).collect();
            assert_eq!(extras, all_extras);
        }

        #[test]
        fn a_label_no_entry_makes_is_listed_with_its_reason() {
            for row in violations() {
                let entry = has_kind(row, |t| matches!(t, Trigger::Entry | Trigger::BrEntry));
                if row.id.starts_with("pki.") && !entry {
                    let structural = crate::pki::encoding::LABELS.iter().any(|l| l.id == row.id);
                    let excluded = EXCLUDED.iter().any(|(id, _)| *id == row.id);
                    assert!(structural || excluded, "{} has no entry", row.id);
                }
            }
            for (id, reason) in EXCLUDED {
                let row = violations().iter().find(|v| v.id == *id);
                assert!(!reason.is_empty(), "{id}");
                assert!(
                    row.is_some_and(|v| !has(v, Trigger::Entry)),
                    "{id} is excluded but has an entry"
                );
            }
        }
    }

    #[test]
    fn only_labels_nothing_generates_have_no_trigger() {
        let untriggered: BTreeSet<&str> = violations()
            .iter()
            .filter(|v| v.triggers.is_empty())
            .map(|v| v.id)
            .collect();
        assert_eq!(
            untriggered,
            BTreeSet::from([
                "asn1.bit-string.unused-on-empty",
                "asn1.default-value-present",
                "asn1.order.set-unsorted",
                "pki.chain.search-limit",
            ])
        );
    }

    #[test]
    fn the_labels_a_certificate_check_finds_are_implied() {
        for id in CHECKED {
            let row = violations().iter().find(|v| v.id == *id);
            assert!(row.is_some_and(|v| has(v, Trigger::Implied)), "{id}");
        }
    }

    #[test]
    fn the_labels_the_br_check_finds_are_implied() {
        for (label, _) in BR_LABELS {
            let row = violations().iter().find(|v| v.id == label.id);
            assert_eq!(
                row.is_some_and(|v| has(v, Trigger::Implied)),
                !BR_NOT_CHECKED.contains(&label.id),
                "{}",
                label.id
            );
        }
    }

    #[test]
    fn a_row_is_a_stimulus_when_what_makes_it_breaks_no_rule() {
        let implied_stimuli = [
            "pki.chain.ambiguous-issuer",
            "pki.chain.aki-names-decoy",
            "pki.chain.aki-mismatch",
        ];
        for row in violations() {
            let defects: Vec<EdgeDefect> = row
                .triggers
                .iter()
                .filter_map(|t| match t {
                    Trigger::Edge(d) => Some(*d),
                    _ => None,
                })
                .collect();
            let extra = row.triggers.iter().any(|t| matches!(t, Trigger::Extra(_)));
            let expected = if extra {
                true
            } else if defects.is_empty() {
                implied_stimuli.contains(&row.id)
            } else {
                let stimuli = defects.iter().filter(|d| d.is_stimulus()).count();
                assert!(
                    stimuli == 0 || stimuli == defects.len(),
                    "{} mixes defects and stimuli",
                    row.id
                );
                stimuli > 0
            };
            assert_eq!(row.level == RuleLevel::Stimulus, expected, "{}", row.id);
        }
    }

    #[test]
    fn a_br_row_has_the_level_of_its_br_label() {
        let mut seen = 0;
        for row in violations().iter().filter(|v| v.id.starts_with("br.")) {
            let level = br_level(row.id).unwrap_or_else(|| panic!("{} is not a BR label", row.id));
            let expected = match level {
                crate::pki::BrLevel::Must => RuleLevel::Must,
                crate::pki::BrLevel::Should | crate::pki::BrLevel::NotRecommended => {
                    RuleLevel::Should
                }
            };
            assert_eq!(row.level, expected, "{}", row.id);
            seen += 1;
        }
        assert_eq!(seen, BR_LABELS.len());
    }

    #[test]
    fn only_the_rules_above_x690_are_not_encoding_rows() {
        for row in violations() {
            assert_eq!(
                row.level == RuleLevel::Encoding,
                row.id.starts_with("asn1.")
                    || matches!(
                        row.id,
                        "pki.version.v1-explicit"
                            | "pki.extension.critical-false-explicit"
                            | "pki.algorithm.pss-default-explicit"
                            | "pki.basic-constraints.ca-false-explicit"
                            | "pki.key-usage.trailing-zero-bits"
                            | "pki.name-constraints.minimum-zero-explicit"
                    ),
                "{}",
                row.id
            );
        }
    }

    #[test]
    fn the_extra_kinds_are_the_kinds_a_draw_picks_from() {
        assert_eq!(
            u64::try_from(crate::pki::ExtraKind::ALL.len()),
            Ok(crate::pki::Extra::KINDS)
        );
    }
}
