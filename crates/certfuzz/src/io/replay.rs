// SPDX-License-Identifier: Apache-2.0
//! The replay file: the text that names a generated case so that it can be
//! made again.
//!
//! Owns the format (`certfuzz_version=`, `profile=`, `pool_seed=`,
//! `choices=` lines) and the text of a list of choices. It must not contain
//! the generation of a case from the file, which needs a profile and a key
//! pool and belongs to the caller.

use crate::engine::Choice;

/// What a replay file says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayFile {
    /// The certfuzz version that wrote it; files from before the line
    /// existed have none.
    pub certfuzz_version: Option<String>,
    /// The configuration of the profile ([`Profile::config`](crate::pki::Profile::config)).
    pub profile: String,
    /// The seed of the key pool.
    pub pool_seed: u64,
    /// The choices of the case.
    pub choices: Vec<Choice>,
    /// The digest of the certificates of the pool, which the replay of a
    /// limbo testcase writes; a hand-written file has none.
    pub certs_sha256: Option<String>,
}

/// Why a replay file or a list of choices could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    /// A line the file needs is absent.
    #[error("the replay file has no {0} line")]
    MissingLine(&'static str),
    /// `pool_seed` is not a `u64`.
    #[error("pool_seed is not an unsigned integer")]
    PoolSeed,
    /// An item of `choices` is not one.
    #[error("{0:?} is not a choice")]
    Choice(String),
}

/// Reads a replay file: the lines `certfuzz_version=` (optional),
/// `profile=`, `pool_seed=` and `choices=`, and for a limbo testcase
/// `certs_sha256=` (optional).
///
/// # Errors
///
/// [`ReplayError`] for a missing line or a value that is not one.
pub fn read_replay(text: &str) -> Result<ReplayFile, ReplayError> {
    let find = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
    };
    let field = |name: &'static str| find(name).ok_or(ReplayError::MissingLine(name));
    let pool_seed = field("pool_seed")?
        .parse()
        .map_err(|_| ReplayError::PoolSeed)?;
    Ok(ReplayFile {
        certfuzz_version: find("certfuzz_version").map(str::to_owned),
        profile: field("profile")?.to_owned(),
        pool_seed,
        choices: parse_choices(field("choices")?)?,
        certs_sha256: find("certs_sha256").map(str::to_owned),
    })
}

/// The text of a replay file, which [`read_replay`] reads.
#[must_use]
pub fn replay_text(
    certfuzz_version: &str,
    profile: &str,
    pool_seed: u64,
    choices: &[Choice],
) -> String {
    format!(
        "certfuzz_version={certfuzz_version}\nprofile={profile}\npool_seed={pool_seed}\nchoices={}\n",
        choices_text(choices)
    )
}

/// The choices as comma separated items: `i`, `b` and `x` followed by an
/// integer, `0` or `1`, and hexadecimal bytes.
#[must_use]
pub fn choices_text(choices: &[Choice]) -> String {
    choices
        .iter()
        .map(|c| match c {
            Choice::Integer(n) => format!("i{n}"),
            Choice::Boolean(b) => format!("b{}", u8::from(*b)),
            Choice::Bytes(bytes) => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                format!("x{hex}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Reads what [`choices_text`] wrote.
///
/// # Errors
///
/// [`ReplayError::Choice`] with the item that is not one.
pub fn parse_choices(text: &str) -> Result<Vec<Choice>, ReplayError> {
    let bad = |item: &str| ReplayError::Choice(item.to_owned());
    text.split(',')
        .filter(|item| !item.is_empty())
        .map(|item| {
            // A choice is ASCII; refusing the rest here keeps the splits and
            // the slices below on character boundaries.
            if !item.is_ascii() {
                return Err(bad(item));
            }
            let (kind, rest) = item.split_at(1);
            match kind {
                "i" => rest.parse().map(Choice::Integer).map_err(|_| bad(item)),
                "b" => match rest {
                    "0" => Ok(Choice::Boolean(false)),
                    "1" => Ok(Choice::Boolean(true)),
                    _ => Err(bad(item)),
                },
                "x" if rest.len() % 2 == 0 => (0..rest.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&rest[at..at + 2], 16))
                    .collect::<Result<Vec<u8>, _>>()
                    .map(Choice::Bytes)
                    .map_err(|_| bad(item)),
                _ => Err(bad(item)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_read_back_as_they_are_written() {
        let choices = vec![
            Choice::Integer(u64::MAX),
            Choice::Boolean(true),
            Choice::Boolean(false),
            Choice::Bytes(vec![0, 255, 16]),
            Choice::Bytes(Vec::new()),
        ];
        assert_eq!(parse_choices(&choices_text(&choices)), Ok(choices));
        assert_eq!(parse_choices(""), Ok(Vec::new()));
        for bad in [
            "i-1", "b2", "xz0", "x123", "q1", "i", "xaéb", "é1", "i1é", "é",
        ] {
            assert!(parse_choices(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_replay_file_has_a_version_that_older_files_lack() {
        let choices = vec![Choice::Boolean(true), Choice::Integer(3)];
        let text = replay_text("1.2.3", "p;x=y", 7, &choices);
        assert!(
            text.starts_with("certfuzz_version=1.2.3\nprofile=p;x=y\n"),
            "{text}"
        );
        let file = read_replay(&text).expect("reads");
        assert_eq!(file.certfuzz_version.as_deref(), Some("1.2.3"));
        assert_eq!((file.profile.as_str(), file.pool_seed), ("p;x=y", 7));
        assert_eq!(file.choices, choices);
        let old = read_replay("profile=p\npool_seed=7\nchoices=b1,i3\n").expect("reads");
        assert_eq!(old.certfuzz_version, None);
        assert_eq!(old.choices, choices);
    }

    #[test]
    fn a_replay_file_that_is_not_one_is_an_error() {
        assert_eq!(
            read_replay("profile=x\npool_seed=1\n"),
            Err(ReplayError::MissingLine("choices"))
        );
        assert_eq!(
            read_replay("profile=x\npool_seed=q\nchoices=\n"),
            Err(ReplayError::PoolSeed)
        );
    }
}
