// SPDX-License-Identifier: Apache-2.0
//! Import and export.
//!
//! Owns limbo, DER, PEM and JSON export; limbo, PKITS, BetterTLS and
//! Wycheproof import; and `Case` persistence. So far: the path case of an
//! external corpus ([`ExternalPathCase`]), the parse input of a corpus of
//! files ([`ParseInput`]) and the reader of x509-limbo
//! (`limbo`, behind the `limbo` feature).
//!
//! Must not contain oracle logic. May use `asn1`, to read a time out of a
//! certificate, `pki` and `engine`.

mod external;
#[cfg(feature = "limbo")]
mod limbo;

pub use external::{ExternalPathCase, ParseInput};
#[cfg(feature = "limbo")]
pub use limbo::{LIMBO_PROFILE, Limbo, LimboError, RUNNABLE_FEATURES, Skip, read_limbo};
