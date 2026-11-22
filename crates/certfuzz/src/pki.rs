// SPDX-License-Identifier: Apache-2.0
//! Layer 1: PKI.
//!
//! Owns the key pool and `Signer` (all key and signature randomness drawn
//! from the seed), certificate/CSR/CRL models, chain graph, validation
//! context, profiles and API, the violation catalog (labels and clause
//! citations), metamorphic input transforms, and `Case` (version,
//! profile, seed, choice sequence, DER, metadata).
//!
//! Implemented so far:
//!
//! - the object identifiers the builders need ([`oid`]);
//! - `AlgorithmIdentifier` builders with the exact bytes of the CA/Browser
//!   Forum Baseline Requirements 7.1.3 ([`public_key_algorithm`],
//!   [`signature_algorithm`]);
//! - builders for [`Name`], [`Time`], [`Validity`] and [`Serial`], each
//!   conforming to RFC 5280 by default, and the labeled violations
//!   ([`TimeViolation`], [`SerialViolation`], [`empty_issuer`],
//!   [`Name::to_node_with_empty_rdn`]) whose labels are `pki.*` with kind
//!   [`LabelKind::ValidDer`]: the bytes are valid DER, a rule of the profile
//!   is broken;
//! - engine generators for them ([`generate`]);
//! - [`SeedRng`], a `rand_core` 0.10 source over a 32-byte seed from a
//!   case, on the engine's pinned PRNG, for key material and signatures.
//!
//! Must not contain stacks under test or I/O. May use `asn1` and
//! `engine`.

mod algorithm;
pub mod generate;
mod name;
pub mod oid;
mod rng;
mod serial;
mod time;

pub use algorithm::{
    Curve, Hash, PublicKeyAlgorithm, SignatureAlgorithm, public_key_algorithm, signature_algorithm,
};
pub use name::{Attribute, EmptyRdn, Name, Rdn, StringType, empty_issuer, preferred_string_type};
pub use rng::SeedRng;
pub use serial::{SERIAL_MAX_OCTETS, Serial, SerialError, SerialViolation};
pub use time::{Time, TimeError, TimeViolation, Validity, validity};

#[cfg(doc)]
use crate::asn1::LabelKind;

/// Why a violation could not be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ViolationError {
    /// The value does not suit the violation, for example a year through
    /// 2049 for [`TimeViolation::UtcAfter2049`].
    #[error("violation does not apply to this value")]
    NotApplicable,
}
