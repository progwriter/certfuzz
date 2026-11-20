// SPDX-License-Identifier: Apache-2.0
//! Import and export.
//!
//! Owns limbo, DER, PEM and JSON export; limbo, PKITS, BetterTLS and
//! Wycheproof import; and `Case` persistence.
//!
//! Must not contain oracle logic. May use `pki` and `engine`.
