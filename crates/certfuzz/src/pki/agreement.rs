// SPDX-License-Identifier: Apache-2.0
//! Key-agreement keys of RFC 8410 (X25519 and X448), which are subject keys
//! only: a certificate holds one, another kind of key signs it.
//!
//! The module owns the public keys and their SubjectPublicKeyInfo; it must
//! not sign or do key agreement. No dependency is added for them:
//!
//! - an X25519 key is the Montgomery form of an Ed25519 public key
//!   (ed25519-dalek's `VerifyingKey::to_montgomery`), which is the X25519
//!   public key (RFC 7748 section 5) of the private key
//!   `SigningKey::to_scalar_bytes` of the same secret;
//! - an X448 key is 56 octets of the key's seed with the most significant
//!   bit cleared, a canonical u-coordinate (below 2^448 - 2^224 - 1). It is
//!   not computed from a private key, so it may lie on the twist of
//!   curve448: RFC 7748 X448 accepts any 56 octets, and nothing here does
//!   key agreement with it, but it is not the public key of a known private
//!   key.

use super::algorithm::PublicKeyAlgorithm;
use super::public_key_algorithm;
use crate::asn1::{Node, bit_string, sequence};
use ed25519_dalek::SigningKey;

/// The curve of a key-agreement key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgreementCurve {
    /// X25519: 32-octet public keys.
    X25519,
    /// X448: 56-octet public keys.
    X448,
}

/// The public key of a key-agreement key of RFC 8410.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgreementKey {
    curve: AgreementCurve,
    public_key: Vec<u8>,
}

impl AgreementKey {
    /// The X25519 key of the 32-octet `secret`: the Montgomery form of the
    /// Ed25519 public key of `secret`, whose X25519 private key is the
    /// first half of SHA-512(`secret`).
    pub fn x25519(secret: &[u8; 32]) -> Self {
        let point = SigningKey::from_bytes(secret)
            .verifying_key()
            .to_montgomery();
        Self {
            curve: AgreementCurve::X25519,
            public_key: point.to_bytes().to_vec(),
        }
    }

    /// The X448 key whose public key is `octets` with the most significant
    /// bit (of the last octet, the encoding being little-endian) cleared.
    pub fn x448(mut octets: [u8; 56]) -> Self {
        if let Some(last) = octets.last_mut() {
            *last &= 0x7f;
        }
        Self {
            curve: AgreementCurve::X448,
            public_key: octets.to_vec(),
        }
    }

    /// A key of `curve` from `rng`: 32 octets of secret for X25519, 56
    /// octets of public key for X448.
    pub fn generate(curve: AgreementCurve, rng: &mut impl rand_core::Rng) -> Self {
        match curve {
            AgreementCurve::X25519 => {
                let mut secret = [0; 32];
                rng.fill_bytes(&mut secret);
                Self::x25519(&secret)
            }
            AgreementCurve::X448 => {
                let mut octets = [0; 56];
                rng.fill_bytes(&mut octets);
                Self::x448(octets)
            }
        }
    }

    /// The curve of the key.
    pub fn curve(&self) -> AgreementCurve {
        self.curve
    }

    /// The public key octets (RFC 7748 section 5), little-endian.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The SubjectPublicKeyInfo: `id-X25519` or `id-X448` without
    /// parameters and the public key octets.
    pub fn subject_public_key_info(&self) -> Node {
        //= https://www.rfc-editor.org/rfc/rfc8410#section-4
        //= type=implementation
        //# subjectPublicKey contains the byte stream of the public key.  The
        //# algorithms defined in this document always encode the public key
        //# as an exact multiple of 8 bits.
        let algorithm = match self.curve {
            AgreementCurve::X25519 => PublicKeyAlgorithm::X25519,
            AgreementCurve::X448 => PublicKeyAlgorithm::X448,
        };
        sequence(vec![
            public_key_algorithm(algorithm),
            bit_string(&self.public_key, 0),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, Limits, collect_labels, encode, parse};
    use crate::pki::testing::python_runs;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn der(node: &Node) -> Vec<u8> {
        assert!(collect_labels(node).is_empty());
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    #[test]
    fn the_public_key_infos_are_the_rfc_8410_identifier_and_the_key() {
        //= https://www.rfc-editor.org/rfc/rfc8410#section-4
        //= type=test
        //# subjectPublicKey contains the byte stream of the public key.  The
        //# algorithms defined in this document always encode the public key
        //# as an exact multiple of 8 bits.
        let x25519 = AgreementKey::x25519(&[7; 32]);
        let spki = der(&x25519.subject_public_key_info());
        assert_eq!(hex(&spki[..12]), "302a300506032b656e032100");
        assert_eq!(spki[12..], *x25519.public_key());
        let x448 = AgreementKey::x448([0xff; 56]);
        assert_eq!(x448.public_key().last(), Some(&0x7f));
        let spki = der(&x448.subject_public_key_info());
        assert_eq!(hex(&spki[..12]), "3042300506032b656f033900");
        assert_eq!(spki.len(), 12 + 56);
        for spki in [
            x25519.subject_public_key_info(),
            x448.subject_public_key_info(),
        ] {
            let bytes = der(&spki);
            let parsed = parse(&bytes, Limits::default()).expect("parses");
            assert!(parsed.nodes().iter().all(|n| n.facts.is_empty()));
        }
    }

    #[test]
    fn the_x25519_key_is_the_one_of_the_ed25519_scalar() {
        // python3 `cryptography` derives the X25519 public key of the
        // private key from its own implementation of RFC 7748.
        const SCRIPT: &str = "
import sys
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization
want = bytes.fromhex(sys.stdin.readline().strip())
key = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(sys.argv[1]))
got = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
assert got == want, got.hex()
print('OK', 1)
";
        for secret in [[7; 32], [0; 32], [0xa5; 32]] {
            let key = AgreementKey::x25519(&secret);
            let scalar = hex(&SigningKey::from_bytes(&secret).to_scalar_bytes());
            if let Some(result) = python_runs(SCRIPT, &[&scalar], &[key.public_key()]) {
                assert_eq!(result, Ok(1));
            }
        }
    }

    #[test]
    fn python_reads_both_public_key_infos() {
        const SCRIPT: &str = "
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519, x448
n = 0
for line, kind in zip(sys.stdin, (x25519.X25519PublicKey, x448.X448PublicKey)):
    key = serialization.load_der_public_key(bytes.fromhex(line.strip()))
    assert isinstance(key, kind), type(key)
    n += 1
print('OK', n)
";
        let keys = [
            der(&AgreementKey::x25519(&[3; 32]).subject_public_key_info()),
            der(&AgreementKey::x448([3; 56]).subject_public_key_info()),
        ];
        let ders: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
        if let Some(result) = python_runs(SCRIPT, &[], &ders) {
            assert_eq!(result, Ok(2));
        }
    }
}
