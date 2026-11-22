// SPDX-License-Identifier: Apache-2.0
//! Ed25519 keys (RFC 8410) on ed25519-dalek.

use super::algorithm::{PublicKeyAlgorithm, SignatureAlgorithm};
use super::signer::{SigScheme, SignError, SignedWith, Signer};
use super::{public_key_algorithm, signature_algorithm};
use crate::asn1::{Node, bit_string, sequence};
use ed25519_dalek::{Signer as _, SigningKey};

/// An Ed25519 key. Signing is deterministic (RFC 8032), so the same key and
/// message always give the same signature.
#[derive(Clone, Debug)]
pub struct Ed25519Signer {
    key: SigningKey,
}

impl Ed25519Signer {
    /// The key whose 32-octet secret (the seed of RFC 8032 section 5.1.5) is
    /// `secret`.
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(secret),
        }
    }

    /// A key whose secret is 32 octets from `rng`.
    pub fn generate(rng: &mut impl rand_core::Rng) -> Self {
        let mut secret = [0; 32];
        rng.fill_bytes(&mut secret);
        Self::from_secret(&secret)
    }

    /// The 32-octet public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
}

/// The SubjectPublicKeyInfo of an Ed25519 `public_key`.
fn spki(public_key: &[u8; 32]) -> Node {
    //= https://www.rfc-editor.org/rfc/rfc8410#section-4
    //= type=implementation
    //# subjectPublicKey contains the byte stream of the public key.  The
    //# algorithms defined in this document always encode the public key
    //# as an exact multiple of 8 bits.
    sequence(vec![
        public_key_algorithm(PublicKeyAlgorithm::Ed25519),
        bit_string(public_key, 0),
    ])
}

impl Signer for Ed25519Signer {
    fn signature_algorithm(&self) -> Node {
        signature_algorithm(SignatureAlgorithm::Ed25519)
    }

    fn subject_public_key_info(&self) -> Node {
        spki(&self.public_key())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        self.key
            .try_sign(message)
            .map(|signature| signature.to_bytes().to_vec())
            .map_err(|e| SignError::Failed(e.to_string()))
    }

    fn signed_with(&self) -> SignedWith {
        SignedWith {
            scheme: SigScheme::Ed25519,
            bits: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{EncodeLimits, collect_labels, encode};

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16)
                    .expect("hex digits")
            })
            .collect()
    }

    fn der(node: &Node) -> Vec<u8> {
        assert!(collect_labels(node).is_empty());
        encode(node, &EncodeLimits::default()).expect("encodes")
    }

    fn array(text: &str) -> [u8; 32] {
        hex(text).try_into().expect("32 octets")
    }

    /// RFC 8032 section 7.1, TEST 1 (empty message).
    fn rfc8032_test_1() -> Ed25519Signer {
        Ed25519Signer::from_secret(&array(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ))
    }

    #[test]
    fn rfc_8032_test_vector_1_key_and_signature() {
        let signer = rfc8032_test_1();
        assert_eq!(
            signer.public_key(),
            array("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        assert_eq!(
            signer.sign(b"").expect("signs"),
            hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
    }

    #[test]
    fn signing_is_deterministic_and_depends_on_the_message() {
        let signer = rfc8032_test_1();
        assert_eq!(signer.sign(b"abc"), signer.sign(b"abc"));
        assert_ne!(signer.sign(b"abc"), signer.sign(b"abd"));
        assert_eq!(signer.sign(b"abc").expect("signs").len(), 64);
    }

    #[test]
    fn the_public_key_info_matches_the_rfc_8410_example() {
        //= https://www.rfc-editor.org/rfc/rfc8410#section-4
        //= type=test
        //# subjectPublicKey contains the byte stream of the public key.  The
        //# algorithms defined in this document always encode the public key
        //# as an exact multiple of 8 bits.
        // The base64 of RFC 8410 section 10.1 (also in section 4):
        // MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
        let example = hex(
            "302a300506032b657003210019bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
        );
        let public_key = <[u8; 32]>::try_from(&example[example.len() - 32..]).unwrap();
        assert_eq!(der(&spki(&public_key)), example);
    }

    #[test]
    fn the_signer_describes_itself_with_the_ed25519_identifier() {
        let signer = rfc8032_test_1();
        assert_eq!(
            der(&signer.signature_algorithm()),
            [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]
        );
        let spki = der(&signer.subject_public_key_info());
        assert_eq!(spki.len(), 44);
        assert_eq!(&spki[..12], hex("302a300506032b6570032100"));
        assert_eq!(spki[12..], signer.public_key());
    }
}
