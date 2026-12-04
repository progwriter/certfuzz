// SPDX-License-Identifier: Apache-2.0
//! Object identifiers the certificate builders use, as arcs for
//! [`asn1::oid`](crate::asn1::oid).

/// An object identifier as its arcs.
pub type Arcs = &'static [u64];

/// rsaEncryption. The RSA identifiers through [`SHA512`] are from RFC 8017
/// appendices A.1, A.2 and B (the ASN.1 module is appendix C); the hash
/// identifiers are NIST's.
pub const RSA_ENCRYPTION: Arcs = &[1, 2, 840, 113_549, 1, 1, 1];
/// sha256WithRSAEncryption.
pub const SHA256_WITH_RSA: Arcs = &[1, 2, 840, 113_549, 1, 1, 11];
/// sha384WithRSAEncryption.
pub const SHA384_WITH_RSA: Arcs = &[1, 2, 840, 113_549, 1, 1, 12];
/// sha512WithRSAEncryption.
pub const SHA512_WITH_RSA: Arcs = &[1, 2, 840, 113_549, 1, 1, 13];
/// id-RSASSA-PSS.
pub const RSASSA_PSS: Arcs = &[1, 2, 840, 113_549, 1, 1, 10];
/// id-mgf1.
pub const MGF1: Arcs = &[1, 2, 840, 113_549, 1, 1, 8];
/// id-sha256.
pub const SHA256: Arcs = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
/// id-sha384.
pub const SHA384: Arcs = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
/// id-sha512.
pub const SHA512: Arcs = &[2, 16, 840, 1, 101, 3, 4, 2, 3];
/// sha1WithRSAEncryption (RFC 8017 appendix A.2.4), which the Baseline
/// Requirements no longer permit.
#[cfg(feature = "weak-crypto")]
pub const SHA1_WITH_RSA: Arcs = &[1, 2, 840, 113_549, 1, 1, 5];
/// id-sha1 (RFC 8017 appendix B.1).
#[cfg(feature = "weak-crypto")]
pub const SHA1: Arcs = &[1, 3, 14, 3, 2, 26];
/// id-ecPublicKey. The key and curve identifiers through [`SECP521R1`] are
/// from RFC 5480 2.1.1; the ECDSA signature identifiers after them, from
/// RFC 5758 3.2.
pub const EC_PUBLIC_KEY: Arcs = &[1, 2, 840, 10_045, 2, 1];
/// secp256r1 (prime256v1, P-256).
pub const SECP256R1: Arcs = &[1, 2, 840, 10_045, 3, 1, 7];
/// secp384r1 (P-384).
pub const SECP384R1: Arcs = &[1, 3, 132, 0, 34];
/// secp521r1 (P-521).
pub const SECP521R1: Arcs = &[1, 3, 132, 0, 35];
/// ecdsa-with-SHA1 (RFC 3279 section 2.2.3), which the Baseline Requirements
/// no longer permit.
#[cfg(feature = "weak-crypto")]
pub const ECDSA_WITH_SHA1: Arcs = &[1, 2, 840, 10_045, 4, 1];
/// ecdsa-with-SHA256.
pub const ECDSA_WITH_SHA256: Arcs = &[1, 2, 840, 10_045, 4, 3, 2];
/// ecdsa-with-SHA384.
pub const ECDSA_WITH_SHA384: Arcs = &[1, 2, 840, 10_045, 4, 3, 3];
/// ecdsa-with-SHA512.
pub const ECDSA_WITH_SHA512: Arcs = &[1, 2, 840, 10_045, 4, 3, 4];
/// id-X25519 (RFC 8410 section 3).
pub const X25519: Arcs = &[1, 3, 101, 110];
/// id-X448 (RFC 8410 section 3).
pub const X448: Arcs = &[1, 3, 101, 111];
/// id-Ed25519 (RFC 8410 section 3).
pub const ED25519: Arcs = &[1, 3, 101, 112];
/// id-dsa (RFC 3279 section 2.3.2).
pub const DSA: Arcs = &[1, 2, 840, 10_040, 4, 1];
/// id-dsa-with-sha256 (RFC 5758 section 3.1).
pub const DSA_WITH_SHA256: Arcs = &[2, 16, 840, 1, 101, 3, 4, 3, 2];
/// id-ml-dsa-44 (RFC 9881 section 2).
pub const ML_DSA_44: Arcs = &[2, 16, 840, 1, 101, 3, 4, 3, 17];
/// id-ml-dsa-65 (RFC 9881 section 2).
pub const ML_DSA_65: Arcs = &[2, 16, 840, 1, 101, 3, 4, 3, 18];
/// id-ml-dsa-87 (RFC 9881 section 2).
pub const ML_DSA_87: Arcs = &[2, 16, 840, 1, 101, 3, 4, 3, 19];

/// id-at-commonName. The `id-at` identifiers through
/// [`ORGANIZATION_IDENTIFIER`] are from RFC 5280 appendix A.1, except
/// `ORGANIZATION_IDENTIFIER`, from X.520 (as ETSI EN 319 412-1 uses it).
pub const COMMON_NAME: Arcs = &[2, 5, 4, 3];
/// id-at-serialNumber.
pub const SERIAL_NUMBER: Arcs = &[2, 5, 4, 5];
/// id-at-countryName.
pub const COUNTRY_NAME: Arcs = &[2, 5, 4, 6];
/// id-at-localityName.
pub const LOCALITY_NAME: Arcs = &[2, 5, 4, 7];
/// id-at-stateOrProvinceName.
pub const STATE_OR_PROVINCE_NAME: Arcs = &[2, 5, 4, 8];
/// id-at-streetAddress.
pub const STREET_ADDRESS: Arcs = &[2, 5, 4, 9];
/// id-at-organizationName.
pub const ORGANIZATION_NAME: Arcs = &[2, 5, 4, 10];
/// id-at-organizationalUnitName.
pub const ORGANIZATIONAL_UNIT_NAME: Arcs = &[2, 5, 4, 11];
/// id-at-businessCategory.
pub const BUSINESS_CATEGORY: Arcs = &[2, 5, 4, 15];
/// id-at-postalCode.
pub const POSTAL_CODE: Arcs = &[2, 5, 4, 17];
/// id-at-title (RFC 5280 appendix A.1).
pub const TITLE: Arcs = &[2, 5, 4, 12];
/// id-at-pseudonym (RFC 5280 appendix A.1).
pub const PSEUDONYM: Arcs = &[2, 5, 4, 65];
/// id-at-organizationIdentifier.
pub const ORGANIZATION_IDENTIFIER: Arcs = &[2, 5, 4, 97];
/// id-domainComponent (RFC 4519 2.4; RFC 5280 appendix A.1 lists it).
pub const DOMAIN_COMPONENT: Arcs = &[0, 9, 2342, 19_200_300, 100, 1, 25];
/// id-emailAddress (PKCS #9, as RFC 5280 appendix A.1 lists it).
pub const EMAIL_ADDRESS: Arcs = &[1, 2, 840, 113_549, 1, 9, 1];
/// jurisdictionLocalityName. The jurisdiction identifiers are from the
/// CA/Browser Forum EV Guidelines 9.2.4.
pub const JURISDICTION_LOCALITY: Arcs = &[1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 1];
/// jurisdictionStateOrProvinceName (EV guidelines).
pub const JURISDICTION_STATE_OR_PROVINCE: Arcs = &[1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 2];
/// jurisdictionCountryName (EV guidelines).
pub const JURISDICTION_COUNTRY: Arcs = &[1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3];

/// id-ce-subjectDirectoryAttributes. The `id-ce` identifiers through
/// [`INHIBIT_ANY_POLICY`] and [`ANY_POLICY`] are from RFC 5280 4.2.1
/// (appendix A.2), [`AUTHORITY_INFO_ACCESS`] and [`SUBJECT_INFO_ACCESS`]
/// from 4.2.2.
pub const SUBJECT_DIRECTORY_ATTRIBUTES: Arcs = &[2, 5, 29, 9];
/// id-ce-subjectKeyIdentifier.
pub const SUBJECT_KEY_IDENTIFIER: Arcs = &[2, 5, 29, 14];
/// id-ce-keyUsage.
pub const KEY_USAGE: Arcs = &[2, 5, 29, 15];
/// id-ce-subjectAltName.
pub const SUBJECT_ALT_NAME: Arcs = &[2, 5, 29, 17];
/// id-ce-issuerAltName.
pub const ISSUER_ALT_NAME: Arcs = &[2, 5, 29, 18];
/// id-ce-basicConstraints.
pub const BASIC_CONSTRAINTS: Arcs = &[2, 5, 29, 19];
/// id-ce-nameConstraints.
pub const NAME_CONSTRAINTS: Arcs = &[2, 5, 29, 30];
/// id-ce-cRLDistributionPoints.
pub const CRL_DISTRIBUTION_POINTS: Arcs = &[2, 5, 29, 31];
/// id-ce-certificatePolicies.
pub const CERTIFICATE_POLICIES: Arcs = &[2, 5, 29, 32];
/// id-ce-policyMappings.
pub const POLICY_MAPPINGS: Arcs = &[2, 5, 29, 33];
/// id-ce-authorityKeyIdentifier.
pub const AUTHORITY_KEY_IDENTIFIER: Arcs = &[2, 5, 29, 35];
/// id-ce-policyConstraints.
pub const POLICY_CONSTRAINTS: Arcs = &[2, 5, 29, 36];
/// id-ce-extKeyUsage.
pub const EXT_KEY_USAGE: Arcs = &[2, 5, 29, 37];
/// id-ce-freshestCRL.
pub const FRESHEST_CRL: Arcs = &[2, 5, 29, 46];
/// id-ce-inhibitAnyPolicy.
pub const INHIBIT_ANY_POLICY: Arcs = &[2, 5, 29, 54];
/// id-pe-authorityInfoAccess.
pub const AUTHORITY_INFO_ACCESS: Arcs = &[1, 3, 6, 1, 5, 5, 7, 1, 1];
/// id-pe-subjectInfoAccess.
pub const SUBJECT_INFO_ACCESS: Arcs = &[1, 3, 6, 1, 5, 5, 7, 1, 11];
/// anyPolicy.
pub const ANY_POLICY: Arcs = &[2, 5, 29, 32, 0];
/// id-qt-cps, the CPS pointer qualifier (RFC 5280 4.2.1.4 and appendix
/// A.2).
pub const QT_CPS: Arcs = &[1, 3, 6, 1, 5, 5, 7, 2, 1];
/// id-qt-unotice, the user notice qualifier.
pub const QT_UNOTICE: Arcs = &[1, 3, 6, 1, 5, 5, 7, 2, 2];
/// id-ad-ocsp (RFC 5280 4.2.2.1).
pub const AD_OCSP: Arcs = &[1, 3, 6, 1, 5, 5, 7, 48, 1];
/// id-ad-caIssuers.
pub const AD_CA_ISSUERS: Arcs = &[1, 3, 6, 1, 5, 5, 7, 48, 2];
/// id-ad-timeStamping (RFC 5280 4.2.2.2).
pub const AD_TIME_STAMPING: Arcs = &[1, 3, 6, 1, 5, 5, 7, 48, 3];
/// id-ad-caRepository (RFC 5280 4.2.2.2).
pub const AD_CA_REPOSITORY: Arcs = &[1, 3, 6, 1, 5, 5, 7, 48, 5];

/// id-kp-serverAuth. The key purposes are from RFC 5280 4.2.1.12.
pub const KP_SERVER_AUTH: Arcs = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
/// id-kp-clientAuth.
pub const KP_CLIENT_AUTH: Arcs = &[1, 3, 6, 1, 5, 5, 7, 3, 2];
/// id-kp-codeSigning.
pub const KP_CODE_SIGNING: Arcs = &[1, 3, 6, 1, 5, 5, 7, 3, 3];
/// id-kp-emailProtection.
pub const KP_EMAIL_PROTECTION: Arcs = &[1, 3, 6, 1, 5, 5, 7, 3, 4];
/// id-kp-timeStamping.
pub const KP_TIME_STAMPING: Arcs = &[1, 3, 6, 1, 5, 5, 7, 3, 8];
/// id-kp-OCSPSigning.
pub const KP_OCSP_SIGNING: Arcs = &[1, 3, 6, 1, 5, 5, 7, 3, 9];
/// anyExtendedKeyUsage.
pub const ANY_EXTENDED_KEY_USAGE: Arcs = &[2, 5, 29, 37, 0];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::{Body, collect_labels, decode_oid, oid};

    const ALL: &[(&str, Arcs)] = &[
        ("RSA_ENCRYPTION", RSA_ENCRYPTION),
        ("SHA256_WITH_RSA", SHA256_WITH_RSA),
        ("SHA384_WITH_RSA", SHA384_WITH_RSA),
        ("SHA512_WITH_RSA", SHA512_WITH_RSA),
        ("RSASSA_PSS", RSASSA_PSS),
        ("MGF1", MGF1),
        ("SHA256", SHA256),
        ("SHA384", SHA384),
        ("SHA512", SHA512),
        ("EC_PUBLIC_KEY", EC_PUBLIC_KEY),
        ("SECP256R1", SECP256R1),
        ("SECP384R1", SECP384R1),
        ("SECP521R1", SECP521R1),
        ("ECDSA_WITH_SHA256", ECDSA_WITH_SHA256),
        ("ECDSA_WITH_SHA384", ECDSA_WITH_SHA384),
        ("ECDSA_WITH_SHA512", ECDSA_WITH_SHA512),
        ("X25519", X25519),
        ("X448", X448),
        ("ED25519", ED25519),
        ("DSA", DSA),
        ("DSA_WITH_SHA256", DSA_WITH_SHA256),
        ("ML_DSA_44", ML_DSA_44),
        ("ML_DSA_65", ML_DSA_65),
        ("ML_DSA_87", ML_DSA_87),
        ("COMMON_NAME", COMMON_NAME),
        ("SERIAL_NUMBER", SERIAL_NUMBER),
        ("COUNTRY_NAME", COUNTRY_NAME),
        ("LOCALITY_NAME", LOCALITY_NAME),
        ("STATE_OR_PROVINCE_NAME", STATE_OR_PROVINCE_NAME),
        ("STREET_ADDRESS", STREET_ADDRESS),
        ("ORGANIZATION_NAME", ORGANIZATION_NAME),
        ("ORGANIZATIONAL_UNIT_NAME", ORGANIZATIONAL_UNIT_NAME),
        ("BUSINESS_CATEGORY", BUSINESS_CATEGORY),
        ("POSTAL_CODE", POSTAL_CODE),
        ("TITLE", TITLE),
        ("PSEUDONYM", PSEUDONYM),
        ("ORGANIZATION_IDENTIFIER", ORGANIZATION_IDENTIFIER),
        ("DOMAIN_COMPONENT", DOMAIN_COMPONENT),
        ("EMAIL_ADDRESS", EMAIL_ADDRESS),
        ("JURISDICTION_LOCALITY", JURISDICTION_LOCALITY),
        (
            "JURISDICTION_STATE_OR_PROVINCE",
            JURISDICTION_STATE_OR_PROVINCE,
        ),
        ("JURISDICTION_COUNTRY", JURISDICTION_COUNTRY),
        ("SUBJECT_DIRECTORY_ATTRIBUTES", SUBJECT_DIRECTORY_ATTRIBUTES),
        ("SUBJECT_KEY_IDENTIFIER", SUBJECT_KEY_IDENTIFIER),
        ("KEY_USAGE", KEY_USAGE),
        ("SUBJECT_ALT_NAME", SUBJECT_ALT_NAME),
        ("ISSUER_ALT_NAME", ISSUER_ALT_NAME),
        ("BASIC_CONSTRAINTS", BASIC_CONSTRAINTS),
        ("NAME_CONSTRAINTS", NAME_CONSTRAINTS),
        ("CRL_DISTRIBUTION_POINTS", CRL_DISTRIBUTION_POINTS),
        ("CERTIFICATE_POLICIES", CERTIFICATE_POLICIES),
        ("POLICY_MAPPINGS", POLICY_MAPPINGS),
        ("AUTHORITY_KEY_IDENTIFIER", AUTHORITY_KEY_IDENTIFIER),
        ("POLICY_CONSTRAINTS", POLICY_CONSTRAINTS),
        ("EXT_KEY_USAGE", EXT_KEY_USAGE),
        ("FRESHEST_CRL", FRESHEST_CRL),
        ("INHIBIT_ANY_POLICY", INHIBIT_ANY_POLICY),
        ("AUTHORITY_INFO_ACCESS", AUTHORITY_INFO_ACCESS),
        ("SUBJECT_INFO_ACCESS", SUBJECT_INFO_ACCESS),
        ("ANY_POLICY", ANY_POLICY),
        ("QT_CPS", QT_CPS),
        ("QT_UNOTICE", QT_UNOTICE),
        ("AD_OCSP", AD_OCSP),
        ("AD_CA_ISSUERS", AD_CA_ISSUERS),
        ("AD_TIME_STAMPING", AD_TIME_STAMPING),
        ("AD_CA_REPOSITORY", AD_CA_REPOSITORY),
        ("KP_SERVER_AUTH", KP_SERVER_AUTH),
        ("KP_CLIENT_AUTH", KP_CLIENT_AUTH),
        ("KP_CODE_SIGNING", KP_CODE_SIGNING),
        ("KP_EMAIL_PROTECTION", KP_EMAIL_PROTECTION),
        ("KP_TIME_STAMPING", KP_TIME_STAMPING),
        ("KP_OCSP_SIGNING", KP_OCSP_SIGNING),
        ("ANY_EXTENDED_KEY_USAGE", ANY_EXTENDED_KEY_USAGE),
    ];

    #[test]
    fn every_oid_is_a_distinct_valid_encoding_that_decodes_to_its_arcs() {
        for (i, (name, arcs)) in ALL.iter().enumerate() {
            let node = oid(arcs);
            assert!(collect_labels(&node).is_empty(), "{name}");
            let Body::Primitive(contents) = &node.body else {
                panic!("{name}: not primitive");
            };
            let decoded = decode_oid(contents);
            assert!(decoded.valid, "{name}");
            let got: Vec<u64> = decoded
                .arcs
                .iter()
                .map(|a| u64::try_from(a.expect("arc fits")).expect("arc fits u64"))
                .collect();
            assert_eq!(got, *arcs, "{name}");
            for (other, other_arcs) in &ALL[..i] {
                assert_ne!(arcs, other_arcs, "{name} duplicates {other}");
            }
        }
    }

    #[test]
    fn well_known_contents_match_their_published_encodings() {
        // The contents octets of the OIDs in BR 7.1.3.
        let contents = |arcs: Arcs| {
            let node = oid(arcs);
            match &node.body {
                Body::Primitive(c) => c.clone(),
                _ => unreachable!(),
            }
        };
        assert_eq!(
            contents(RSA_ENCRYPTION),
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]
        );
        assert_eq!(
            contents(EC_PUBLIC_KEY),
            [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
        );
        assert_eq!(contents(SECP384R1), [0x2b, 0x81, 0x04, 0x00, 0x22]);
        assert_eq!(
            contents(SHA256),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        );
        assert_eq!(contents(COMMON_NAME), [0x55, 0x04, 0x03]);
    }
}
