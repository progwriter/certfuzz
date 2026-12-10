/* SPDX-License-Identifier: Apache-2.0 */
/*
 * What the shims of the OpenSSL-API libraries (AWS-LC, OpenSSL, BoringSSL)
 * share. ossl.c implements the adapter (parse and verify on top of d2i_X509,
 * X509_verify and the X509 accessors, path on top of X509_verify_cert); a
 * shim, <lib>/shim.c, supplies what differs between the libraries: the
 * declaration, the conversion of a time, the validation time and flags of a
 * path, and the start-up of the library. ossl.c must not hold anything that
 * is specific to one library except under a library macro.
 */
#ifndef CERTFUZZ_OSSL_H
#define CERTFUZZ_OSSL_H

#include <stdint.h>

#include <openssl/asn1.h>
#include <openssl/x509.h>

#include "certfuzz_adapter.h"

typedef struct cf_ossl_lib {
	const cf_handshake *handshake;
	/* Called once, before the first request; may be NULL. */
	void (*init)(void);
	/* The instant of an ASN1_TIME as the library reads it; 0 on failure. */
	int (*time_to_unix)(const ASN1_TIME *t, int64_t *out);
	/* Sets the validation time of a path; 0 if the library cannot take t. */
	int (*set_time)(X509_VERIFY_PARAM *param, int64_t t);
	/* The X509_V_FLAG_* a path sets besides CF_OSSL_PATH_FLAGS. */
	unsigned long path_flags;
	/* What X509_NAME_get0_der returns: the bytes received or the library's
	 * re-encoding of the name. */
	cf_provenance name_provenance;
} cf_ossl_lib;

/*
 * The flags of every path. A certificate of the store is a trust anchor
 * whether or not it is self-signed (the anchors of a request are anchors), and
 * the store is searched before the intermediates: the default of OpenSSL and
 * AWS-LC, set so that it is stated (BoringSSL always does it and defines the
 * flag as 0). With it, neither OpenSSL nor AWS-LC builds alternative chains.
 */
#define CF_OSSL_PATH_FLAGS (X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_TRUSTED_FIRST)

/* The knobs of a path, for the build string of a handshake. */
#define CF_OSSL_PATH_KNOBS                                                                   \
	"path: X509_STORE of the anchors (no default paths, no config), PARTIAL_CHAIN, "     \
	"TRUSTED_FIRST, time always set, hostflags NEVER_CHECK_SUBJECT; purpose, host, ip, " \
	"email, depth and POLICY_CHECK (with EXPLICIT_POLICY, INHIBIT_ANY, INHIBIT_MAP, "    \
	"set1_policies) only when asked"

/*
 * The features the three libraries share; see the shims for the sources.
 * PolicyExtensions: X509_supported_extension() names certificatePolicies,
 * policyConstraints, policyMappings and inhibitAnyPolicy (aws-lc 5.15.0
 * crypto/x509/v3_purp.c:146-152, openssl 3.5.9 v3_purp.c:323-335, boringssl
 * 0.20261105.0 v3_purp.cc:246-251), so the verifier does not refuse a
 * certificate that marks one critical as an unhandled critical extension
 * (X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION), and parse and verify do not look
 * at the flag. AkidIssuerMatching: every issuer candidate goes through
 * X509_check_akid() (aws-lc 5.15.0 crypto/x509/v3_purp.c:540 in
 * X509_check_issued(), called by x509_check_issued_with_callback() at
 * x509_vfy.c:518; openssl 3.5.9 crypto/x509/v3_purp.c:997 in
 * ossl_x509_likely_issued(), which the verifier calls from its own
 * check_issued() (x509_vfy.c:471, the call at :473), not through
 * X509_check_issued();
 * boringssl 0.20261105.0 crypto/x509/v3_purp.cc:441, called at
 * x509_vfy.cc:955). It refuses a keyIdentifier other than the candidate's
 * subjectKeyIdentifier (aws-lc :558, openssl :1029, boringssl :460; not
 * checked when the candidate has none), an authorityCertSerialNumber other
 * than the candidate's serial (:563, :1032, :465) and a first directoryName of
 * authorityCertIssuer other than the candidate's issuer name (:568, :1035,
 * :470). tests/c_path.rs checks the keyIdentifier and serial forms.
 */
#define CF_OSSL_PATH_FEATURES                                                                   \
	(CF_BIT(CF_FEATURE_PEER_NAME_DNS) | CF_BIT(CF_FEATURE_PEER_NAME_IP) |                      \
	 CF_BIT(CF_FEATURE_PEER_NAME_EMAIL) | CF_BIT(CF_FEATURE_PURPOSE_CHECK) |                   \
	 CF_BIT(CF_FEATURE_KEY_USAGE_CHECK) | CF_BIT(CF_FEATURE_MAX_DEPTH) |                       \
	 CF_BIT(CF_FEATURE_POLICY_CHECK) | CF_BIT(CF_FEATURE_NAME_CONSTRAINTS_DNS) |               \
	 CF_BIT(CF_FEATURE_NAME_CONSTRAINTS_EMAIL) | CF_BIT(CF_FEATURE_NAME_CONSTRAINTS_DN) |      \
	 CF_BIT(CF_FEATURE_NAME_CONSTRAINTS_URI) | CF_BIT(CF_FEATURE_CHECKS_ANCHOR_VALIDITY) |     \
	 CF_BIT(CF_FEATURE_CHECKS_ANCHOR_BASIC_CONSTRAINTS) |                                      \
	 CF_BIT(CF_FEATURE_ANCHOR_OFFERED_AS_INTERMEDIATE) | CF_BIT(CF_FEATURE_CA_CERT_AS_ANCHOR) | \
	 CF_BIT(CF_FEATURE_REPORTS_CHAIN) | CF_BIT(CF_FEATURE_AKID_ISSUER_MATCHING) |             \
	 CF_BIT(CF_FEATURE_POLICY_EXTENSIONS))

/* Defined by the shim. */
extern const cf_ossl_lib CF_OSSL_LIB;

#endif
