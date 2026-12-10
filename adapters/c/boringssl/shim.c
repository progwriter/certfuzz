/* SPDX-License-Identifier: Apache-2.0 */
/* The BoringSSL shim: the declaration, over the code of common/ossl.c. */
#include <openssl/crypto.h>

#include "../common/ossl.h"

/* check_policy() runs on every path (X509_verify_cert() in
 * crypto/x509/x509_vfy.cc), so a policyConstraints extension binds a path
 * that asks for no policy, which the other two check only under
 * POLICY_CHECK. */
#define BUILD                                       \
	CF_VARIANT ", " __VERSION__ "; " CF_OSSL_PATH_KNOBS \
	"; policy constraints always enforced"

/*
 * Verified by tests/c_targets.rs. BoringSSL refuses a modulus below 512 bits
 * (OPENSSL_RSA_MIN_MODULUS_BITS) or above 16384 (rsa_check_public_key); the
 * other minimums are the smallest modulus the signature fits in. It has no
 * DSA, and refuses RSASSA-PSS with SHA-1 (X509_R_INVALID_PSS_PARAMETERS).
 * ML-DSA is verified (the three levels). A path verifies with X509_verify too,
 * but verify_signature() in crypto/x509/x509_vfy.cc refuses SHA-1 unless
 * X509_V_FLAG_ALLOW_SHA1 is set (sig_nid_allowed()), which the shim leaves
 * off as the library's default, so RSA PKCS#1 with SHA-1 is not declared for
 * a path.
 */
#define ALGS(op)                                        \
	{ op, CF_SIG_RSA_PKCS1_SHA256, 1, 512, 16384 }, \
	{ op, CF_SIG_RSA_PKCS1_SHA384, 1, 617, 16384 }, \
	{ op, CF_SIG_RSA_PKCS1_SHA512, 1, 745, 16384 }, \
	{ op, CF_SIG_RSA_PSS_SHA256, 1, 522, 16384 },   \
	{ op, CF_SIG_RSA_PSS_SHA384, 1, 778, 16384 },   \
	{ op, CF_SIG_RSA_PSS_SHA512, 1, 1034, 16384 },  \
	{ op, CF_SIG_ECDSA_P256_SHA256, 0, 0, 0 },      \
	{ op, CF_SIG_ECDSA_P384_SHA384, 0, 0, 0 },      \
	{ op, CF_SIG_ECDSA_P521_SHA512, 0, 0, 0 },      \
	{ op, CF_SIG_ED25519, 0, 0, 0 },                \
	{ op, CF_SIG_ML_DSA_44, 0, 0, 0 },              \
	{ op, CF_SIG_ML_DSA_65, 0, 0, 0 },              \
	{ op, CF_SIG_ML_DSA_87, 0, 0, 0 },

static const cf_sig_alg_entry SIG_ALGS[] = {
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA1, 1, 512, 16384 },
	ALGS(CF_OP_VERIFY) ALGS(CF_OP_PATH)
};

/*
 * The path features, from crypto/x509/x509_vfy.cc and v3_*.cc of
 * 0.20261105.0 (tests/c_path.rs checks each): peer names in check_id(); the
 * purpose in check_chain_extensions() through X509_check_purpose() (the EKU of
 * every certificate, the keyUsage of the leaf); keyCertSign in
 * X509_check_issued() and check_ca(); the depth as max_chain in
 * X509_verify_cert(); policies in check_policy(), always run; the anchor's
 * validity in check_chain_signatures_and_time() and its basicConstraints in
 * check_chain_extensions() (must_be_ca above the leaf). nc_match_single() of
 * v3_ncons.cc knows directoryName, dNSName, rfc822Name and URI, and answers
 * X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE for an iPAddress subtree that a name
 * of the leaf meets (fail closed), so NameConstraintsIp is not declared. Not a
 * backtracking builder: X509_verify_cert() takes the first issuer of the
 * store, else of the intermediates, in list order (find_issuer()), with no
 * alternative chain.
 */
static const cf_handshake HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = "boringssl",
	.version = CF_LIB_VERSION,
	.build = BUILD,
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY) | CF_BIT(CF_OP_PATH),
	.fields = CF_BIT(CF_FIELD_SERIAL) | CF_BIT(CF_FIELD_ISSUER) | CF_BIT(CF_FIELD_SUBJECT) |
		  CF_BIT(CF_FIELD_VALIDITY) | CF_BIT(CF_FIELD_SPKI) | CF_BIT(CF_FIELD_EXTENSIONS),
	.features = CF_BIT(CF_FEATURE_REJECTS_TRAILING_DATA) | CF_OSSL_PATH_FEATURES,
	.sig_algs = SIG_ALGS,
	.sig_alg_count = sizeof(SIG_ALGS) / sizeof(SIG_ALGS[0]),
};

static int time_to_unix(const ASN1_TIME *t, int64_t *out)
{
	return ASN1_TIME_to_posix(t, out);
}

static int set_time(X509_VERIFY_PARAM *param, int64_t t)
{
	X509_VERIFY_PARAM_set_time_posix(param, t);
	return 1;
}

const cf_ossl_lib CF_OSSL_LIB = {
	.handshake = &HANDSHAKE,
	.init = NULL,
	.time_to_unix = time_to_unix,
	.set_time = set_time,
	/* X509_V_FLAG_X509_STRICT is defined as 0 (its checks are said to be on). */
	.path_flags = 0,
	/* X509_NAME_get0_der encodes the parsed entries again, sorting each RDN
	 * (x509_marshal_name_entries in crypto/x509/x_name.cc). */
	.name_provenance = CF_PROV_REENCODED,
};
