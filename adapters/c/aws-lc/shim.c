/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The AWS-LC shim: the declaration, over the code of common/ossl.c. Every
 * pinned AWS-LC version builds it, as the target CF_LIB_NAME; what differs
 * between them is chosen by the API version of the headers, and a version
 * whose declaration has not been checked does not build.
 */
#include <openssl/base.h>
#include <openssl/crypto.h>

#include "../common/ossl.h"

/*
 * The FIPS 3.6.0 branch (API version 30) has no ML-DSA (no NID_MLDSA44 in
 * include/openssl/nid.h, no crypto/evp_extra/p_pqdsa_asn1.c), no DSA
 * verification (no dsa_pkey_meth in non_fips_pkey_evp_methods[] of
 * crypto/evp_extra/p_methods.c:10, so EVP answers UNSUPPORTED_ALGORITHM), and
 * no iPAddress name constraints (nc_match_single() at
 * crypto/x509/v3_ncons.c:360 answers X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE
 * for them). Its check_chain_extensions() checks only the untrusted
 * certificates (the loop to last_untrusted at crypto/x509/x509_vfy.c:644), so
 * the basicConstraints, purpose and critical extensions of an anchor are not
 * checked. 5.12.0 (37) and 5.15.0 (38) have all four (p_pqdsa_asn1.c;
 * dsa_pkey_meth at p_methods.c:13 in both; the GEN_IPADD case of
 * nc_match_single() at v3_ncons.c:471 and :477; the loop over the whole chain
 * at x509_vfy.c:639 and :659).
 */
#if AWSLC_API_VERSION == 30
#define CF_AWS_LC_ML_DSA 0
#define CF_AWS_LC_DSA 0
#define CF_AWS_LC_NC_IP 0
#define CF_AWS_LC_ANCHOR_BC 0
#elif AWSLC_API_VERSION == 37 || AWSLC_API_VERSION == 38
#define CF_AWS_LC_ML_DSA 1
#define CF_AWS_LC_DSA 1
#define CF_AWS_LC_NC_IP 1
#define CF_AWS_LC_ANCHOR_BC 1
#else
#error "the declaration of this AWS-LC API version has not been checked"
#endif

#define BUILD CF_VARIANT ", " __VERSION__ "; " CF_OSSL_PATH_KNOBS

#if CF_AWS_LC_ML_DSA
#define ML_DSA(op)                         \
	{ op, CF_SIG_ML_DSA_44, 0, 0, 0 }, \
	{ op, CF_SIG_ML_DSA_65, 0, 0, 0 }, \
	{ op, CF_SIG_ML_DSA_87, 0, 0, 0 },
#else
#define ML_DSA(op)
#endif

#if CF_AWS_LC_DSA
#define DSA(op) { op, CF_SIG_DSA_SHA256, 1, 2048, 2048 },
#else
#define DSA(op)
#endif

/*
 * Verified by tests/c_targets.rs against certificates of every size from 300
 * to 1200 bits that certfuzz can sign: the minimum of each algorithm is the
 * smallest modulus its signature fits in (PKCS#1 v1.5: the DigestInfo and 11
 * octets; PSS: the digest, a salt as long, and 2 octets), and the library
 * checks no minimum of its own, in FIPS mode too. The maximum is the 16 * 1024
 * bits of is_public_component_of_rsa_key_good() in
 * crypto/fipsmodule/rsa/rsa.c (:1098 in 5.15.0 and 5.12.0, :1130 in FIPS
 * 3.6.0); the boundary is tested, the verification at that size is not (no
 * such key is made). DSA is the 2048-bit p of the only DSA key certfuzz has.
 * A path verifies with X509_verify too (internal_verify() in
 * crypto/x509/x509_vfy.c), with no algorithm or key size rule of its own, so
 * it has the same table.
 */
#define ALGS(op) \
	{ op, CF_SIG_RSA_PKCS1_SHA1, 1, 361, 16384 },   \
	{ op, CF_SIG_RSA_PKCS1_SHA256, 1, 489, 16384 }, \
	{ op, CF_SIG_RSA_PKCS1_SHA384, 1, 617, 16384 }, \
	{ op, CF_SIG_RSA_PKCS1_SHA512, 1, 745, 16384 }, \
	{ op, CF_SIG_RSA_PSS_SHA1, 1, 330, 16384 },     \
	{ op, CF_SIG_RSA_PSS_SHA256, 1, 522, 16384 },   \
	{ op, CF_SIG_RSA_PSS_SHA384, 1, 778, 16384 },   \
	{ op, CF_SIG_RSA_PSS_SHA512, 1, 1034, 16384 },  \
	{ op, CF_SIG_ECDSA_P256_SHA256, 0, 0, 0 },      \
	{ op, CF_SIG_ECDSA_P384_SHA384, 0, 0, 0 },      \
	{ op, CF_SIG_ECDSA_P521_SHA512, 0, 0, 0 },      \
	{ op, CF_SIG_ED25519, 0, 0, 0 },                \
	ML_DSA(op)                                      \
	DSA(op)

static const cf_sig_alg_entry SIG_ALGS[] = { ALGS(CF_OP_VERIFY) ALGS(CF_OP_PATH) };

/*
 * The path features, from crypto/x509/x509_vfy.c and v3_*.c of v5.15.0, and
 * the same functions of 5.12.0 and FIPS 3.6.0 (tests/c_path.rs checks each):
 * peer names in check_id(); the purpose in check_chain_extensions() through
 * X509_check_purpose() (the EKU of every certificate, the keyUsage of the
 * leaf); keyCertSign in X509_check_issued() and check_ca(); the depth as
 * max_chain in X509_verify_cert(); policies in check_policy(); the anchor's
 * validity in internal_verify() and its basicConstraints in
 * check_chain_extensions() (must_be_ca for every certificate above the leaf;
 * not the anchor in FIPS 3.6.0, see above);
 * name constraints of the five kinds (four in FIPS 3.6.0, see above) in
 * nc_match_single() of v3_ncons.c. Not a backtracking builder: an issuer
 * matches by name, key identifier and keyCertSign (X509_check_issued()), and
 * find_issuer() for the intermediates and X509_STORE_CTX_get1_issuer() in
 * x509_lu.c for the store take the first match that is valid at the time, or
 * else the last match; with TRUSTED_FIRST no alternative chain is tried.
 */
static const cf_handshake HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = CF_LIB_NAME,
	.version = AWSLC_VERSION_NUMBER_STRING,
	.build = BUILD,
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY) | CF_BIT(CF_OP_PATH),
	.fields = CF_BIT(CF_FIELD_SERIAL) | CF_BIT(CF_FIELD_ISSUER) | CF_BIT(CF_FIELD_SUBJECT) |
		  CF_BIT(CF_FIELD_VALIDITY) | CF_BIT(CF_FIELD_SPKI) | CF_BIT(CF_FIELD_EXTENSIONS),
	.features = CF_BIT(CF_FEATURE_REJECTS_TRAILING_DATA) |
		    (CF_OSSL_PATH_FEATURES &
		     ~(CF_AWS_LC_ANCHOR_BC ? 0 : CF_BIT(CF_FEATURE_CHECKS_ANCHOR_BASIC_CONSTRAINTS))) |
		    (CF_AWS_LC_NC_IP ? CF_BIT(CF_FEATURE_NAME_CONSTRAINTS_IP) : 0),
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
	/* X509_NAME_get0_der returns the bytes the name was parsed from. */
	.name_provenance = CF_PROV_ORIGINAL,
};
