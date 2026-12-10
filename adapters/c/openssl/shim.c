/* SPDX-License-Identifier: Apache-2.0 */
/* The OpenSSL shim: the declaration, over the code of common/ossl.c. */
#define _DEFAULT_SOURCE

#include <time.h>

#include <openssl/crypto.h>

#include "../common/ossl.h"

#define BUILD CF_VARIANT ", " __VERSION__ "; " CF_OSSL_PATH_KNOBS ", X509_STRICT"

/*
 * Verified by tests/c_targets.rs against certificates of every size from 300
 * to 1200 bits that certfuzz can sign: the minimum of each algorithm is the
 * smallest modulus its signature fits in (PKCS#1 v1.5: the DigestInfo and 11
 * octets; PSS: the digest, a salt as long, and 2 octets), and the verify
 * path has no minimum of its own (RSA_MIN_MODULUS_BITS only gates key
 * generation). The maximum is OPENSSL_RSA_MAX_MODULUS_BITS (16384) of
 * crypto/rsa/rsa_ossl.c; the boundary is tested, the verification at that
 * size is not (no such key is made). DSA is the 2048-bit p of the only DSA
 * key certfuzz has. A path verifies with X509_verify too (internal_verify() in
 * crypto/x509/x509_vfy.c), and with no auth_level set (the default -1) it
 * checks no key size or digest strength, so it has the same table.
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
	{ op, CF_SIG_ML_DSA_44, 0, 0, 0 },              \
	{ op, CF_SIG_ML_DSA_65, 0, 0, 0 },              \
	{ op, CF_SIG_ML_DSA_87, 0, 0, 0 },              \
	{ op, CF_SIG_DSA_SHA256, 1, 2048, 2048 },

static const cf_sig_alg_entry SIG_ALGS[] = { ALGS(CF_OP_VERIFY) ALGS(CF_OP_PATH) };

/*
 * The path features, from crypto/x509/x509_vfy.c and v3_*.c of 3.5.9
 * (tests/c_path.rs checks each): peer names in check_id(); the purpose in
 * check_extensions() through check_purpose() (the EKU of every certificate,
 * the keyUsage of the leaf); keyCertSign in check_ca() and, before each
 * signature, ossl_x509_signing_allowed(); the depth as max_depth in
 * build_chain(); policies in check_policy(); the anchor's validity in
 * internal_verify() ("also for trust anchor cert") and its basicConstraints in
 * check_extensions() (must_be_ca above the leaf, and cA TRUE under
 * X509_STRICT); name constraints of the five kinds in nc_match_single() of
 * v3_ncons.c. Not a backtracking builder: an issuer matches by name, key
 * identifier and a key of the type of the subject's signature algorithm
 * (ossl_x509_likely_issued() in v3_purp.c), get0_best_issuer_sk() takes the
 * first match that is valid at the time, or else the one with the latest
 * notAfter, and with TRUSTED_FIRST, the default, build_chain() tries no
 * alternative chain.
 */
static const cf_handshake HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = "openssl",
	.version = OPENSSL_VERSION_STR,
	.build = BUILD,
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY) | CF_BIT(CF_OP_PATH),
	.fields = CF_BIT(CF_FIELD_SERIAL) | CF_BIT(CF_FIELD_ISSUER) | CF_BIT(CF_FIELD_SUBJECT) |
		  CF_BIT(CF_FIELD_VALIDITY) | CF_BIT(CF_FIELD_SPKI) | CF_BIT(CF_FIELD_EXTENSIONS),
	.features = CF_BIT(CF_FEATURE_REJECTS_TRAILING_DATA) | CF_OSSL_PATH_FEATURES |
		    CF_BIT(CF_FEATURE_NAME_CONSTRAINTS_IP),
	.sig_algs = SIG_ALGS,
	.sig_alg_count = sizeof(SIG_ALGS) / sizeof(SIG_ALGS[0]),
};

static void init(void)
{
	/* Without it the first X509 call reads the system openssl.cnf. */
	OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
}

static int time_to_unix(const ASN1_TIME *t, int64_t *out)
{
	struct tm tm;
	time_t secs;

	if (!ASN1_TIME_to_tm(t, &tm))
		return 0;
	secs = timegm(&tm);
	if (secs == (time_t)-1 && tm.tm_year != 69)
		return 0;
	*out = (int64_t)secs;
	return 1;
}

static int set_time(X509_VERIFY_PARAM *param, int64_t t)
{
	time_t at = (time_t)t;

	if ((int64_t)at != t)
		return 0;
	X509_VERIFY_PARAM_set_time(param, at);
	return 1;
}

const cf_ossl_lib CF_OSSL_LIB = {
	.handshake = &HANDSHAKE,
	.init = init,
	.time_to_unix = time_to_unix,
	.set_time = set_time,
	/* The RFC 5280 profile checks of check_extensions(), as the x509-limbo
	 * harness runs OpenSSL. */
	.path_flags = X509_V_FLAG_X509_STRICT,
	/* X509_NAME_get0_der returns the bytes the name was parsed from. */
	.name_provenance = CF_PROV_ORIGINAL,
};
