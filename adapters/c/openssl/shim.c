/* SPDX-License-Identifier: Apache-2.0 */
/* The OpenSSL shim: the declaration, over the code of common/ossl.c. */
#define _DEFAULT_SOURCE

#include <time.h>

#include <openssl/crypto.h>

#include "../common/ossl.h"

#define BUILD CF_VARIANT ", " __VERSION__

/*
 * Verified by tests/c_targets.rs against certificates of every size from 300
 * to 1200 bits that certfuzz can sign: the minimum of each algorithm is the
 * smallest modulus its signature fits in (PKCS#1 v1.5: the DigestInfo and 11
 * octets; PSS: the digest, a salt as long, and 2 octets), and the verify
 * path has no minimum of its own (RSA_MIN_MODULUS_BITS only gates key
 * generation). The maximum is OPENSSL_RSA_MAX_MODULUS_BITS (16384) of
 * crypto/rsa/rsa_ossl.c; the boundary is tested, the verification at that
 * size is not (no such key is made). DSA is the 2048-bit p of the only DSA
 * key certfuzz has.
 */
static const cf_sig_alg_entry SIG_ALGS[] = {
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA1, 1, 361, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA256, 1, 489, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA384, 1, 617, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA512, 1, 745, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PSS_SHA1, 1, 330, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PSS_SHA256, 1, 522, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PSS_SHA384, 1, 778, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PSS_SHA512, 1, 1034, 16384 },
	{ CF_OP_VERIFY, CF_SIG_ECDSA_P256_SHA256, 0, 0, 0 },
	{ CF_OP_VERIFY, CF_SIG_ECDSA_P384_SHA384, 0, 0, 0 },
	{ CF_OP_VERIFY, CF_SIG_ECDSA_P521_SHA512, 0, 0, 0 },
	{ CF_OP_VERIFY, CF_SIG_ED25519, 0, 0, 0 },
	{ CF_OP_VERIFY, CF_SIG_ML_DSA_44, 0, 0, 0 },
	{ CF_OP_VERIFY, CF_SIG_ML_DSA_65, 0, 0, 0 },
	{ CF_OP_VERIFY, CF_SIG_ML_DSA_87, 0, 0, 0 },
	{ CF_OP_VERIFY, CF_SIG_DSA_SHA256, 1, 2048, 2048 },
};

static const cf_handshake HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = "openssl",
	.version = OPENSSL_VERSION_STR,
	.build = BUILD,
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY),
	.fields = CF_BIT(CF_FIELD_SERIAL) | CF_BIT(CF_FIELD_ISSUER) | CF_BIT(CF_FIELD_SUBJECT) |
		  CF_BIT(CF_FIELD_VALIDITY) | CF_BIT(CF_FIELD_SPKI) | CF_BIT(CF_FIELD_EXTENSIONS),
	.features = CF_BIT(CF_FEATURE_REJECTS_TRAILING_DATA),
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

const cf_ossl_lib CF_OSSL_LIB = {
	.handshake = &HANDSHAKE,
	.init = init,
	.time_to_unix = time_to_unix,
};
