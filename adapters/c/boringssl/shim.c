/* SPDX-License-Identifier: Apache-2.0 */
/* The BoringSSL shim: the declaration, over the code of common/ossl.c. */
#include <openssl/crypto.h>

#include "../common/ossl.h"

#define BUILD CF_VARIANT ", " __VERSION__

/*
 * Verified by tests/c_targets.rs. BoringSSL refuses a modulus below 512 bits
 * (OPENSSL_RSA_MIN_MODULUS_BITS) or above 16384 (rsa_check_public_key); the
 * other minimums are the smallest modulus the signature fits in. It has no
 * DSA, and refuses RSASSA-PSS with SHA-1 (X509_R_INVALID_PSS_PARAMETERS).
 * ML-DSA is verified (the three levels).
 */
static const cf_sig_alg_entry SIG_ALGS[] = {
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA1, 1, 512, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA256, 1, 512, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA384, 1, 617, 16384 },
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA512, 1, 745, 16384 },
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
};

static const cf_handshake HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = "boringssl",
	.version = CF_LIB_VERSION,
	.build = BUILD,
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY),
	.fields = CF_BIT(CF_FIELD_SERIAL) | CF_BIT(CF_FIELD_ISSUER) | CF_BIT(CF_FIELD_SUBJECT) |
		  CF_BIT(CF_FIELD_VALIDITY) | CF_BIT(CF_FIELD_SPKI) | CF_BIT(CF_FIELD_EXTENSIONS),
	.features = CF_BIT(CF_FEATURE_REJECTS_TRAILING_DATA),
	.sig_algs = SIG_ALGS,
	.sig_alg_count = sizeof(SIG_ALGS) / sizeof(SIG_ALGS[0]),
};

static int time_to_unix(const ASN1_TIME *t, int64_t *out)
{
	return ASN1_TIME_to_posix(t, out);
}

const cf_ossl_lib CF_OSSL_LIB = {
	.handshake = &HANDSHAKE,
	.init = NULL,
	.time_to_unix = time_to_unix,
};
