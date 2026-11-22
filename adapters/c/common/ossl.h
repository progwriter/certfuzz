/* SPDX-License-Identifier: Apache-2.0 */
/*
 * What the shims of the OpenSSL-API libraries (AWS-LC, OpenSSL, BoringSSL)
 * share. ossl.c implements the target (parse and verify on top of d2i_X509,
 * X509_verify and the X509 accessors); a shim, <lib>/shim.c, supplies what
 * differs between the libraries: the declaration, the conversion of a time
 * and the start-up of the library. ossl.c must not hold anything that is
 * specific to one library except under a library macro.
 */
#ifndef CERTFUZZ_OSSL_H
#define CERTFUZZ_OSSL_H

#include <stdint.h>

#include <openssl/asn1.h>

#include "certfuzz_target.h"

typedef struct cf_ossl_lib {
	const cf_handshake *handshake;
	/* Called once, before the first request; may be NULL. */
	void (*init)(void);
	/* The instant of an ASN1_TIME as the library reads it; 0 on failure. */
	int (*time_to_unix)(const ASN1_TIME *t, int64_t *out);
} cf_ossl_lib;

/* Defined by the shim. */
extern const cf_ossl_lib CF_OSSL_LIB;

#endif
