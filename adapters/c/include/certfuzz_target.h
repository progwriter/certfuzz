/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The C ABI between the generic worker (worker/worker.c, which speaks the
 * certfuzz target protocol, spec/target-protocol.md) and a shim, the code
 * that wraps one X.509 stack.
 *
 * A shim exports one symbol, certfuzz_target_v1_get(), which returns a table
 * of static data and two functions. The worker calls parse() or verify()
 * once per request; the shim answers by calling the sink functions below on
 * the sink it was given, ending with exactly one of cf_accept(),
 * cf_reject() and cf_unsupported().
 *
 * Ownership: every pointer that crosses this interface is borrowed for the
 * duration of the call it is passed in and never freed by the other side.
 * The request bytes a shim receives stay valid until parse() or verify()
 * returns; the bytes it passes to a sink function are copied before that
 * function returns, so the shim may point into library-owned memory that it
 * releases afterwards. The handshake and everything it points to must stay
 * valid for the life of the process. A shim never allocates memory that the
 * worker frees, and the worker never allocates memory that a shim frees.
 *
 * The numeric ids are those of the tables of section 6 of the protocol
 * specification; they are fixed forever and zero is never assigned. The
 * "none" value 0 of the optional ids below is not an id.
 *
 * Calls that break the rules (a second verdict, a field reported twice, a view
 * for Verify, a general name tag above 30, no verdict at all) are a bug of the
 * shim: the worker sends ERROR and exits. The worker does not compare the
 * fields with the handshake: a field that is declared and left out, or
 * reported and not declared, is a contract violation that the host reports.
 */
#ifndef CERTFUZZ_TARGET_H
#define CERTFUZZ_TARGET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CERTFUZZ_TARGET_ABI_VERSION 1u
#define CERTFUZZ_CONTRACT_VERSION 1u

typedef enum cf_op {
	CF_OP_PARSE = 1,
	CF_OP_VERIFY = 2,
} cf_op;

typedef enum cf_sig_alg {
	CF_SIG_RSA_PKCS1_SHA1 = 1,
	CF_SIG_RSA_PKCS1_SHA256 = 2,
	CF_SIG_RSA_PKCS1_SHA384 = 3,
	CF_SIG_RSA_PKCS1_SHA512 = 4,
	CF_SIG_RSA_PSS_SHA1 = 5,
	CF_SIG_RSA_PSS_SHA256 = 6,
	CF_SIG_RSA_PSS_SHA384 = 7,
	CF_SIG_RSA_PSS_SHA512 = 8,
	CF_SIG_ECDSA_P256_SHA256 = 9,
	CF_SIG_ECDSA_P384_SHA384 = 10,
	CF_SIG_ECDSA_P521_SHA512 = 11,
	CF_SIG_ED25519 = 12,
	CF_SIG_ML_DSA_44 = 13,
	CF_SIG_ML_DSA_65 = 14,
	CF_SIG_ML_DSA_87 = 15,
	CF_SIG_DSA_SHA256 = 16,
} cf_sig_alg;

typedef enum cf_field {
	CF_FIELD_SERIAL = 1,
	CF_FIELD_ISSUER = 2,
	CF_FIELD_SUBJECT = 3,
	CF_FIELD_VALIDITY = 4,
	CF_FIELD_SPKI = 5,
	CF_FIELD_EXTENSIONS = 6,
	CF_FIELD_BASIC_CONSTRAINTS = 7,
	CF_FIELD_KEY_USAGE = 8,
	CF_FIELD_EXT_KEY_USAGE = 9,
	CF_FIELD_SUBJECT_ALT_NAME = 10,
} cf_field;

typedef enum cf_feature {
	CF_FEATURE_REJECTS_TRAILING_DATA = 1,
} cf_feature;

typedef enum cf_reject_class {
	CF_REJECT_ENCODING = 1,
	CF_REJECT_STRUCTURE = 2,
	CF_REJECT_POLICY = 3,
	CF_REJECT_SIGNATURE = 4,
	CF_REJECT_ALGORITHM = 5,
	CF_REJECT_TIME = 6,
	CF_REJECT_USAGE = 7,
	CF_REJECT_NAME = 8,
	CF_REJECT_OTHER = 9,
} cf_reject_class;

typedef enum cf_provenance {
	CF_PROV_NONE = 0, /* for the fields that carry no provenance */
	CF_PROV_ORIGINAL = 1,  /* sliced from the input */
	CF_PROV_REENCODED = 2, /* decoded and encoded again by the stack or the shim */
} cf_provenance;

/* The bit of an id in the masks of the handshake: 1u << id. */
#define CF_BIT(id) (1u << (unsigned)(id))

/*
 * An algorithm the target verifies. Entries of the table must be strictly
 * ascending by (op, sig_alg). min_bits and max_bits (inclusive; the RSA
 * modulus or the DSA p) are for the algorithms whose key size varies (RSA
 * and DSA) and are used only if has_sizes is nonzero. min_bits is the
 * smallest size for which the target verifies a valid signature (the
 * smallest modulus the signature fits in), not a policy minimum.
 */
typedef struct cf_sig_alg_entry {
	uint8_t op;
	uint8_t sig_alg;
	uint8_t has_sizes;
	uint32_t min_bits;
	uint32_t max_bits;
} cf_sig_alg_entry;

/*
 * The declaration of the target (spec 5.2). The strings are NUL-terminated
 * UTF-8. ops, fields and features are masks of CF_BIT(id); fields lists the
 * fields that the target reports completely in every accepted parse.
 */
typedef struct cf_handshake {
	uint32_t contract_version; /* CERTFUZZ_CONTRACT_VERSION */
	const char *name;
	const char *version;
	const char *build;
	uint32_t ops;
	uint32_t fields;
	uint32_t features;
	const cf_sig_alg_entry *sig_algs;
	size_t sig_alg_count;
} cf_handshake;

/* The answer under construction for one request; opaque to the shim. */
typedef struct cf_sink cf_sink;

/*
 * The vtable. A newer ABI appends members and raises struct_size; abi_version
 * changes only for an incompatible change.
 *
 * Appending a member to cf_handshake, cf_sig_alg_entry or cf_time is an
 * incompatible change too, whatever the size field of the vtable says: the
 * worker reads arrays of the first two and the shim passes the last by
 * pointer, so a shim and a worker that disagree on the size would read each
 * other's memory. It needs a new abi_version.
 */
typedef struct certfuzz_target_v1 {
	uint32_t abi_version; /* CERTFUZZ_TARGET_ABI_VERSION */
	uint32_t struct_size; /* sizeof(certfuzz_target_v1) */
	const cf_handshake *handshake;
	/* Decode a certificate; the input may be followed by trailing bytes. */
	void (*parse)(cf_sink *sink, const uint8_t *der, size_t len);
	/* Check the signature of cert against the issuer SubjectPublicKeyInfo. */
	void (*verify)(cf_sink *sink, const uint8_t *cert, size_t cert_len,
		       const uint8_t *spki, size_t spki_len);
} certfuzz_target_v1;

const certfuzz_target_v1 *certfuzz_target_v1_get(void);

/* ---- Verdicts: call exactly one of these last. ---- */

/* The request was accepted: Parsed with the fields reported so far for a
 * parse, Verified for a verify (which has no fields). */
void cf_accept(cf_sink *sink);

/* The request was rejected. detail is the stack's own message, kept
 * verbatim except that octets that are not UTF-8 become U+FFFD. */
void cf_reject(cf_sink *sink, cf_reject_class cls, const char *detail,
	       size_t detail_len);

/* The target cannot do what was asked. sig_alg and feature are 0 for "not the
 * cause"; key_bits is NULL for "not the cause". */
void cf_unsupported(cf_sink *sink, cf_sig_alg sig_alg, const uint32_t *key_bits,
		    cf_feature feature);

/* ---- The field view of an accepted parse (spec 5.5). ----
 * Report every field the handshake declares, each once, in any order, before
 * cf_accept(); report no other. Bytes are DER where stated, else content
 * octets. */

/* Serial (the INTEGER content octets, prov CF_PROV_NONE), Issuer, Subject
 * (the Name DER, prov CF_PROV_ORIGINAL or CF_PROV_REENCODED) and Spki (the
 * SubjectPublicKeyInfo TLV, prov CF_PROV_NONE). */
void cf_bytes_field(cf_sink *sink, cf_field field, cf_provenance prov,
		    const uint8_t *p, size_t n);

/* One end of the validity. tlv is the original UTCTime or GeneralizedTime
 * TLV or NULL if the target does not expose it; unix_seconds is the instant
 * as the target interprets it. */
typedef struct cf_time {
	int64_t unix_seconds;
	const uint8_t *tlv;
	size_t tlv_len;
} cf_time;
void cf_validity(cf_sink *sink, const cf_time *not_before,
		 const cf_time *not_after);

/* The raw extension list, in encoded order: call cf_extensions_begin() (also
 * for an empty list), then cf_extension() for each; the latter implies the
 * former. oid is the OID content octets and value the contents of the
 * extnValue OCTET STRING. */
void cf_extensions_begin(cf_sink *sink);
void cf_extension(cf_sink *sink, const uint8_t *oid, size_t oid_len,
		  int critical, const uint8_t *value, size_t value_len);

/* basicConstraints. present is 0 if the extension is absent (then the other
 * arguments are ignored). path_len is the INTEGER content octets or NULL. */
void cf_basic_constraints(cf_sink *sink, int present, int ca,
			  const uint8_t *path_len, size_t path_len_len);

/* keyUsage: the BIT STRING contents (unused-bits octet, then the bit
 * octets); ignored if present is 0. */
void cf_key_usage(cf_sink *sink, int present, const uint8_t *bits, size_t n);

/* extKeyUsage: cf_eku_begin(), then cf_eku_item() for each OID (content
 * octets), in encoded order with duplicates; items only if present. */
void cf_eku_begin(cf_sink *sink, int present);
void cf_eku_item(cf_sink *sink, const uint8_t *oid, size_t n);

/* subjectAltName: cf_san_begin(), then cf_san_item() for each general name:
 * the tag number (at most 30) and the content octets without tag and length. */
void cf_san_begin(cf_sink *sink, int present);
void cf_san_item(cf_sink *sink, unsigned tag, const uint8_t *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif
