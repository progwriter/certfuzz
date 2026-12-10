/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The adapter of the OpenSSL-API libraries; see ossl.h.
 *
 * Parse is d2i_X509 with the consumed length checked (the libraries stop at
 * the end of the first certificate and leave the rest), and the field view
 * is read from the X509 with its accessors. Verify is d2i_PUBKEY of the
 * issuer SubjectPublicKeyInfo, with its trailing bytes rejected, and
 * X509_verify. Path is X509_verify_cert over a store of the anchors and a
 * stack of the intermediates, each certificate decoded once, so that the
 * chain the library builds maps back to the pool by its objects.
 *
 * Every pointer handed to the sink is into the X509 or the input. The sink
 * copies what it is given, so they need to live only until the verdict.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "ossl.h"

#define MAX_ERRORS 8
#define ERROR_TEXT 256

/* ---- Errors ---- */

typedef struct cf_error {
	cf_reject_class cls;
	char detail[MAX_ERRORS * (ERROR_TEXT + 2)];
	size_t len;
	int any;
} cf_error;

/*
 * The class of the errors that the libraries queue, by library and reason.
 * Names that only some of the libraries define are conditional. An error
 * that is not listed is Structure when it comes from the ASN.1 library (a
 * template did not match) and Other otherwise.
 */
static const struct {
	int lib;
	int reason;
	cf_reject_class cls;
} REASONS[] = {
	{ ERR_LIB_ASN1, ASN1_R_BAD_OBJECT_HEADER, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_HEADER_TOO_LONG, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_TOO_LONG, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_NOT_ENOUGH_DATA, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_UNEXPECTED_EOC, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_MISSING_EOC, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_DECODE_ERROR, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_EXPLICIT_LENGTH_MISMATCH, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_SEQUENCE_LENGTH_MISMATCH, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_BOOLEAN_IS_WRONG_LENGTH, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_NULL_IS_WRONG_LENGTH, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_BOOLEAN, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_INTEGER, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_NULL, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_OBJECT, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_INVALID_OBJECT_ENCODING, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_INVALID_BIT_STRING_BITS_LEFT, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_BITSTRING_FORMAT, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_NESTED_TOO_DEEP, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_DEPTH_EXCEEDED, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_INVALID_UTF8STRING, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_CHARACTERS, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_BMPSTRING_IS_WRONG_LENGTH, CF_REJECT_ENCODING },
	{ ERR_LIB_ASN1, ASN1_R_UNIVERSALSTRING_IS_WRONG_LENGTH, CF_REJECT_ENCODING },
#ifdef ASN1_R_ASN1_LENGTH_MISMATCH
	{ ERR_LIB_ASN1, ASN1_R_ASN1_LENGTH_MISMATCH, CF_REJECT_ENCODING },
#endif
#ifdef ASN1_R_INVALID_INTEGER
	{ ERR_LIB_ASN1, ASN1_R_INVALID_INTEGER, CF_REJECT_ENCODING },
#endif
#ifdef ASN1_R_TAG_VALUE_TOO_HIGH
	{ ERR_LIB_ASN1, ASN1_R_TAG_VALUE_TOO_HIGH, CF_REJECT_ENCODING },
#endif
#ifdef ASN1_R_ILLEGAL_PADDING
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_PADDING, CF_REJECT_ENCODING },
#endif
#ifdef ASN1_R_ILLEGAL_NEGATIVE_VALUE
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_NEGATIVE_VALUE, CF_REJECT_ENCODING },
#endif
	{ ERR_LIB_ASN1, ASN1_R_ILLEGAL_TIME_VALUE, CF_REJECT_TIME },
	{ ERR_LIB_ASN1, ASN1_R_ERROR_GETTING_TIME, CF_REJECT_TIME },
	{ ERR_LIB_ASN1, ASN1_R_TIME_NOT_ASCII_FORMAT, CF_REJECT_TIME },
#ifdef ASN1_R_INVALID_TIME_FORMAT
	{ ERR_LIB_ASN1, ASN1_R_INVALID_TIME_FORMAT, CF_REJECT_TIME },
#endif
#ifdef ASN1_R_EXPECTING_A_TIME
	{ ERR_LIB_ASN1, ASN1_R_EXPECTING_A_TIME, CF_REJECT_TIME },
#endif
	{ ERR_LIB_ASN1, ASN1_R_UNKNOWN_SIGNATURE_ALGORITHM, CF_REJECT_ALGORITHM },
	{ ERR_LIB_ASN1, ASN1_R_UNKNOWN_MESSAGE_DIGEST_ALGORITHM, CF_REJECT_ALGORITHM },
	{ ERR_LIB_ASN1, ASN1_R_DIGEST_AND_KEY_TYPE_NOT_SUPPORTED, CF_REJECT_ALGORITHM },
	{ ERR_LIB_ASN1, ASN1_R_UNSUPPORTED_PUBLIC_KEY_TYPE, CF_REJECT_ALGORITHM },
	{ ERR_LIB_ASN1, ASN1_R_WRONG_PUBLIC_KEY_TYPE, CF_REJECT_ALGORITHM },
	{ ERR_LIB_X509, X509_R_UNSUPPORTED_ALGORITHM, CF_REJECT_ALGORITHM },
	{ ERR_LIB_X509, X509_R_KEY_TYPE_MISMATCH, CF_REJECT_ALGORITHM },
	{ ERR_LIB_X509, X509_R_UNKNOWN_KEY_TYPE, CF_REJECT_ALGORITHM },
	{ ERR_LIB_X509, X509_R_PUBLIC_KEY_DECODE_ERROR, CF_REJECT_STRUCTURE },
#ifdef X509_R_SIGNATURE_ALGORITHM_MISMATCH
	{ ERR_LIB_X509, X509_R_SIGNATURE_ALGORITHM_MISMATCH, CF_REJECT_ALGORITHM },
#endif
#ifdef X509_R_UNKNOWN_SIGID_ALGS
	{ ERR_LIB_X509, X509_R_UNKNOWN_SIGID_ALGS, CF_REJECT_ALGORITHM },
#endif
#ifdef X509_R_INVALID_PSS_PARAMETERS
	{ ERR_LIB_X509, X509_R_INVALID_PSS_PARAMETERS, CF_REJECT_ALGORITHM },
#endif
	{ ERR_LIB_EVP, EVP_R_UNSUPPORTED_ALGORITHM, CF_REJECT_ALGORITHM },
	{ ERR_LIB_EVP, EVP_R_DIFFERENT_KEY_TYPES, CF_REJECT_ALGORITHM },
	{ ERR_LIB_EVP, EVP_R_NO_DEFAULT_DIGEST, CF_REJECT_ALGORITHM },
	{ ERR_LIB_RSA, RSA_R_MODULUS_TOO_LARGE, CF_REJECT_ALGORITHM },
	{ ERR_LIB_RSA, RSA_R_KEY_SIZE_TOO_SMALL, CF_REJECT_ALGORITHM },
	{ ERR_LIB_RSA, RSA_R_BAD_SIGNATURE, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_BLOCK_TYPE_IS_NOT_01, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_BAD_PAD_BYTE_COUNT, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_PKCS_DECODING_ERROR, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_DATA_TOO_LARGE_FOR_MODULUS, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_FIRST_OCTET_INVALID, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_LAST_OCTET_INVALID, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_SLEN_CHECK_FAILED, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_SLEN_RECOVERY_FAILED, CF_REJECT_SIGNATURE },
	{ ERR_LIB_RSA, RSA_R_WRONG_SIGNATURE_LENGTH, CF_REJECT_SIGNATURE },
#ifdef ECDSA_R_BAD_SIGNATURE
	{ ERR_LIB_ECDSA, ECDSA_R_BAD_SIGNATURE, CF_REJECT_SIGNATURE },
#endif
#ifdef EC_R_BAD_SIGNATURE
	{ ERR_LIB_EC, EC_R_BAD_SIGNATURE, CF_REJECT_SIGNATURE },
#endif
};

/* The class of an error in REASONS, or 0. */
static cf_reject_class listed_class(unsigned long e)
{
	int lib = ERR_GET_LIB(e);
	int reason = ERR_GET_REASON(e);

	for (size_t i = 0; i < sizeof REASONS / sizeof REASONS[0]; i++) {
		if (REASONS[i].lib == lib && REASONS[i].reason == reason)
			return REASONS[i].cls;
	}
	return 0;
}

static cf_reject_class default_class(unsigned long e)
{
	return ERR_GET_LIB(e) == ERR_LIB_ASN1 ? CF_REJECT_STRUCTURE : CF_REJECT_OTHER;
}

/* Empties the error queue into e: the class of the first error in REASONS (the
 * queue starts at the deepest error), else the default of the first error,
 * and the text of all of them, with a repeat of the previous text left out (a
 * decoder queues one "nested" error per level). */
static void drain_errors(cf_error *e, cf_reject_class unlisted)
{
	unsigned long code;
	char previous[ERROR_TEXT] = "";
	cf_reject_class first_default = CF_REJECT_OTHER;

	e->len = 0;
	e->any = 0;
	e->cls = 0;
	e->detail[0] = '\0';
	while ((code = ERR_get_error()) != 0) {
		char text[ERROR_TEXT];
		size_t n, sep;

		cf_reject_class listed = listed_class(code);

		if (!e->any)
			first_default = default_class(code);
		if (e->cls == 0 && listed != 0)
			e->cls = listed;
		e->any = 1;
		ERR_error_string_n(code, text, sizeof text);
		if (strcmp(text, previous) == 0)
			continue;
		strcpy(previous, text);
		n = strlen(text);
		sep = e->len > 0 ? 2 : 0;
		if (e->len + sep + n < sizeof e->detail) {
			memcpy(e->detail + e->len, "; ", sep);
			memcpy(e->detail + e->len + sep, text, n);
			e->len += sep + n;
			e->detail[e->len] = '\0';
		}
	}
	if (e->cls == 0)
		e->cls = unlisted != 0 ? unlisted : first_default;
}

static void reject_with(cf_sink *sink, cf_reject_class cls, const char *detail)
{
	cf_reject(sink, cls, detail, strlen(detail));
}

/* Rejects with the queued errors. `fallback_cls` is the class of a queue whose
 * errors are not in REASONS (0: that of the library of the first error) and of
 * an empty queue, which then has the text `fallback`. */
static void reject_queued(cf_sink *sink, cf_reject_class fallback_cls, const char *fallback)
{
	cf_error e;

	drain_errors(&e, fallback_cls);
	if (e.any)
		cf_reject(sink, e.cls, e.detail, e.len);
	else
		reject_with(sink, fallback_cls != 0 ? fallback_cls : CF_REJECT_OTHER, fallback);
}

/* ---- Decoding ---- */

/* Decodes one certificate and checks that it is all of the input. On
 * failure the verdict has been given, unless sink is NULL. */
static X509 *decode(cf_sink *sink, const uint8_t *der, size_t len)
{
	const uint8_t *p = der;
	X509 *x;

	if (len > (size_t)INT32_MAX) {
		if (sink != NULL)
			reject_with(sink, CF_REJECT_ENCODING, "shim: input too long");
		return NULL;
	}
	x = d2i_X509(NULL, &p, (long)len);
	if (x == NULL) {
		if (sink != NULL)
			reject_queued(sink, 0, "d2i_X509 failed");
		ERR_clear_error();
		return NULL;
	}
	if ((size_t)(p - der) != len) {
		char text[104];

		snprintf(text, sizeof text, "shim: %zu bytes of trailing data after the certificate",
			 len - (size_t)(p - der));
		X509_free(x);
		if (sink != NULL)
			reject_with(sink, CF_REJECT_ENCODING, text);
		return NULL;
	}
	return x;
}

/* ---- The field view ---- */

/* ---- Where the parts of the input are ----
 *
 * AWS-LC and OpenSSL accept lengths and tags that DER does not (a long-form
 * length that fits the short form, a high-tag-number form, an indefinite
 * length) and keep the decoded value, not the octets: re-encoding the SPKI
 * or a time gives DER, which is not what the certificate says. The octets
 * are found by walking the input to the part, with the leniency of those
 * libraries, and every part is checked against what the library decoded, so
 * a walker that disagrees with the library cannot report a wrong view.
 */

typedef struct span {
	const uint8_t *p;
	size_t len;
} span;

/* The identifier and length octets of a TLV. */
typedef struct header {
	unsigned cls;
	int constructed;
	uint32_t number;
	int indefinite;
	size_t len; /* of the contents; 0 when indefinite */
	size_t hdr; /* octets before the contents */
} header;

/* Reads the identifier and length octets at the start of `in`. The padding
 * of a high tag number (0x80 octets) and of a long-form length (zero octets)
 * is not bounded, only the value that is left of it. */
static int read_header(span in, header *h)
{
	size_t i = 1;
	uint8_t lb;

	if (in.len < 2)
		return 0;
	h->cls = in.p[0] >> 6;
	h->constructed = (in.p[0] & 0x20) != 0;
	h->number = in.p[0] & 0x1f;
	if (h->number == 0x1f) {
		uint32_t n = 0;

		for (;;) {
			if (i >= in.len || n > (uint32_t)(INT32_MAX >> 7))
				return 0;
			n = n << 7 | (in.p[i] & 0x7f);
			if (!(in.p[i++] & 0x80))
				break;
		}
		h->number = n;
	}
	if (i >= in.len)
		return 0;
	lb = in.p[i++];
	h->indefinite = 0;
	h->len = 0;
	if (lb < 0x80) {
		h->len = lb;
	} else if (lb == 0x80) {
		if (!h->constructed)
			return 0;
		h->indefinite = 1;
	} else {
		size_t k = lb & 0x7f;
		size_t zeros = 0;

		if (k > in.len - i)
			return 0;
		while (zeros < k && in.p[i + zeros] == 0)
			zeros++;
		if (k - zeros > sizeof(size_t))
			return 0;
		for (size_t j = zeros; j < k; j++)
			h->len = h->len << 8 | in.p[i + j];
		i += k;
	}
	h->hdr = i;
	return 1;
}

/* Reads the TLV at the start of `in`: its whole extent in `tlv` (the
 * end-of-contents octets of an indefinite length included) and its contents
 * (without them) in `content`. The end of an indefinite length is found by
 * counting the end-of-contents octets, so nesting costs no stack. */
static int read_tlv(span in, span *tlv, span *content)
{
	header h;
	size_t pos;
	size_t nest = 1;

	if (!read_header(in, &h))
		return 0;
	if (!h.indefinite) {
		if (h.len > in.len - h.hdr)
			return 0;
		content->p = in.p + h.hdr;
		content->len = h.len;
		tlv->p = in.p;
		tlv->len = h.hdr + h.len;
		return 1;
	}
	pos = h.hdr;
	for (;;) {
		span rest = { in.p + pos, in.len - pos };
		header child;

		if (rest.len >= 2 && rest.p[0] == 0 && rest.p[1] == 0) {
			if (--nest == 0)
				break;
			pos += 2;
			continue;
		}
		if (!read_header(rest, &child))
			return 0;
		if (child.indefinite) {
			nest++;
			pos += child.hdr;
		} else {
			if (child.len > rest.len - child.hdr)
				return 0;
			pos += child.hdr + child.len;
		}
	}
	content->p = in.p + h.hdr;
	content->len = pos - h.hdr;
	tlv->p = in.p;
	tlv->len = pos + 2;
	return 1;
}

/* The k-th child TLV of a constructed element's contents. */
static int nth_child(span content, size_t k, span *tlv)
{
	size_t used = 0;

	for (size_t i = 0;; i++) {
		span rest = { content.p + used, content.len - used };
		span ignored;

		if (!read_tlv(rest, tlv, &ignored))
			return 0;
		if (i == k)
			return 1;
		used += tlv->len;
	}
}

/* Whether two INTEGER contents are the same number: the redundant sign
 * octets are not compared. */
static int same_integer(span a, span b)
{
	while (a.len > 1 && ((a.p[0] == 0x00 && !(a.p[1] & 0x80)) ||
			     (a.p[0] == 0xff && (a.p[1] & 0x80)))) {
		a.p++;
		a.len--;
	}
	while (b.len > 1 && ((b.p[0] == 0x00 && !(b.p[1] & 0x80)) ||
			     (b.p[0] == 0xff && (b.p[1] & 0x80)))) {
		b.p++;
		b.len--;
	}
	return a.len == b.len && memcmp(a.p, b.p, a.len) == 0;
}

/* Whether the contents `at` of the input are the serial number the library
 * decoded: its DER INTEGER (it keeps the magnitude and a sign) is cut to
 * the content octets and compared as a number. */
static int serial_is(const ASN1_INTEGER *i, span at)
{
	uint8_t *out = NULL;
	int total = i2d_ASN1_INTEGER((ASN1_INTEGER *)i, &out);
	size_t hdr = 2;
	int same = 0;

	if (total < 2 || out == NULL)
		return 0;
	if (out[1] & 0x80)
		hdr += out[1] & 0x7f;
	if (out[0] == 0x02 && hdr <= (size_t)total)
		same = same_integer((span){ out + hdr, (size_t)total - hdr }, at);
	OPENSSL_free(out);
	return same;
}

typedef struct parts {
	span serial, not_before, not_after, spki;
} parts;

/* Finds the validity times and the SPKI. */
static int locate(const uint8_t *der, size_t len, parts *out)
{
	span cert, cert_content, tbs, tbs_content, first, serial, validity, validity_content, spki,
		ignored;
	header h;
	size_t v = 0;

	if (!read_tlv((span){ der, len }, &cert, &cert_content) ||
	    !nth_child(cert_content, 0, &tbs) || !read_tlv(tbs, &tbs, &tbs_content) ||
	    !nth_child(tbs_content, 0, &first) || !read_header(first, &h))
		return 0;
	/* The [0] of the version, whichever form its tag number is in. */
	if (h.cls == 2 && h.number == 0)
		v = 1;
	if (!nth_child(tbs_content, v, &serial) || !read_tlv(serial, &serial, &out->serial) ||
	    !nth_child(tbs_content, v + 3, &validity) ||
	    !read_tlv(validity, &validity, &validity_content) ||
	    !nth_child(validity_content, 0, &out->not_before) ||
	    !nth_child(validity_content, 1, &out->not_after) ||
	    !nth_child(tbs_content, v + 5, &spki) || !read_tlv(spki, &spki, &ignored))
		return 0;
	out->spki = spki;
	return 1;
}

/* One end of the validity: the instant, and the TLV of the input if what is
 * there is what the library decoded. */
static int read_time(const ASN1_TIME *t, span at, cf_time *out)
{
	span tlv, content;
	header h;
	int type = ASN1_STRING_type(t);
	size_t n = (size_t)ASN1_STRING_length(t);

	if (!CF_OSSL_LIB.time_to_unix(t, &out->unix_seconds))
		return 0;
	out->tlv = NULL;
	out->tlv_len = 0;
	if (at.p != NULL && read_tlv(at, &tlv, &content) && tlv.len == at.len &&
	    read_header(at, &h) && h.number == (type == V_ASN1_UTCTIME ? 23u : 24u) &&
	    content.len == n &&
	    memcmp(content.p, ASN1_STRING_get0_data(t), n) == 0) {
		out->tlv = tlv.p;
		out->tlv_len = tlv.len;
	}
	return 1;
}

/* Whether the TLV `at` of the input is the SPKI the library decoded. */
static int spki_is(X509 *x, span at)
{
	const uint8_t *p = at.p;
	X509_PUBKEY *key = d2i_X509_PUBKEY(NULL, &p, (long)at.len);
	uint8_t *mine = NULL, *theirs = NULL;
	int a, b, same = 0;

	if (key == NULL)
		return 0;
	if ((size_t)(p - at.p) == at.len) {
		a = i2d_X509_PUBKEY(key, &mine);
		b = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(x), &theirs);
		same = a > 0 && a == b && memcmp(mine, theirs, (size_t)a) == 0;
	}
	OPENSSL_free(mine);
	OPENSSL_free(theirs);
	X509_PUBKEY_free(key);
	return same;
}

static int report_name(cf_sink *sink, cf_field field, X509_NAME *name, const char *what)
{
	const uint8_t *der = NULL;
	size_t len = 0;

	if (name == NULL || !X509_NAME_get0_der(name, &der, &len)) {
		reject_with(sink, CF_REJECT_OTHER, what);
		return 0;
	}
	cf_bytes_field(sink, field, CF_OSSL_LIB.name_provenance, der, len);
	return 1;
}

static int report_view(cf_sink *sink, X509 *x, const uint8_t *input, size_t input_len)
{
	cf_time nb, na;
	parts at;
	int count;

	if (!locate(input, input_len, &at))
		memset(&at, 0, sizeof at);

	if (at.serial.p == NULL || !serial_is(X509_get0_serialNumber(x), at.serial)) {
		reject_with(sink, CF_REJECT_OTHER, "shim: cannot find the serial number in the input");
		return 0;
	}
	cf_bytes_field(sink, CF_FIELD_SERIAL, CF_PROV_NONE, at.serial.p, at.serial.len);

	if (!report_name(sink, CF_FIELD_ISSUER, X509_get_issuer_name(x),
			 "shim: cannot read the issuer name") ||
	    !report_name(sink, CF_FIELD_SUBJECT, X509_get_subject_name(x),
			 "shim: cannot read the subject name"))
		return 0;

	if (!read_time(X509_get0_notBefore(x), at.not_before, &nb) ||
	    !read_time(X509_get0_notAfter(x), at.not_after, &na)) {
		reject_with(sink, CF_REJECT_TIME, "shim: the library cannot read a validity time");
		return 0;
	}
	cf_validity(sink, &nb, &na);

	if (at.spki.p == NULL || !spki_is(x, at.spki)) {
		reject_with(sink, CF_REJECT_OTHER, "shim: cannot find the SPKI in the input");
		return 0;
	}
	cf_bytes_field(sink, CF_FIELD_SPKI, CF_PROV_NONE, at.spki.p, at.spki.len);

	cf_extensions_begin(sink);
	count = X509_get_ext_count(x);
	for (int i = 0; i < count; i++) {
		X509_EXTENSION *ex = X509_get_ext(x, i);
		const ASN1_OBJECT *obj = X509_EXTENSION_get_object(ex);
		const ASN1_OCTET_STRING *value = X509_EXTENSION_get_data(ex);

		cf_extension(sink, OBJ_get0_data(obj), (size_t)OBJ_length(obj),
			     X509_EXTENSION_get_critical(ex) > 0, ASN1_STRING_get0_data(value),
			     (size_t)ASN1_STRING_length(value));
	}
	return 1;
}

/* ---- Parse and verify ---- */

static void ossl_parse(cf_sink *sink, const uint8_t *der, size_t len)
{
	X509 *x;

	ERR_clear_error();
	x = decode(sink, der, len);
	if (x == NULL)
		return;
	if (report_view(sink, x, der, len))
		cf_accept(sink);
	X509_free(x);
}

static void ossl_verify(cf_sink *sink, const uint8_t *cert, size_t cert_len, const uint8_t *spki,
			size_t spki_len)
{
	X509 *x;
	EVP_PKEY *pkey;
	const uint8_t *p = spki;
	int ok;

	ERR_clear_error();
	x = decode(sink, cert, cert_len);
	if (x == NULL)
		return;
	if (spki_len > (size_t)INT32_MAX) {
		reject_with(sink, CF_REJECT_ENCODING, "shim: issuer SPKI too long");
		X509_free(x);
		return;
	}
	pkey = d2i_PUBKEY(NULL, &p, (long)spki_len);
	if (pkey == NULL) {
		reject_queued(sink, 0, "d2i_PUBKEY failed");
		X509_free(x);
		return;
	}
	if ((size_t)(p - spki) != spki_len) {
		char text[104];

		snprintf(text, sizeof text, "shim: %zu bytes of trailing data after the issuer SPKI",
			 spki_len - (size_t)(p - spki));
		reject_with(sink, CF_REJECT_ENCODING, text);
	} else {
		ok = X509_verify(x, pkey);
		if (ok == 1)
			cf_accept(sink);
		else if (ok == 0)
			reject_queued(sink, CF_REJECT_SIGNATURE, "X509_verify: signature does not verify");
		else
			reject_queued(sink, 0, "X509_verify failed");
	}
	EVP_PKEY_free(pkey);
	X509_free(x);
}

/* ---- Path ---- */

/*
 * The class of an X509_V_ERR_* of X509_verify_cert. Codes that only some of
 * the libraries define are conditional. The checks OpenSSL makes under
 * X509_V_FLAG_X509_STRICT are rules of its profile (Policy). A code that is
 * not listed is Other.
 */
static const struct {
	int err;
	cf_reject_class cls;
} VERIFY_ERRORS[] = {
	{ X509_V_ERR_CERT_NOT_YET_VALID, CF_REJECT_TIME },
	{ X509_V_ERR_CERT_HAS_EXPIRED, CF_REJECT_TIME },
	{ X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD, CF_REJECT_TIME },
	{ X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD, CF_REJECT_TIME },
	{ X509_V_ERR_CERT_SIGNATURE_FAILURE, CF_REJECT_SIGNATURE },
	{ X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE, CF_REJECT_SIGNATURE },
	{ X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY, CF_REJECT_ALGORITHM },
#ifdef X509_V_ERR_EC_KEY_EXPLICIT_PARAMS
	{ X509_V_ERR_EC_KEY_EXPLICIT_PARAMS, CF_REJECT_ALGORITHM },
#endif
#ifdef X509_V_ERR_EE_KEY_TOO_SMALL
	{ X509_V_ERR_EE_KEY_TOO_SMALL, CF_REJECT_ALGORITHM },
#endif
#ifdef X509_V_ERR_CA_KEY_TOO_SMALL
	{ X509_V_ERR_CA_KEY_TOO_SMALL, CF_REJECT_ALGORITHM },
#endif
#ifdef X509_V_ERR_CA_MD_TOO_WEAK
	{ X509_V_ERR_CA_MD_TOO_WEAK, CF_REJECT_ALGORITHM },
#endif
#ifdef X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM
	{ X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM, CF_REJECT_ALGORITHM },
#endif
#ifdef X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH
	{ X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH, CF_REJECT_ALGORITHM },
#endif
	{ X509_V_ERR_INVALID_PURPOSE, CF_REJECT_USAGE },
	{ X509_V_ERR_KEYUSAGE_NO_CERTSIGN, CF_REJECT_USAGE },
	{ X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE, CF_REJECT_USAGE },
	{ X509_V_ERR_HOSTNAME_MISMATCH, CF_REJECT_NAME },
	{ X509_V_ERR_IP_ADDRESS_MISMATCH, CF_REJECT_NAME },
	{ X509_V_ERR_EMAIL_MISMATCH, CF_REJECT_NAME },
	{ X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT, CF_REJECT_PATH },
	{ X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, CF_REJECT_PATH },
	{ X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE, CF_REJECT_PATH },
	{ X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT, CF_REJECT_PATH },
	{ X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, CF_REJECT_PATH },
	{ X509_V_ERR_CERT_CHAIN_TOO_LONG, CF_REJECT_PATH },
	{ X509_V_ERR_CERT_UNTRUSTED, CF_REJECT_PATH },
	{ X509_V_ERR_CERT_REJECTED, CF_REJECT_PATH },
	{ X509_V_ERR_SUBJECT_ISSUER_MISMATCH, CF_REJECT_PATH },
	{ X509_V_ERR_AKID_SKID_MISMATCH, CF_REJECT_PATH },
	{ X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH, CF_REJECT_PATH },
	{ X509_V_ERR_INVALID_CA, CF_REJECT_PATH },
	{ X509_V_ERR_INVALID_NON_CA, CF_REJECT_PATH },
	{ X509_V_ERR_PATH_LENGTH_EXCEEDED, CF_REJECT_PATH },
	{ X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION, CF_REJECT_PATH },
	{ X509_V_ERR_PERMITTED_VIOLATION, CF_REJECT_PATH },
	{ X509_V_ERR_EXCLUDED_VIOLATION, CF_REJECT_PATH },
	{ X509_V_ERR_SUBTREE_MINMAX, CF_REJECT_PATH },
	{ X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE, CF_REJECT_PATH },
	{ X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX, CF_REJECT_PATH },
	{ X509_V_ERR_UNSUPPORTED_NAME_SYNTAX, CF_REJECT_PATH },
#ifdef X509_V_ERR_NAME_CONSTRAINTS_WITHOUT_SANS
	{ X509_V_ERR_NAME_CONSTRAINTS_WITHOUT_SANS, CF_REJECT_PATH },
#endif
	{ X509_V_ERR_NO_EXPLICIT_POLICY, CF_REJECT_PATH },
	{ X509_V_ERR_INVALID_POLICY_EXTENSION, CF_REJECT_PATH },
#ifdef X509_V_ERR_PATH_LOOP
	{ X509_V_ERR_PATH_LOOP, CF_REJECT_PATH },
#endif
	{ X509_V_ERR_INVALID_EXTENSION, CF_REJECT_STRUCTURE },
#ifdef X509_V_ERR_PATHLEN_INVALID_FOR_NON_CA
	{ X509_V_ERR_PATHLEN_INVALID_FOR_NON_CA, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_PATHLEN_WITHOUT_KU_KEY_CERT_SIGN
	{ X509_V_ERR_PATHLEN_WITHOUT_KU_KEY_CERT_SIGN, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA
	{ X509_V_ERR_KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_CA_BCONS_NOT_CRITICAL
	{ X509_V_ERR_CA_BCONS_NOT_CRITICAL, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_CA_CERT_MISSING_KEY_USAGE
	{ X509_V_ERR_CA_CERT_MISSING_KEY_USAGE, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_ISSUER_NAME_EMPTY
	{ X509_V_ERR_ISSUER_NAME_EMPTY, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_SUBJECT_NAME_EMPTY
	{ X509_V_ERR_SUBJECT_NAME_EMPTY, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_EMPTY_SUBJECT_SAN_NOT_CRITICAL
	{ X509_V_ERR_EMPTY_SUBJECT_SAN_NOT_CRITICAL, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_EMPTY_SUBJECT_ALT_NAME
	{ X509_V_ERR_EMPTY_SUBJECT_ALT_NAME, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_AUTHORITY_KEY_IDENTIFIER_CRITICAL
	{ X509_V_ERR_AUTHORITY_KEY_IDENTIFIER_CRITICAL, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_SUBJECT_KEY_IDENTIFIER_CRITICAL
	{ X509_V_ERR_SUBJECT_KEY_IDENTIFIER_CRITICAL, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_MISSING_AUTHORITY_KEY_IDENTIFIER
	{ X509_V_ERR_MISSING_AUTHORITY_KEY_IDENTIFIER, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_MISSING_SUBJECT_KEY_IDENTIFIER
	{ X509_V_ERR_MISSING_SUBJECT_KEY_IDENTIFIER, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_EXTENSIONS_REQUIRE_VERSION_3
	{ X509_V_ERR_EXTENSIONS_REQUIRE_VERSION_3, CF_REJECT_POLICY },
#endif
#ifdef X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY
	{ X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY, CF_REJECT_POLICY },
#endif
};

static cf_reject_class verify_error_class(int err)
{
	for (size_t i = 0; i < sizeof VERIFY_ERRORS / sizeof VERIFY_ERRORS[0]; i++) {
		if (VERIFY_ERRORS[i].err == err)
			return VERIFY_ERRORS[i].cls;
	}
	return CF_REJECT_OTHER;
}

/* The library's objects of a path request, freed by path_free(). */
typedef struct path_state {
	X509 **pool; /* by index; NULL for a certificate in neither list */
	size_t count;
	X509_STORE *store;
	STACK_OF(X509) *untrusted;
	X509_STORE_CTX *ctx;
	const uint32_t *anchors;
	size_t anchor_count;
	uint32_t *chain;
} path_state;

static void path_free(path_state *s)
{
	X509_STORE_CTX_free(s->ctx);
	sk_X509_free(s->untrusted);
	X509_STORE_free(s->store);
	if (s->pool != NULL) {
		for (size_t i = 0; i < s->count; i++)
			X509_free(s->pool[i]);
	}
	free(s->pool);
	free(s->chain);
}

/* The certificate at `at`, decoded once. On failure the verdict has been
 * given, unless sink is NULL. */
static X509 *pool_cert(cf_sink *sink, path_state *s, const cf_bytes *certs, uint32_t at)
{
	if (s->pool[at] == NULL)
		s->pool[at] = decode(sink, certs[at].p, certs[at].len);
	return s->pool[at];
}

/* Whether `at` occurs in list[0..n). */
static int in_list(const uint32_t *list, size_t n, uint32_t at)
{
	for (size_t i = 0; i < n; i++) {
		if (list[i] == at)
			return 1;
	}
	return 0;
}

/* The index in the pool of a certificate of the chain the library built: the
 * object that was decoded for it, or else the first certificate that is
 * equal to it (spec 5.7). UINT32_MAX if there is none. */
static uint32_t pool_index(const path_state *s, const X509 *x)
{
	for (size_t i = 0; i < s->count; i++) {
		if (s->pool[i] == x)
			return (uint32_t)i;
	}
	for (size_t i = 0; i < s->count; i++) {
		if (s->pool[i] != NULL && X509_cmp(s->pool[i], x) == 0)
			return (uint32_t)i;
	}
	return UINT32_MAX;
}

/* The longest OID content object_of() encodes (a two-octet long form). */
#define MAX_OID_LEN 0xffff

/* An ASN1_OBJECT of OID content octets (at most MAX_OID_LEN), through the
 * DER the decoders take. */
static ASN1_OBJECT *object_of(const cf_bytes *oid)
{
	uint8_t *der;
	const uint8_t *p;
	size_t hdr = 2;
	ASN1_OBJECT *obj = NULL;

	if (oid->len > MAX_OID_LEN)
		return NULL;
	der = malloc(oid->len + 4);
	if (der == NULL)
		return NULL;
	der[0] = 0x06;
	if (oid->len < 0x80) {
		der[1] = (uint8_t)oid->len;
	} else if (oid->len <= 0xff) {
		der[1] = 0x81;
		der[2] = (uint8_t)oid->len;
		hdr = 3;
	} else {
		der[1] = 0x82;
		der[2] = (uint8_t)(oid->len >> 8);
		der[3] = (uint8_t)oid->len;
		hdr = 4;
	}
	if (oid->len > 0)
		memcpy(der + hdr, oid->p, oid->len);
	p = der;
	obj = d2i_ASN1_OBJECT(NULL, &p, (long)(hdr + oid->len));
	if (obj != NULL && (size_t)(p - der) != hdr + oid->len) {
		ASN1_OBJECT_free(obj);
		obj = NULL;
	}
	free(der);
	return obj;
}

/* The content octets of anyPolicy, 2.5.29.32.0. */
static const uint8_t ANY_POLICY_OID[] = { 0x55, 0x1d, 0x20, 0x00 };
static const cf_bytes ANY_POLICY = { ANY_POLICY_OID, sizeof ANY_POLICY_OID };

/* Applies the policy inputs of the context. On failure the verdict has been
 * given. */
static int set_policy(cf_sink *sink, X509_VERIFY_PARAM *param, const cf_path_context *c)
{
	unsigned long flags = X509_V_FLAG_POLICY_CHECK;
	const cf_bytes *oids = c->policy_initial_count > 0 ? c->policy_initial : &ANY_POLICY;
	size_t n = c->policy_initial_count > 0 ? c->policy_initial_count : 1;
	STACK_OF(ASN1_OBJECT) *policies;
	int ok = 1;

	if (c->policy_explicit)
		flags |= X509_V_FLAG_EXPLICIT_POLICY;
	if (c->policy_inhibit_any)
		flags |= X509_V_FLAG_INHIBIT_ANY;
	if (c->policy_inhibit_map)
		flags |= X509_V_FLAG_INHIBIT_MAP;
	X509_VERIFY_PARAM_set_flags(param, flags);
	policies = sk_ASN1_OBJECT_new_null();
	if (policies == NULL) {
		reject_with(sink, CF_REJECT_OTHER, "shim: out of memory");
		return 0;
	}
	/*
	 * An empty initial set is anyPolicy (spec 5.7), passed as such: without a
	 * set, OpenSSL computes an empty user-constrained set, so an explicit
	 * policy fails every chain (tree_calculate_user_set() in pcy_tree.c), and
	 * AWS-LC answers X509_V_ERR_OUT_OF_MEM (sk_ASN1_OBJECT_dup(NULL) in
	 * X509_policy_check() of policy.c). BoringSSL reads no set as anyPolicy.
	 */
	for (size_t i = 0; ok && i < n; i++) {
		ASN1_OBJECT *obj;

		if (oids[i].len > MAX_OID_LEN) {
			reject_with(sink, CF_REJECT_OTHER,
				    "shim: a policy OID of the request is longer than 65535 octets");
			ok = 0;
			break;
		}
		obj = object_of(&oids[i]);
		if (obj == NULL || !sk_ASN1_OBJECT_push(policies, obj)) {
			ASN1_OBJECT_free(obj);
			reject_with(sink, CF_REJECT_OTHER,
				    "shim: the library does not take a policy OID of the request");
			ok = 0;
		}
	}
	if (ok && !X509_VERIFY_PARAM_set1_policies(param, policies)) {
		reject_with(sink, CF_REJECT_OTHER, "shim: X509_VERIFY_PARAM_set1_policies failed");
		ok = 0;
	}
	sk_ASN1_OBJECT_pop_free(policies, ASN1_OBJECT_free);
	return ok;
}

/* Applies the context to the parameters of ctx. On failure the verdict has
 * been given. */
static int set_context(cf_sink *sink, X509_VERIFY_PARAM *param, const cf_path_context *c)
{
	const char *name = (const char *)c->peer_name;

	if (!CF_OSSL_LIB.set_time(param, c->time)) {
		reject_with(sink, CF_REJECT_TIME, "shim: the library cannot take the validation time");
		return 0;
	}
	X509_VERIFY_PARAM_set_flags(param, CF_OSSL_PATH_FLAGS | CF_OSSL_LIB.path_flags);
	/* No common name in place of a subjectAltName, as RFC 6125 says. */
	X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);

	switch (c->purpose_kind) {
	case CF_PURPOSE_NONE:
		break;
	case CF_PURPOSE_SERVER_AUTH:
	case CF_PURPOSE_CLIENT_AUTH:
	case CF_PURPOSE_ANY: {
		int id = c->purpose_kind == CF_PURPOSE_SERVER_AUTH   ? X509_PURPOSE_SSL_SERVER
			 : c->purpose_kind == CF_PURPOSE_CLIENT_AUTH ? X509_PURPOSE_SSL_CLIENT
								     : X509_PURPOSE_ANY;

		if (!X509_VERIFY_PARAM_set_purpose(param, id)) {
			reject_with(sink, CF_REJECT_OTHER, "shim: X509_VERIFY_PARAM_set_purpose failed");
			return 0;
		}
		break;
	}
	default:
		cf_unsupported(sink, 0, NULL, CF_FEATURE_PURPOSE_OID);
		return 0;
	}

	/* An empty name would clear the list of names, so that none is checked;
	 * no certificate holds an empty name. A NUL octet is refused too:
	 * OpenSSL's int_x509_param_set_hosts() (x509_vpm.c) drops a final NUL
	 * from the length it is given, so "a\0" would be checked as "a" and "\0"
	 * not at all, and the other two refuse the name. */
	if (c->peer_kind == CF_PEER_DNS || c->peer_kind == CF_PEER_EMAIL) {
		if (c->peer_name_len == 0) {
			reject_with(sink, CF_REJECT_NAME, "shim: the peer name is empty");
			return 0;
		}
		if (memchr(c->peer_name, 0, c->peer_name_len) != NULL) {
			reject_with(sink, CF_REJECT_NAME, "shim: the peer name has a NUL octet");
			return 0;
		}
	}
	switch (c->peer_kind) {
	case CF_PEER_NONE:
		break;
	case CF_PEER_DNS:
		if (!X509_VERIFY_PARAM_set1_host(param, name, c->peer_name_len)) {
			reject_with(sink, CF_REJECT_NAME,
				    "shim: X509_VERIFY_PARAM_set1_host refused the name");
			return 0;
		}
		break;
	case CF_PEER_IP:
		if (!X509_VERIFY_PARAM_set1_ip(param, c->peer_name, c->peer_name_len)) {
			reject_with(sink, CF_REJECT_NAME,
				    "shim: X509_VERIFY_PARAM_set1_ip refused the address");
			return 0;
		}
		break;
	case CF_PEER_EMAIL:
		if (!X509_VERIFY_PARAM_set1_email(param, name, c->peer_name_len)) {
			reject_with(sink, CF_REJECT_NAME,
				    "shim: X509_VERIFY_PARAM_set1_email refused the address");
			return 0;
		}
		break;
	}

	/* The libraries' depth counts the intermediates, as the contract's does
	 * (neither the leaf nor the anchor). */
	if (c->has_max_depth)
		X509_VERIFY_PARAM_set_depth(param, c->max_depth);
	if (c->has_policy && !set_policy(sink, param, c))
		return 0;
	return 1;
}

/*
 * Reports the chain of a verified ctx, up to its first anchor (spec 5.7). A
 * leaf that is itself an anchor is trusted by OpenSSL and AWS-LC only once
 * they have built the chain above it from the intermediates and found no
 * anchor there (check_trust() with PARTIAL_CHAIN, lookup_cert_match()); their
 * chain then goes on past the leaf, and every certificate of it was checked.
 */
static void report_chain(cf_sink *sink, path_state *s)
{
	STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(s->ctx);
	size_t n = chain != NULL ? sk_X509_num(chain) : 0;

	if (n == 0) {
		reject_with(sink, CF_REJECT_OTHER, "shim: the library verified no chain");
		return;
	}
	s->chain = calloc(n, sizeof *s->chain);
	if (s->chain == NULL) {
		reject_with(sink, CF_REJECT_OTHER, "shim: out of memory");
		return;
	}
	for (size_t i = 0; i < n; i++) {
		s->chain[i] = pool_index(s, sk_X509_value(chain, i));
		if (s->chain[i] == UINT32_MAX) {
			reject_with(sink, CF_REJECT_OTHER,
				    "shim: a certificate of the chain is not in the pool");
			return;
		}
		if (in_list(s->anchors, s->anchor_count, s->chain[i])) {
			n = i + 1;
			break;
		}
	}
	cf_path_ok(sink, s->chain, n);
}

static void ossl_path(cf_sink *sink, const cf_bytes *certs, size_t cert_count, uint32_t leaf,
		      const uint32_t *intermediates, size_t intermediate_count,
		      const uint32_t *anchors, size_t anchor_count, const cf_path_context *context)
{
	path_state s = { 0 };
	X509 *target;
	int ok, err;

	ERR_clear_error();
	s.count = cert_count;
	s.anchors = anchors;
	s.anchor_count = anchor_count;
	s.pool = calloc(cert_count, sizeof *s.pool);
	s.store = X509_STORE_new();
	s.untrusted = sk_X509_new_null();
	s.ctx = X509_STORE_CTX_new();
	if (s.pool == NULL || s.store == NULL || s.untrusted == NULL || s.ctx == NULL) {
		reject_with(sink, CF_REJECT_OTHER, "shim: out of memory");
		goto out;
	}
	target = pool_cert(sink, &s, certs, leaf);
	if (target == NULL)
		goto out;
	/* An intermediate or anchor that does not decode is left out (spec 5.7),
	 * as a TLS stack leaves out a certificate it cannot use. */
	for (size_t i = 0; i < intermediate_count; i++) {
		X509 *x = pool_cert(NULL, &s, certs, intermediates[i]);

		if (x == NULL)
			continue;
		if (!sk_X509_push(s.untrusted, x)) {
			reject_with(sink, CF_REJECT_OTHER, "shim: out of memory");
			goto out;
		}
	}
	for (size_t i = 0; i < anchor_count; i++) {
		X509 *x = pool_cert(NULL, &s, certs, anchors[i]);

		if (x == NULL)
			continue;
		if (!in_list(anchors, i, anchors[i]) && !X509_STORE_add_cert(s.store, x)) {
			reject_with(sink, CF_REJECT_OTHER, "shim: X509_STORE_add_cert failed");
			goto out;
		}
	}
	if (!X509_STORE_CTX_init(s.ctx, s.store, target, s.untrusted)) {
		reject_with(sink, CF_REJECT_OTHER, "shim: X509_STORE_CTX_init failed");
		goto out;
	}
	if (!set_context(sink, X509_STORE_CTX_get0_param(s.ctx), context))
		goto out;

	ok = X509_verify_cert(s.ctx);
	err = X509_STORE_CTX_get_error(s.ctx);
	if (ok == 1) {
		report_chain(sink, &s);
	} else if (err != X509_V_OK) {
		const char *text = X509_verify_cert_error_string(err);

		reject_with(sink, verify_error_class(err), text != NULL ? text : "unknown error");
	} else {
		reject_queued(sink, CF_REJECT_OTHER, "X509_verify_cert failed");
	}
out:
	ERR_clear_error();
	path_free(&s);
}

static certfuzz_adapter_v1 ADAPTER = {
	.abi_version = CERTFUZZ_ADAPTER_ABI_VERSION,
	.struct_size = sizeof(certfuzz_adapter_v1),
	.parse = ossl_parse,
	.verify = ossl_verify,
	.path = ossl_path,
};

const certfuzz_adapter_v1 *certfuzz_adapter_v1_get(void)
{
	static int started;

	if (!started) {
		started = 1;
		if (CF_OSSL_LIB.init != NULL)
			CF_OSSL_LIB.init();
		ADAPTER.handshake = CF_OSSL_LIB.handshake;
	}
	return &ADAPTER;
}
