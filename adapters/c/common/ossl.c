/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The target of the OpenSSL-API libraries; see ossl.h.
 *
 * Parse is d2i_X509 with the consumed length checked (the libraries stop at
 * the end of the first certificate and leave the rest), and the field view
 * is read from the X509 with its accessors. Verify is d2i_PUBKEY of the
 * issuer SubjectPublicKeyInfo, with its trailing bytes rejected, and
 * X509_verify.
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
 * failure the verdict has been given. */
static X509 *decode(cf_sink *sink, const uint8_t *der, size_t len)
{
	const uint8_t *p = der;
	X509 *x;

	if (len > (size_t)INT32_MAX) {
		reject_with(sink, CF_REJECT_ENCODING, "input too long");
		return NULL;
	}
	x = d2i_X509(NULL, &p, (long)len);
	if (x == NULL) {
		reject_queued(sink, 0, "d2i_X509 failed");
		return NULL;
	}
	if ((size_t)(p - der) != len) {
		char text[96];

		snprintf(text, sizeof text, "%zu bytes of trailing data after the certificate",
			 len - (size_t)(p - der));
		X509_free(x);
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
	cf_bytes_field(sink, field, CF_PROV_ORIGINAL, der, len);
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

/* ---- The target ---- */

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
		reject_with(sink, CF_REJECT_ENCODING, "issuer SPKI too long");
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
		char text[96];

		snprintf(text, sizeof text, "%zu bytes of trailing data after the issuer SPKI",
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

static certfuzz_target_v1 TARGET = {
	.abi_version = CERTFUZZ_TARGET_ABI_VERSION,
	.struct_size = sizeof(certfuzz_target_v1),
	.parse = ossl_parse,
	.verify = ossl_verify,
};

const certfuzz_target_v1 *certfuzz_target_v1_get(void)
{
	static int started;

	if (!started) {
		started = 1;
		if (CF_OSSL_LIB.init != NULL)
			CF_OSSL_LIB.init();
		TARGET.handshake = CF_OSSL_LIB.handshake;
	}
	return &TARGET;
}
