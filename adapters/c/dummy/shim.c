/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A shim that wraps no library, to test the worker: what it does depends on
 * the bytes of the request, like the Rust test worker.
 *
 *   reject, reject-binary  a Reject (the second with a detail that is not UTF-8)
 *   unsupported            Unsupported
 *   abort, segv, exit      crash, or leave, with "boom" on standard error
 *   hang                   never answer
 *   no-verdict, twice      break the sink rules (the worker sends ERROR)
 *   bad-tag                a general name tag above 30
 *   overflow               extension lengths whose sum wraps around
 *   stdout-noise           print to standard output, then accept
 *   missing-serial         accept without the Serial the handshake declares
 *   dumpable               a Reject whose detail is "dumpable=N", N what
 *                          prctl(PR_GET_DUMPABLE) says (1 off Linux)
 *   anything else          accept; a parse reports a view computed from the
 *                          bytes (see report_view) that the tests recompute
 *
 * A verify behaves the same way on the bytes of the certificate. A path
 * behaves the same way on the bytes of the leaf, with these as well:
 *
 *   describe               a Reject whose detail is the text that
 *                          describe_path() makes of the request
 *   no-chain, bad-chain    cf_path_ok() with no chain, or with a chain that
 *                          leaves the pool
 *   anything else          cf_path_ok() with the chain [leaf, anchors[0]], or
 *                          [leaf] if there is no anchor
 *
 * The environment variable CF_DUMMY_OLD_ABI makes the table end before the
 * path slot, as a shim built against the first header would; "declare" has the
 * handshake claim Path all the same (the worker must refuse it).
 */
#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "certfuzz_adapter.h"

static const cf_sig_alg_entry SIG_ALGS[] = {
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA256, 1, 2048, 4096 },
	{ CF_OP_VERIFY, CF_SIG_ED25519, 0, 0, 0 },
	{ CF_OP_PATH, CF_SIG_RSA_PKCS1_SHA256, 1, 1024, 3072 },
	{ CF_OP_PATH, CF_SIG_ED25519, 0, 0, 0 },
};

#define VERIFY_ALGS 2

#define FIELDS                                                                        \
	(CF_BIT(CF_FIELD_SERIAL) | CF_BIT(CF_FIELD_ISSUER) | CF_BIT(CF_FIELD_SUBJECT) | \
	 CF_BIT(CF_FIELD_VALIDITY) | CF_BIT(CF_FIELD_SPKI) | CF_BIT(CF_FIELD_EXTENSIONS) | \
	 CF_BIT(CF_FIELD_BASIC_CONSTRAINTS) | CF_BIT(CF_FIELD_KEY_USAGE) |                 \
	 CF_BIT(CF_FIELD_EXT_KEY_USAGE) | CF_BIT(CF_FIELD_SUBJECT_ALT_NAME))

static const cf_handshake HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = "dummy",
	.version = "0",
	.build = "certfuzz C worker test shim",
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY) | CF_BIT(CF_OP_PATH),
	.fields = FIELDS,
	.features = CF_BIT(CF_FEATURE_REJECTS_TRAILING_DATA) | CF_BIT(CF_FEATURE_PEER_NAME_DNS) |
		    CF_BIT(CF_FEATURE_PEER_NAME_IP) | CF_BIT(CF_FEATURE_PEER_NAME_EMAIL) |
		    CF_BIT(CF_FEATURE_PURPOSE_CHECK) | CF_BIT(CF_FEATURE_PURPOSE_OID) |
		    CF_BIT(CF_FEATURE_MAX_DEPTH) | CF_BIT(CF_FEATURE_POLICY_CHECK) |
		    CF_BIT(CF_FEATURE_REPORTS_CHAIN),
	.sig_algs = SIG_ALGS,
	.sig_alg_count = sizeof(SIG_ALGS) / sizeof(SIG_ALGS[0]),
};

/* What a shim of the first header declares: no path. */
static const cf_handshake OLD_HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = "dummy",
	.version = "0",
	.build = "certfuzz C worker test shim",
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY),
	.fields = FIELDS,
	.features = 0,
	.sig_algs = SIG_ALGS,
	.sig_alg_count = VERIFY_ALGS,
};

static int is(const uint8_t *p, size_t n, const char *word)
{
	return n == strlen(word) && memcmp(p, word, n) == 0;
}

static size_t min_size(size_t a, size_t b)
{
	return a < b ? a : b;
}

/* The view of the bytes d: every field is reported, and the extension fields
 * are absent for short input so that both presence values occur. */
static void report_view(cf_sink *sink, const uint8_t *d, size_t n, int skip_serial)
{
	cf_time not_before = { .unix_seconds = (int64_t)n, .tlv = d, .tlv_len = min_size(n, 3) };
	cf_time not_after = { .unix_seconds = -(int64_t)n, .tlv = NULL, .tlv_len = 0 };
	size_t count;

	if (!skip_serial)
		cf_bytes_field(sink, CF_FIELD_SERIAL, CF_PROV_NONE, d, n);
	cf_bytes_field(sink, CF_FIELD_ISSUER, CF_PROV_ORIGINAL, d, n);
	cf_bytes_field(sink, CF_FIELD_SUBJECT, CF_PROV_REENCODED, d, n);
	cf_bytes_field(sink, CF_FIELD_SPKI, CF_PROV_NONE, d, n);
	cf_validity(sink, &not_before, &not_after);

	cf_extensions_begin(sink);
	for (size_t i = 0; i < min_size(n, 3); i++)
		cf_extension(sink, d, i, (int)(i & 1), d + i, n - i);

	cf_basic_constraints(sink, n > 0, n > 0 && (d[0] & 1), n > 0 && (d[0] & 2) ? d : NULL, 1);
	cf_key_usage(sink, n > 1, d, n);

	cf_eku_begin(sink, n > 1);
	count = n > 1 ? min_size(n, 8) : 0;
	for (size_t i = 0; i < count; i++)
		cf_eku_item(sink, d + i, 1);

	cf_san_begin(sink, n > 0);
	count = n > 0 ? min_size(n, 4) : 0;
	for (size_t i = 0; i < count; i++)
		cf_san_item(sink, d[i] % 31u, d + i, n - i);
}

/* Does what the bytes d ask when they name a way to fail; returns 0 for any
 * other bytes, which the caller answers. cls is the class of a reject. */
static int misbehave(cf_sink *sink, const uint8_t *d, size_t n, cf_reject_class cls)
{
	if (is(d, n, "reject")) {
		cf_reject(sink, cls, "rejected", 8);
	} else if (is(d, n, "reject-binary")) {
		static const char detail[] = "a\xff" "b\xe2\x82" "c\xed\xa0\x80" "\xc3\xa9";

		cf_reject(sink, CF_REJECT_OTHER, detail, sizeof(detail) - 1);
	} else if (is(d, n, "unsupported")) {
		uint32_t bits = 1024;

		cf_unsupported(sink, CF_SIG_RSA_PKCS1_SHA256, &bits, CF_FEATURE_REJECTS_TRAILING_DATA);
	} else if (is(d, n, "abort")) {
		fputs("boom\n", stderr);
		abort();
	} else if (is(d, n, "segv")) {
		fputs("boom\n", stderr);
		raise(SIGSEGV);
	} else if (is(d, n, "exit")) {
		_exit(0);
	} else if (is(d, n, "hang")) {
		for (;;)
			sleep(3600);
	} else if (is(d, n, "no-verdict")) {
		return 1;
	} else if (is(d, n, "twice")) {
		cf_reject(sink, CF_REJECT_OTHER, "once", 4);
		cf_reject(sink, CF_REJECT_OTHER, "twice", 5);
	} else if (is(d, n, "overflow")) {
		cf_extension(sink, d, SIZE_MAX, 0, d, 1);
		cf_accept(sink);
	} else if (is(d, n, "dumpable")) {
		char detail[16];
		int state = 1;
		int len;

#ifdef __linux__
		state = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
#endif
		len = snprintf(detail, sizeof(detail), "dumpable=%d", state);
		/* snprintf returns the length it would have written. */
		if (len < 0)
			len = 0;
		if ((size_t)len >= sizeof(detail))
			len = (int)sizeof(detail) - 1;
		cf_reject(sink, CF_REJECT_OTHER, detail, (size_t)len);
	} else if (is(d, n, "bad-tag")) {
		cf_san_begin(sink, 1);
		cf_san_item(sink, 31, d, n);
	} else {
		return 0;
	}
	return 1;
}

static void dummy_parse(cf_sink *sink, const uint8_t *der, size_t len)
{
	if (misbehave(sink, der, len, CF_REJECT_POLICY))
		return;
	if (is(der, len, "stdout-noise"))
		fputs("noise on standard output\n", stdout);
	report_view(sink, der, len, is(der, len, "missing-serial"));
	cf_accept(sink);
}

static void dummy_verify(cf_sink *sink, const uint8_t *cert, size_t cert_len,
			 const uint8_t *spki, size_t spki_len)
{
	(void)spki;
	(void)spki_len;
	if (!misbehave(sink, cert, cert_len, CF_REJECT_SIGNATURE))
		cf_accept(sink);
}

/* Appends printf-style text to a buffer of the size given, and stops at the
 * end of it; *at may pass size, which tells that the text was cut. */
static void put(char *buf, size_t size, size_t *at, const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));

static void put(char *buf, size_t size, size_t *at, const char *fmt, ...)
{
	va_list ap;
	int k;

	if (*at >= size)
		return;
	va_start(ap, fmt);
	k = vsnprintf(buf + *at, size - *at, fmt, ap);
	va_end(ap);
	if (k > 0)
		*at += (size_t)k;
}

static void put_hex(char *buf, size_t size, size_t *at, const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		put(buf, size, at, "%02x", p[i]);
}

static void put_list(char *buf, size_t size, size_t *at, const uint32_t *p, size_t n)
{
	put(buf, size, at, "[");
	for (size_t i = 0; i < n; i++)
		put(buf, size, at, i == 0 ? "%" PRIu32 : ",%" PRIu32, p[i]);
	put(buf, size, at, "]");
}

/* The text of a path request: the tests make the same text from the request
 * they sent, which shows that the worker decoded every part of it. */
static size_t describe_path(char *buf, size_t size, const cf_bytes *certs, size_t cert_count,
			    uint32_t leaf, const uint32_t *inter, size_t inter_count,
			    const uint32_t *anchors, size_t anchor_count, const cf_path_context *c)
{
	size_t at = 0;

	put(buf, size, &at, "certs=");
	for (size_t i = 0; i < cert_count; i++) {
		put(buf, size, &at, i == 0 ? "%zu:" : ",%zu:", certs[i].len);
		put_hex(buf, size, &at, certs[i].p, min_size(certs[i].len, 4));
	}
	put(buf, size, &at, " leaf=%" PRIu32 " intermediates=", leaf);
	put_list(buf, size, &at, inter, inter_count);
	put(buf, size, &at, " anchors=");
	put_list(buf, size, &at, anchors, anchor_count);
	put(buf, size, &at, " time=%" PRId64 " purpose=", c->time);
	if (c->purpose_kind == CF_PURPOSE_NONE) {
		put(buf, size, &at, "none");
	} else if (c->purpose_kind == CF_PURPOSE_OID) {
		put(buf, size, &at, "oid:");
		put_hex(buf, size, &at, c->purpose_oid, c->purpose_oid_len);
	} else {
		put(buf, size, &at, "kind%d", (int)c->purpose_kind);
	}
	put(buf, size, &at, " peer=");
	if (c->peer_kind == CF_PEER_NONE) {
		put(buf, size, &at, "none");
	} else {
		put(buf, size, &at, "kind%d:", (int)c->peer_kind);
		put_hex(buf, size, &at, c->peer_name, c->peer_name_len);
	}
	if (c->has_max_depth)
		put(buf, size, &at, " depth=%u", (unsigned)c->max_depth);
	else
		put(buf, size, &at, " depth=none");
	if (c->has_policy) {
		put(buf, size, &at, " policy=%d%d%d:", c->policy_explicit != 0,
		    c->policy_inhibit_any != 0, c->policy_inhibit_map != 0);
		for (size_t i = 0; i < c->policy_initial_count; i++) {
			if (i > 0)
				put(buf, size, &at, ",");
			put_hex(buf, size, &at, c->policy_initial[i].p, c->policy_initial[i].len);
		}
	} else {
		put(buf, size, &at, " policy=none");
	}
	return at;
}

static void dummy_path(cf_sink *sink, const cf_bytes *certs, size_t cert_count, uint32_t leaf,
		       const uint32_t *intermediates, size_t intermediate_count,
		       const uint32_t *anchors, size_t anchor_count, const cf_path_context *context)
{
	const uint8_t *d = certs[leaf].p;
	size_t n = certs[leaf].len;

	if (is(d, n, "describe")) {
		/* Room for 4096 certificates of the longest text each. */
		static char text[1 << 20];
		size_t len = describe_path(text, sizeof(text), certs, cert_count, leaf, intermediates,
					   intermediate_count, anchors, anchor_count, context);

		cf_reject(sink, CF_REJECT_PATH, text, min_size(len, sizeof(text) - 1));
	} else if (is(d, n, "no-chain")) {
		cf_path_ok(sink, NULL, 0);
	} else if (is(d, n, "bad-chain")) {
		uint32_t chain[2] = { leaf, UINT32_MAX };

		cf_path_ok(sink, chain, 2);
	} else if (!misbehave(sink, d, n, CF_REJECT_PATH)) {
		/* The leaf, then the first anchor unless the leaf is one. */
		uint32_t chain[2] = { leaf, anchor_count > 0 ? anchors[0] : 0 };
		size_t len = anchor_count > 0 ? 2 : 1;

		for (size_t i = 0; i < anchor_count; i++) {
			if (anchors[i] == leaf)
				len = 1;
		}
		cf_path_ok(sink, chain, len);
	}
}

static const certfuzz_adapter_v1 ADAPTER = {
	.abi_version = CERTFUZZ_ADAPTER_ABI_VERSION,
	.struct_size = sizeof(certfuzz_adapter_v1),
	.handshake = &HANDSHAKE,
	.parse = dummy_parse,
	.verify = dummy_verify,
	.path = dummy_path,
};

/* The table as it was before path was appended: the path pointer is there in
 * memory but beyond struct_size. */
static const certfuzz_adapter_v1 OLD_ADAPTER = {
	.abi_version = CERTFUZZ_ADAPTER_ABI_VERSION,
	.struct_size = CERTFUZZ_ADAPTER_V1_BASE_SIZE,
	.handshake = &OLD_HANDSHAKE,
	.parse = dummy_parse,
	.verify = dummy_verify,
	.path = dummy_path,
};

static const certfuzz_adapter_v1 OLD_DECLARING_ADAPTER = {
	.abi_version = CERTFUZZ_ADAPTER_ABI_VERSION,
	.struct_size = CERTFUZZ_ADAPTER_V1_BASE_SIZE,
	.handshake = &HANDSHAKE,
	.parse = dummy_parse,
	.verify = dummy_verify,
	.path = dummy_path,
};

const certfuzz_adapter_v1 *certfuzz_adapter_v1_get(void)
{
	const char *old = getenv("CF_DUMMY_OLD_ABI");

	if (old == NULL)
		return &ADAPTER;
	return strcmp(old, "declare") == 0 ? &OLD_DECLARING_ADAPTER : &OLD_ADAPTER;
}
