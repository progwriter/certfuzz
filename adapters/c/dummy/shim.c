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
 *   anything else          accept; a parse reports a view computed from the
 *                          bytes (see report_view) that the tests recompute
 *
 * A verify behaves the same way on the bytes of the certificate.
 */
#define _POSIX_C_SOURCE 200809L

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "certfuzz_target.h"

static const cf_sig_alg_entry SIG_ALGS[] = {
	{ CF_OP_VERIFY, CF_SIG_RSA_PKCS1_SHA256, 1, 2048, 4096 },
	{ CF_OP_VERIFY, CF_SIG_ED25519, 0, 0, 0 },
};

static const cf_handshake HANDSHAKE = {
	.contract_version = CERTFUZZ_CONTRACT_VERSION,
	.name = "dummy",
	.version = "0",
	.build = "certfuzz C worker test shim",
	.ops = CF_BIT(CF_OP_PARSE) | CF_BIT(CF_OP_VERIFY),
	.fields = CF_BIT(CF_FIELD_SERIAL) | CF_BIT(CF_FIELD_ISSUER) |
		  CF_BIT(CF_FIELD_SUBJECT) | CF_BIT(CF_FIELD_VALIDITY) |
		  CF_BIT(CF_FIELD_SPKI) | CF_BIT(CF_FIELD_EXTENSIONS) |
		  CF_BIT(CF_FIELD_BASIC_CONSTRAINTS) | CF_BIT(CF_FIELD_KEY_USAGE) |
		  CF_BIT(CF_FIELD_EXT_KEY_USAGE) | CF_BIT(CF_FIELD_SUBJECT_ALT_NAME),
	.features = CF_BIT(CF_FEATURE_REJECTS_TRAILING_DATA),
	.sig_algs = SIG_ALGS,
	.sig_alg_count = sizeof(SIG_ALGS) / sizeof(SIG_ALGS[0]),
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

static void misbehave_or_answer(cf_sink *sink, const uint8_t *d, size_t n, int parse)
{
	if (is(d, n, "reject")) {
		cf_reject(sink, parse ? CF_REJECT_POLICY : CF_REJECT_SIGNATURE, "rejected", 8);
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
		return;
	} else if (is(d, n, "twice")) {
		cf_reject(sink, CF_REJECT_OTHER, "once", 4);
		cf_reject(sink, CF_REJECT_OTHER, "twice", 5);
	} else if (is(d, n, "overflow")) {
		cf_extension(sink, d, SIZE_MAX, 0, d, 1);
		cf_accept(sink);
	} else if (is(d, n, "bad-tag")) {
		cf_san_begin(sink, 1);
		cf_san_item(sink, 31, d, n);
	} else if (parse) {
		if (is(d, n, "stdout-noise"))
			fputs("noise on standard output\n", stdout);
		report_view(sink, d, n, is(d, n, "missing-serial"));
		cf_accept(sink);
	} else {
		cf_accept(sink);
	}
}

static void dummy_parse(cf_sink *sink, const uint8_t *der, size_t len)
{
	misbehave_or_answer(sink, der, len, 1);
}

static void dummy_verify(cf_sink *sink, const uint8_t *cert, size_t cert_len,
			 const uint8_t *spki, size_t spki_len)
{
	(void)spki;
	(void)spki_len;
	misbehave_or_answer(sink, cert, cert_len, 0);
}

static const certfuzz_target_v1 TARGET = {
	.abi_version = CERTFUZZ_TARGET_ABI_VERSION,
	.struct_size = sizeof(certfuzz_target_v1),
	.handshake = &HANDSHAKE,
	.parse = dummy_parse,
	.verify = dummy_verify,
};

const certfuzz_target_v1 *certfuzz_target_v1_get(void)
{
	return &TARGET;
}
