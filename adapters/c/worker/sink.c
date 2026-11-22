/* SPDX-License-Identifier: Apache-2.0 */
#include "sink.h"

#include <string.h>

enum { MSG_VERDICT = 4 };
enum { KIND_PARSED = 1, KIND_VERIFIED = 2, KIND_REJECT = 3, KIND_UNSUPPORTED = 4, KIND_PATH_OK = 5 };
enum { MAX_GENERAL_NAME_TAG = 30 };
enum { UNSUPPORTED_SIG_ALG = 1, UNSUPPORTED_KEY_BITS = 2, UNSUPPORTED_FEATURE = 4 };
/* The slack the item headers of a field take beyond its bytes. */
enum { ITEM_OVERHEAD = 32 };

void sink_init(cf_sink *s, uint32_t max_frame)
{
	memset(s, 0, sizeof(*s));
	s->max_frame = max_frame;
}

void sink_free(cf_sink *s)
{
	for (int i = 0; i <= CF_FIELD_MAX; i++)
		wb_free(&s->stage[i].buf);
	wb_free(&s->frame);
}

void sink_begin(cf_sink *s, uint8_t op, uint32_t index)
{
	for (int i = 0; i <= CF_FIELD_MAX; i++) {
		cf_stage *st = &s->stage[i];

		st->set = false;
		st->present = false;
		st->count = 0;
		st->buf.len = 0;
		st->buf.failed = false;
	}
	s->frame.len = 0;
	s->frame.failed = false;
	s->op = op;
	s->index = index;
	s->done = false;
	s->misuse = NULL;
}

static void misuse(cf_sink *s, const char *what)
{
	if (s->misuse == NULL)
		s->misuse = what;
}

/* Whether a call may go on; records the call after the verdict. */
static bool usable(cf_sink *s)
{
	if (s->done)
		misuse(s, "the shim called the sink after its verdict");
	return s->misuse == NULL;
}

static size_t staged_len(const cf_sink *s)
{
	size_t total = 0;

	for (int i = 1; i <= CF_FIELD_MAX; i++)
		total += s->stage[i].buf.len;
	return total;
}

/* Whether n more octets of a field fit the frame, with the room for the
 * headers around them. The verdict as a whole is checked when it is built. */
static bool room(cf_sink *s, size_t n)
{
	if (n > s->max_frame || staged_len(s) + n + ITEM_OVERHEAD > s->max_frame) {
		misuse(s, "the verdict does not fit max_frame");
		return false;
	}
	return true;
}

/* [room] for two lengths, checked one by one so that their sum cannot wrap. */
static bool room2(cf_sink *s, size_t a, size_t b)
{
	if (a > s->max_frame || b > s->max_frame) {
		misuse(s, "the verdict does not fit max_frame");
		return false;
	}
	return room(s, a + b);
}

/* The stage of a field that is reported now, or NULL. */
static cf_stage *open_field(cf_sink *s, cf_field field)
{
	cf_stage *st;

	if (!usable(s))
		return NULL;
	if (s->op != CF_OP_PARSE) {
		misuse(s, "a field view for a request that is not a parse");
		return NULL;
	}
	st = &s->stage[field];
	if (st->set) {
		misuse(s, "a field reported twice");
		return NULL;
	}
	st->set = true;
	return st;
}

/* The stage of an extension field that is present and whose items are added
 * now, or NULL. */
static cf_stage *list_field(cf_sink *s, cf_field field)
{
	cf_stage *st;

	if (!usable(s))
		return NULL;
	st = &s->stage[field];
	if (!st->set || !st->present) {
		misuse(s, "a list item without its begin call or for an absent extension");
		return NULL;
	}
	return st;
}

void cf_bytes_field(cf_sink *s, cf_field field, cf_provenance prov,
		    const uint8_t *p, size_t n)
{
	cf_stage *st;
	bool named = field == CF_FIELD_ISSUER || field == CF_FIELD_SUBJECT;

	if (!usable(s))
		return;
	if (!named && field != CF_FIELD_SERIAL && field != CF_FIELD_SPKI) {
		misuse(s, "cf_bytes_field for a field that is not a byte string");
		return;
	}
	if (named ? (prov != CF_PROV_ORIGINAL && prov != CF_PROV_REENCODED)
		  : prov != CF_PROV_NONE) {
		misuse(s, "the provenance does not fit the field");
		return;
	}
	if (!room(s, n))
		return;
	st = open_field(s, field);
	if (st == NULL)
		return;
	if (named)
		wb_u8(&st->buf, (uint8_t)prov);
	wb_put(&st->buf, p, n);
}

static void put_time(cf_wbuf *w, const cf_time *t)
{
	wb_bool(w, t->tlv != NULL);
	wb_i64(w, t->unix_seconds);
	if (t->tlv != NULL)
		wb_bytes(w, t->tlv, t->tlv_len);
}

void cf_validity(cf_sink *s, const cf_time *nb, const cf_time *na)
{
	cf_stage *st;

	if (!usable(s))
		return;
	if (nb == NULL || na == NULL) {
		misuse(s, "a validity without its times");
		return;
	}
	if (!room2(s, nb->tlv_len, na->tlv_len))
		return;
	st = open_field(s, CF_FIELD_VALIDITY);
	if (st == NULL)
		return;
	put_time(&st->buf, nb);
	put_time(&st->buf, na);
}

void cf_extensions_begin(cf_sink *s)
{
	open_field(s, CF_FIELD_EXTENSIONS);
}

void cf_extension(cf_sink *s, const uint8_t *oid, size_t oid_len, int critical,
		  const uint8_t *value, size_t value_len)
{
	cf_stage *st;

	if (!usable(s) || !room2(s, oid_len, value_len))
		return;
	st = &s->stage[CF_FIELD_EXTENSIONS];
	if (!st->set)
		st = open_field(s, CF_FIELD_EXTENSIONS);
	if (st == NULL)
		return;
	wb_bytes(&st->buf, oid, oid_len);
	wb_bool(&st->buf, critical != 0);
	wb_bytes(&st->buf, value, value_len);
	st->count++;
}

void cf_basic_constraints(cf_sink *s, int present, int ca, const uint8_t *path_len,
			  size_t path_len_len)
{
	cf_stage *st;

	if (!usable(s) || !room(s, path_len_len))
		return;
	st = open_field(s, CF_FIELD_BASIC_CONSTRAINTS);
	if (st == NULL)
		return;
	wb_bool(&st->buf, present != 0);
	if (!present)
		return;
	wb_bool(&st->buf, ca != 0);
	wb_bool(&st->buf, path_len != NULL);
	if (path_len != NULL)
		wb_bytes(&st->buf, path_len, path_len_len);
}

void cf_key_usage(cf_sink *s, int present, const uint8_t *bits, size_t n)
{
	cf_stage *st;

	if (!usable(s) || !room(s, n))
		return;
	st = open_field(s, CF_FIELD_KEY_USAGE);
	if (st == NULL)
		return;
	wb_bool(&st->buf, present != 0);
	if (present)
		wb_put(&st->buf, bits, n);
}

static void begin_list(cf_sink *s, cf_field field, int present)
{
	cf_stage *st = open_field(s, field);

	if (st != NULL)
		st->present = present != 0;
}

void cf_eku_begin(cf_sink *s, int present)
{
	begin_list(s, CF_FIELD_EXT_KEY_USAGE, present);
}

void cf_eku_item(cf_sink *s, const uint8_t *oid, size_t n)
{
	cf_stage *st;

	if (!usable(s) || !room(s, n))
		return;
	st = list_field(s, CF_FIELD_EXT_KEY_USAGE);
	if (st == NULL)
		return;
	wb_bytes(&st->buf, oid, n);
	st->count++;
}

void cf_san_begin(cf_sink *s, int present)
{
	begin_list(s, CF_FIELD_SUBJECT_ALT_NAME, present);
}

void cf_san_item(cf_sink *s, unsigned tag, const uint8_t *p, size_t n)
{
	cf_stage *st;

	if (!usable(s) || !room(s, n))
		return;
	if (tag > MAX_GENERAL_NAME_TAG) {
		misuse(s, "a general name tag above 30");
		return;
	}
	st = list_field(s, CF_FIELD_SUBJECT_ALT_NAME);
	if (st == NULL)
		return;
	wb_u8(&st->buf, (uint8_t)tag);
	wb_bytes(&st->buf, p, n);
	st->count++;
}

/* The octets that follow the length of a field's item. */
static size_t item_len(cf_field field, const cf_stage *st)
{
	switch (field) {
	case CF_FIELD_EXTENSIONS:
		return 4 + st->buf.len;
	case CF_FIELD_EXT_KEY_USAGE:
	case CF_FIELD_SUBJECT_ALT_NAME:
		return 1 + (st->present ? 4 + st->buf.len : 0);
	default:
		return st->buf.len;
	}
}

static void put_item(cf_wbuf *w, cf_field field, const cf_stage *st)
{
	wb_u8(w, (uint8_t)field);
	wb_u32(w, (uint32_t)item_len(field, st));
	switch (field) {
	case CF_FIELD_EXTENSIONS:
		wb_u32(w, st->count);
		break;
	case CF_FIELD_EXT_KEY_USAGE:
	case CF_FIELD_SUBJECT_ALT_NAME:
		wb_bool(w, st->present);
		if (st->present)
			wb_u32(w, st->count);
		else
			return;
		break;
	default:
		break;
	}
	wb_put(w, st->buf.p, st->buf.len);
}

/* Starts the frame of the verdict: the header, the index and the kind. */
static cf_wbuf *start_frame(cf_sink *s, uint8_t kind)
{
	cf_wbuf *w = &s->frame;

	w->len = 0;
	w->failed = false;
	wb_u32(w, 0);
	wb_u8(w, MSG_VERDICT);
	wb_u32(w, s->index);
	wb_u8(w, kind);
	return w;
}

/* Fills in the length and checks the frame against the limit. */
static void finish_frame(cf_sink *s)
{
	cf_wbuf *w = &s->frame;
	size_t payload;

	if (w->failed) {
		misuse(s, "out of memory");
		return;
	}
	payload = w->len - 5;
	if (payload > s->max_frame) {
		misuse(s, "the verdict does not fit max_frame");
		return;
	}
	for (int i = 0; i < 4; i++)
		w->p[i] = (uint8_t)((uint32_t)payload >> (8 * i));
	s->done = true;
}

void cf_accept(cf_sink *s)
{
	cf_wbuf *w;

	if (!usable(s))
		return;
	if (s->op == CF_OP_PATH) {
		misuse(s, "cf_accept for a path request, which cf_path_ok answers");
		return;
	}
	for (int i = 1; i <= CF_FIELD_MAX; i++) {
		if (s->stage[i].buf.failed) {
			misuse(s, "out of memory");
			return;
		}
	}
	if (s->op == CF_OP_VERIFY) {
		for (int i = 1; i <= CF_FIELD_MAX; i++) {
			if (s->stage[i].set) {
				misuse(s, "a field view for a request that is not a parse");
				return;
			}
		}
		w = start_frame(s, KIND_VERIFIED);
	} else {
		w = start_frame(s, KIND_PARSED);
		for (int i = 1; i <= CF_FIELD_MAX; i++) {
			if (s->stage[i].set)
				put_item(w, (cf_field)i, &s->stage[i]);
		}
	}
	finish_frame(s);
}

void cf_path_ok(cf_sink *s, const uint32_t *chain, size_t len)
{
	cf_wbuf *w;

	if (!usable(s))
		return;
	if (s->op != CF_OP_PATH) {
		misuse(s, "cf_path_ok for a request that is not a path");
		return;
	}
	if (chain == NULL && len != 0) {
		misuse(s, "a chain of no memory with a length");
		return;
	}
	if (len > s->max_frame / 4) {
		misuse(s, "the verdict does not fit max_frame");
		return;
	}
	w = start_frame(s, KIND_PATH_OK);
	wb_bool(w, chain != NULL);
	if (chain != NULL) {
		wb_u32(w, (uint32_t)len);
		for (size_t i = 0; i < len; i++)
			wb_u32(w, chain[i]);
	}
	finish_frame(s);
}

void cf_reject(cf_sink *s, cf_reject_class cls, const char *detail, size_t detail_len)
{
	cf_wbuf *w;
	size_t start;

	if (!usable(s))
		return;
	if ((unsigned)cls < CF_REJECT_ENCODING || (unsigned)cls > CF_REJECT_PATH) {
		misuse(s, "an unassigned reject class");
		return;
	}
	if (detail_len > s->max_frame) {
		misuse(s, "the verdict does not fit max_frame");
		return;
	}
	w = start_frame(s, KIND_REJECT);
	wb_u8(w, (uint8_t)cls);
	wb_u32(w, 0);
	start = w->len;
	/* A detail of up to 3 octets per input octet after the replacement. */
	wb_utf8_lossy(w, (const uint8_t *)detail, detail_len);
	if (!w->failed) {
		size_t n = w->len - start;

		for (int i = 0; i < 4; i++)
			w->p[start - 4 + (size_t)i] = (uint8_t)((uint32_t)n >> (8 * i));
	}
	finish_frame(s);
}

void cf_unsupported(cf_sink *s, cf_sig_alg sig_alg, const uint32_t *key_bits,
		    cf_feature feature)
{
	cf_wbuf *w;
	uint8_t flags = 0;

	if (!usable(s))
		return;
	if ((unsigned)sig_alg > CF_SIG_DSA_SHA256 ||
	    (unsigned)feature > CF_FEATURE_AKID_ISSUER_MATCHING) {
		misuse(s, "an unassigned id in an unsupported verdict");
		return;
	}
	if (sig_alg != 0)
		flags |= UNSUPPORTED_SIG_ALG;
	if (key_bits != NULL)
		flags |= UNSUPPORTED_KEY_BITS;
	if (feature != 0)
		flags |= UNSUPPORTED_FEATURE;
	w = start_frame(s, KIND_UNSUPPORTED);
	wb_u8(w, s->op);
	wb_u8(w, flags);
	if (sig_alg != 0)
		wb_u8(w, (uint8_t)sig_alg);
	if (key_bits != NULL)
		wb_u32(w, *key_bits);
	if (feature != 0)
		wb_u8(w, (uint8_t)feature);
	finish_frame(s);
}
