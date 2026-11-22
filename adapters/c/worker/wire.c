/* SPDX-License-Identifier: Apache-2.0 */
#include "wire.h"

#include <stdlib.h>
#include <string.h>

void rd_init(cf_reader *r, const uint8_t *p, size_t len)
{
	r->p = p;
	r->len = len;
	r->pos = 0;
	r->err = NULL;
}

size_t rd_left(const cf_reader *r)
{
	return r->len - r->pos;
}

const uint8_t *rd_take(cf_reader *r, size_t n)
{
	const uint8_t *at;

	if (r->err != NULL)
		return NULL;
	if (n > rd_left(r)) {
		r->err = "truncated message";
		return NULL;
	}
	at = r->p + r->pos;
	r->pos += n;
	return at;
}

uint8_t rd_u8(cf_reader *r)
{
	const uint8_t *b = rd_take(r, 1);

	return b == NULL ? 0 : b[0];
}

uint16_t rd_u16(cf_reader *r)
{
	const uint8_t *b = rd_take(r, 2);

	return b == NULL ? 0 : (uint16_t)(b[0] | (b[1] << 8));
}

uint32_t rd_u32(cf_reader *r)
{
	const uint8_t *b = rd_take(r, 4);

	if (b == NULL)
		return 0;
	return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 |
	       (uint32_t)b[3] << 24;
}

int64_t rd_i64(cf_reader *r)
{
	const uint8_t *b = rd_take(r, 8);
	uint64_t u = 0;

	if (b == NULL)
		return 0;
	for (int i = 7; i >= 0; i--)
		u = u << 8 | b[i];
	/* Two's complement, as the protocol says; no conversion is undefined. */
	return u > (uint64_t)INT64_MAX ? -(int64_t)(~u) - 1 : (int64_t)u;
}

bool rd_bool(cf_reader *r)
{
	uint8_t b = rd_u8(r);

	if (r->err == NULL && b > 1)
		r->err = "a boolean that is neither 0 nor 1";
	return b == 1;
}

const uint8_t *rd_bytes(cf_reader *r, size_t *n)
{
	uint32_t len = rd_u32(r);

	*n = 0;
	if (r->err != NULL)
		return NULL;
	if (len > rd_left(r)) {
		r->err = "length exceeds the message";
		return NULL;
	}
	*n = len;
	return rd_take(r, len);
}

void wb_free(cf_wbuf *w)
{
	free(w->p);
	memset(w, 0, sizeof(*w));
}

static bool wb_reserve(cf_wbuf *w, size_t extra)
{
	size_t want;
	size_t cap;
	uint8_t *p;

	if (w->failed)
		return false;
	if (extra > SIZE_MAX - w->len) {
		w->failed = true;
		return false;
	}
	want = w->len + extra;
	if (want <= w->cap)
		return true;
	cap = w->cap == 0 ? 256 : w->cap;
	while (cap < want) {
		if (cap > SIZE_MAX / 2) {
			cap = want;
			break;
		}
		cap *= 2;
	}
	p = realloc(w->p, cap);
	if (p == NULL) {
		w->failed = true;
		return false;
	}
	w->p = p;
	w->cap = cap;
	return true;
}

void wb_put(cf_wbuf *w, const void *p, size_t n)
{
	if (n == 0 || !wb_reserve(w, n))
		return;
	memcpy(w->p + w->len, p, n);
	w->len += n;
}

void wb_u8(cf_wbuf *w, uint8_t v)
{
	wb_put(w, &v, 1);
}

void wb_bool(cf_wbuf *w, bool v)
{
	wb_u8(w, v ? 1 : 0);
}

void wb_u16(cf_wbuf *w, uint16_t v)
{
	uint8_t b[2] = { (uint8_t)v, (uint8_t)(v >> 8) };

	wb_put(w, b, sizeof(b));
}

void wb_u32(cf_wbuf *w, uint32_t v)
{
	uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16),
			 (uint8_t)(v >> 24) };

	wb_put(w, b, sizeof(b));
}

void wb_i64(cf_wbuf *w, int64_t v)
{
	uint64_t u = (uint64_t)v;
	uint8_t b[8];

	for (int i = 0; i < 8; i++)
		b[i] = (uint8_t)(u >> (8 * i));
	wb_put(w, b, sizeof(b));
}

void wb_bytes(cf_wbuf *w, const void *p, size_t n)
{
	if (n > UINT32_MAX) {
		w->failed = true;
		return;
	}
	wb_u32(w, (uint32_t)n);
	wb_put(w, p, n);
}

static bool in_range(uint8_t b, uint8_t lo, uint8_t hi)
{
	return b >= lo && b <= hi;
}

size_t utf8_seq_len(const uint8_t *p, size_t n)
{
	uint8_t b0;
	size_t len;
	uint8_t lo = 0x80;
	uint8_t hi = 0xbf;

	if (n == 0)
		return 0;
	b0 = p[0];
	if (b0 < 0x80)
		return 1;
	if (in_range(b0, 0xc2, 0xdf)) {
		len = 2;
	} else if (in_range(b0, 0xe0, 0xef)) {
		len = 3;
		if (b0 == 0xe0)
			lo = 0xa0; /* no overlong forms */
		if (b0 == 0xed)
			hi = 0x9f; /* no surrogates */
	} else if (in_range(b0, 0xf0, 0xf4)) {
		len = 4;
		if (b0 == 0xf0)
			lo = 0x90;
		if (b0 == 0xf4)
			hi = 0x8f; /* nothing above U+10FFFF */
	} else {
		return 0;
	}
	if (n < len || !in_range(p[1], lo, hi))
		return 0;
	for (size_t i = 2; i < len; i++) {
		if (!in_range(p[i], 0x80, 0xbf))
			return 0;
	}
	return len;
}

bool utf8_valid(const uint8_t *p, size_t n)
{
	size_t i = 0;

	while (i < n) {
		size_t len = utf8_seq_len(p + i, n - i);

		if (len == 0)
			return false;
		i += len;
	}
	return true;
}

void wb_utf8_lossy(cf_wbuf *w, const uint8_t *p, size_t n)
{
	static const uint8_t replacement[3] = { 0xef, 0xbf, 0xbd };
	size_t i = 0;

	while (i < n) {
		size_t len = utf8_seq_len(p + i, n - i);

		if (len == 0) {
			wb_put(w, replacement, sizeof(replacement));
			i++;
		} else {
			wb_put(w, p + i, len);
			i += len;
		}
	}
}
