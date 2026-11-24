/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The byte-level primitives of the adapter protocol: a bounds-checked reader
 * and a growable writer. This file owns integer and length-prefix encoding
 * and UTF-8; it must not know any message.
 */
#ifndef CERTFUZZ_WIRE_H
#define CERTFUZZ_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * A cursor over a byte string. A read that would pass the end sets err and
 * every later read returns zero or NULL without moving, so a caller may
 * read a whole structure and test err once.
 */
typedef struct cf_reader {
	const uint8_t *p;
	size_t len;
	size_t pos;
	const char *err;
} cf_reader;

void rd_init(cf_reader *r, const uint8_t *p, size_t len);
size_t rd_left(const cf_reader *r);
const uint8_t *rd_take(cf_reader *r, size_t n);
uint8_t rd_u8(cf_reader *r);
uint16_t rd_u16(cf_reader *r);
uint32_t rd_u32(cf_reader *r);
int64_t rd_i64(cf_reader *r);
/* A bool octet: 0 or 1; anything else sets err. */
bool rd_bool(cf_reader *r);
/* A u32 length and that many octets; the length is checked against what
 * remains before the pointer is formed. */
const uint8_t *rd_bytes(cf_reader *r, size_t *n);

/* An append-only buffer. An allocation failure sets failed and drops the
 * data from then on. */
typedef struct cf_wbuf {
	uint8_t *p;
	size_t len;
	size_t cap;
	bool failed;
} cf_wbuf;

void wb_free(cf_wbuf *w);
void wb_put(cf_wbuf *w, const void *p, size_t n);
void wb_u8(cf_wbuf *w, uint8_t v);
void wb_bool(cf_wbuf *w, bool v);
void wb_u16(cf_wbuf *w, uint16_t v);
void wb_u32(cf_wbuf *w, uint32_t v);
void wb_i64(cf_wbuf *w, int64_t v);
/* A length-prefixed byte string; fails (sets failed) if n exceeds a u32. */
void wb_bytes(cf_wbuf *w, const void *p, size_t n);
/* Appends the UTF-8 text with every octet that is not part of a valid
 * sequence replaced by U+FFFD (RFC 3629: no surrogates, no overlong forms). */
void wb_utf8_lossy(cf_wbuf *w, const uint8_t *p, size_t n);

/* The length of the valid UTF-8 sequence at p, or 0 if there is none. */
size_t utf8_seq_len(const uint8_t *p, size_t n);
bool utf8_valid(const uint8_t *p, size_t n);

#endif
