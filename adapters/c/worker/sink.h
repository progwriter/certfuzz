/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The sink: what a shim's answer to one request is built in. This file owns
 * the encoding of VERDICT frames and the checking of the shim's calls; it
 * must not read or write any stream.
 */
#ifndef CERTFUZZ_SINK_H
#define CERTFUZZ_SINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "certfuzz_adapter.h"
#include "wire.h"

#define CF_FIELD_MAX 10

/* The field of a view, staged until the verdict because the shim may report
 * fields in any order and the wire wants them ascending. */
typedef struct cf_stage {
	bool set;
	bool present; /* extension fields: the extension is in the certificate */
	uint32_t count; /* list fields: the items in buf */
	cf_wbuf buf;
} cf_stage;

struct cf_sink {
	uint32_t max_frame;
	uint8_t op;
	uint32_t index;
	bool done;
	const char *misuse; /* the first rule the shim broke */
	cf_stage stage[CF_FIELD_MAX + 1];
	cf_wbuf frame; /* the finished VERDICT frame, once done */
};

void sink_init(cf_sink *s, uint32_t max_frame);
void sink_free(cf_sink *s);
/* Starts the answer to the request at index of the batch. */
void sink_begin(cf_sink *s, uint8_t op, uint32_t index);

#endif
