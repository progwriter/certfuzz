/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The generic worker: the framing loop of spec/adapter-protocol.md around a
 * shim. It owns the stream, the session order and the handshake frame; the
 * answers to requests are built in sink.c and the byte primitives are in
 * wire.c. It must not contain anything specific to an X.509 library.
 *
 * Every length and count read from the driver is checked against the limits
 * and the octets that remain before it is used, a BATCH is validated whole
 * before its first request runs, and the payload buffer grows with the octets
 * that arrive, not with the length a header claims.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "certfuzz_adapter.h"
#include "ids.h"
#include "sink.h"
#include "wire.h"

enum {
	PROTOCOL_VERSION = 2,
	PREAMBLE_LEN = 6,
	HEADER_LEN = 5,
	HELLO_LEN = 10,
	MIN_REQUEST = 5, /* an op and one empty byte string */
	MIN_BYTES = 4, /* an empty byte string, and a u32 */
};

enum {
	MIN_FRAME = 1 << 16,
	HARD_MAX_FRAME = 1 << 26,
	HARD_MAX_BATCH = 1 << 20,
	DEFAULT_MAX_FRAME = 1 << 24,
	DEFAULT_MAX_BATCH = 4096,
};

static const uint8_t MAGIC[4] = { 'C', 'F', 'Z', '1' };

/* What the arrays of a path request point to while the shim answers it. */
struct path_mem {
	cf_bytes *certs;
	uint32_t *intermediates;
	uint32_t *anchors;
	cf_bytes *policy;
};

static struct {
	const certfuzz_adapter_v1 *adapter;
	bool has_path; /* the table has a path function */
	struct path_mem pm;
	int in_fd;
	int out_fd;
	uint32_t max_frame;
	uint32_t max_batch;
	cf_wbuf in; /* the payload of the frame being handled */
	cf_wbuf out; /* frames other than verdicts */
	cf_sink sink;
} w = { .max_frame = DEFAULT_MAX_FRAME, .max_batch = DEFAULT_MAX_BATCH };

static bool write_all(const uint8_t *p, size_t n)
{
	while (n > 0) {
		ssize_t k = write(w.out_fd, p, n);

		if (k < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		p += k;
		n -= (size_t)k;
	}
	return true;
}

/* Writes the stderr marker of the next frame (spec section 9): whatever
 * the shim or its library wrote to stdout (which is stderr here) or stderr
 * goes out first, so the driver can tell which request wrote it. A failed
 * write is not fatal: the driver then falls back to a guess. */
static void stderr_marker(void)
{
	static const uint8_t marker[] = CF_STDERR_MARKER;
	const uint8_t *p = marker;
	size_t n = sizeof(marker);

	fflush(NULL);
	while (n > 0) {
		ssize_t k = write(STDERR_FILENO, p, n);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return;
		p += k;
		n -= (size_t)k;
	}
}

/* Reads up to n octets; fewer only at the end of the input or on an error. */
static size_t read_full(uint8_t *p, size_t n)
{
	size_t got = 0;

	while (got < n) {
		ssize_t k = read(w.in_fd, p + got, n - got);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			break;
		got += (size_t)k;
	}
	return got;
}

static void free_path_mem(void)
{
	free(w.pm.certs);
	free(w.pm.intermediates);
	free(w.pm.anchors);
	free(w.pm.policy);
	memset(&w.pm, 0, sizeof(w.pm));
}

static void cleanup(void)
{
	free_path_mem();
	free(w.in.p);
	wb_free(&w.out);
	sink_free(&w.sink);
}

/* Sends ERROR once, as the spec asks of a worker that meets an invalid
 * frame or cannot go on, and stops. msg is ASCII. */
static void fatal(const char *msg)
{
	size_t n = strlen(msg);

	w.out.len = 0;
	w.out.failed = false;
	wb_u32(&w.out, (uint32_t)n);
	wb_u8(&w.out, CF_MSG_ERROR);
	wb_put(&w.out, msg, n);
	if (!w.out.failed) {
		stderr_marker();
		(void)write_all(w.out.p, w.out.len);
	}
	fprintf(stderr, "certfuzz-worker: %s\n", msg);
	exit(1);
}

/* Writes a frame whose payload is already in w.out after a header
 * placeholder, checking it against max_frame. */
static void send_out_frame(uint8_t type)
{
	size_t payload;

	if (w.out.failed)
		fatal("out of memory");
	payload = w.out.len - HEADER_LEN;
	if (payload > w.max_frame)
		fatal("a frame does not fit max_frame");
	for (int i = 0; i < 4; i++)
		w.out.p[i] = (uint8_t)((uint32_t)payload >> (8 * i));
	w.out.p[4] = type;
	stderr_marker();
	if (!write_all(w.out.p, w.out.len))
		exit(1);
}

static void start_out_frame(void)
{
	w.out.len = 0;
	w.out.failed = false;
	wb_put(&w.out, "\0\0\0\0\0", HEADER_LEN);
}

/* Reads the next frame into w.in. False is the clean end of the input
 * between two frames, which means BYE. */
static bool read_frame(uint8_t *type, bool first)
{
	uint8_t h[HEADER_LEN];
	uint32_t len;
	size_t have = 0;

	if (read_full(h, 1) == 0)
		return false;
	if (read_full(h + 1, HEADER_LEN - 1) != HEADER_LEN - 1)
		fatal("end of input inside a frame header");
	len = (uint32_t)h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16 |
	      (uint32_t)h[3] << 24;
	*type = h[4];
	if (*type < CF_MSG_HELLO || *type > CF_MSG_BYE)
		fatal("unknown message type");
	if (len > w.max_frame)
		fatal("frame exceeds max_frame");
	if (first && (*type != CF_MSG_HELLO || len != HELLO_LEN))
		fatal("the first frame is not a valid HELLO");

	while (have < len) {
		size_t want = len - have;
		size_t chunk = have > 65536 ? have : 65536;
		size_t got;

		if (want > chunk)
			want = chunk;
		if (have + want > w.in.cap) {
			uint8_t *p = realloc(w.in.p, have + want);

			if (p == NULL)
				fatal("out of memory");
			w.in.p = p;
			w.in.cap = have + want;
		}
		got = read_full(w.in.p + have, want);
		have += got;
		if (got < want)
			fatal("end of input inside a frame");
	}
	w.in.len = have;
	return true;
}

static void read_preamble(void)
{
	uint8_t pre[PREAMBLE_LEN];
	unsigned version;

	if (read_full(pre, PREAMBLE_LEN) != PREAMBLE_LEN)
		fatal("end of input inside the preamble");
	if (memcmp(pre, MAGIC, sizeof(MAGIC)) != 0)
		fatal("bad magic in the preamble");
	version = (unsigned)pre[4] | (unsigned)pre[5] << 8;
	/* The worker implements version 2 only: it answers with it, and stops
	 * if the driver's newest is older. */
	if (version < PROTOCOL_VERSION)
		fatal("the driver speaks no protocol version this worker implements");
}

static void on_hello(void)
{
	cf_reader r;
	uint16_t version;
	uint32_t max_frame;
	uint32_t max_batch;

	rd_init(&r, w.in.p, w.in.len);
	version = rd_u16(&r);
	max_frame = rd_u32(&r);
	max_batch = rd_u32(&r);
	if (r.err != NULL || rd_left(&r) != 0)
		fatal("invalid HELLO");
	if (version != PROTOCOL_VERSION)
		fatal("HELLO version differs from the preamble");
	if (max_frame < MIN_FRAME || max_frame > HARD_MAX_FRAME || max_batch < 1 ||
	    max_batch > HARD_MAX_BATCH)
		fatal("HELLO limits out of range");
	w.max_frame = max_frame;
	w.max_batch = max_batch;
	sink_init(&w.sink, max_frame);
}

static void put_str(const char *s)
{
	size_t n = s == NULL ? 0 : strlen(s);

	if (s != NULL && !utf8_valid((const uint8_t *)s, n))
		fatal("shim bug: a handshake string is not UTF-8");
	wb_bytes(&w.out, s, n);
}

/* An id list from a mask of CF_BIT(id), ids 1 to max_id. */
static void put_id_list(uint32_t mask, unsigned max_id)
{
	uint32_t valid = ((1u << (max_id + 1)) - 1) & ~1u;
	unsigned count = 0;

	if ((mask & ~valid) != 0)
		fatal("shim bug: an unassigned id in a handshake mask");
	for (unsigned id = 1; id <= max_id; id++)
		count += (mask >> id) & 1u;
	wb_u16(&w.out, (uint16_t)count);
	for (unsigned id = 1; id <= max_id; id++) {
		if ((mask >> id) & 1u)
			wb_u8(&w.out, (uint8_t)id);
	}
}

static void put_sig_algs(const cf_handshake *h)
{
	unsigned prev = 0;

	if (h->sig_alg_count > UINT16_MAX || (h->sig_alg_count > 0 && h->sig_algs == NULL))
		fatal("shim bug: bad sig_alg table");
	wb_u16(&w.out, (uint16_t)h->sig_alg_count);
	for (size_t i = 0; i < h->sig_alg_count; i++) {
		const cf_sig_alg_entry *e = &h->sig_algs[i];
		unsigned key = (unsigned)e->op << 8 | e->sig_alg;

		if (e->op < CF_OP_PARSE || e->op > CF_OP_PATH || e->sig_alg < CF_SIG_RSA_PKCS1_SHA1 ||
		    e->sig_alg > CF_SIG_DSA_SHA256 || key <= prev)
			fatal("shim bug: sig_alg entries are unassigned or not strictly ascending");
		prev = key;
		wb_u8(&w.out, e->op);
		wb_u8(&w.out, e->sig_alg);
		wb_bool(&w.out, e->has_sizes != 0);
		if (e->has_sizes) {
			wb_u32(&w.out, e->min_bits);
			wb_u32(&w.out, e->max_bits);
		}
	}
}

static void send_handshake(void)
{
	const cf_handshake *h = w.adapter->handshake;

	start_out_frame();
	wb_u32(&w.out, h->contract_version);
	put_str(h->name);
	put_str(h->version);
	put_str(h->build);
	put_id_list(h->ops, CF_OP_PATH);
	put_sig_algs(h);
	put_id_list(h->fields, CF_FIELD_SUBJECT_ALT_NAME);
	put_id_list(h->features, CF_FEATURE_AKID_ISSUER_MATCHING);
	send_out_frame(CF_MSG_HANDSHAKE);
}

typedef struct request {
	uint8_t op;
	const uint8_t *a;
	size_t a_len;
	const uint8_t *b; /* the issuer SPKI of a Verify */
	size_t b_len;
	/* A path: the arrays are in w.pm when the request is read to be run. */
	uint32_t leaf;
	size_t cert_count;
	size_t intermediate_count;
	size_t anchor_count;
	cf_path_context ctx;
} request;

/* Reads a list of indices into a pool of n certificates; stores them in *out
 * (allocated) only if run. */
static void read_indices(cf_reader *r, uint32_t n, bool run, uint32_t **out, size_t *count)
{
	uint32_t c = rd_u32(r);

	if (r->err != NULL)
		return;
	if (c > rd_left(r) / MIN_BYTES) {
		r->err = "an index count exceeds the payload";
		return;
	}
	*count = c;
	if (run && c > 0) {
		*out = malloc((size_t)c * sizeof(**out));
		if (*out == NULL)
			fatal("out of memory");
	}
	for (uint32_t i = 0; i < c; i++) {
		uint32_t index = rd_u32(r);

		if (r->err != NULL)
			return;
		if (index >= n) {
			r->err = "a path index outside the pool";
			return;
		}
		if (run)
			(*out)[i] = index;
	}
}

/* The policy inputs: three bools, a count and that many OIDs, consumed
 * exactly. */
static void read_policy(cf_reader *v, request *q, bool run)
{
	cf_path_context *c = &q->ctx;
	uint32_t count;

	c->has_policy = 1;
	c->policy_explicit = rd_bool(v);
	c->policy_inhibit_any = rd_bool(v);
	c->policy_inhibit_map = rd_bool(v);
	count = rd_u32(v);
	if (v->err != NULL)
		return;
	if (count > rd_left(v) / MIN_BYTES) {
		v->err = "a policy count exceeds the payload";
		return;
	}
	c->policy_initial_count = count;
	if (run && count > 0) {
		w.pm.policy = malloc((size_t)count * sizeof(*w.pm.policy));
		if (w.pm.policy == NULL)
			fatal("out of memory");
		c->policy_initial = w.pm.policy;
	}
	for (uint32_t i = 0; i < count; i++) {
		size_t len;
		const uint8_t *p = rd_bytes(v, &len);

		if (v->err != NULL)
			return;
		if (run) {
			w.pm.policy[i].p = p;
			w.pm.policy[i].len = len;
		}
	}
}

/* A DNS or email name is ASCII, an IP address 4 or 16 octets (spec 5.7). */
static void check_peer_name(cf_reader *v, const cf_path_context *c)
{
	if (c->peer_kind == CF_PEER_IP) {
		if (c->peer_name_len != 4 && c->peer_name_len != 16)
			v->err = "an IP peer name that is not 4 or 16 octets";
		return;
	}
	for (size_t i = 0; i < c->peer_name_len; i++) {
		if (c->peer_name[i] > 0x7f) {
			v->err = "a peer name that is not ASCII";
			return;
		}
	}
}

/* One optional item of the context, whose value is v. */
static void read_context_item(unsigned id, cf_reader *v, request *q, bool run)
{
	cf_path_context *c = &q->ctx;
	uint8_t kind;

	switch (id) {
	case CF_ITEM_PURPOSE:
		kind = rd_u8(v);
		if (v->err == NULL && (kind < CF_PURPOSE_SERVER_AUTH || kind > CF_PURPOSE_OID))
			v->err = "an unassigned purpose";
		c->purpose_kind = (cf_purpose_kind)kind;
		if (v->err == NULL && kind == CF_PURPOSE_OID) {
			c->purpose_oid_len = rd_left(v);
			c->purpose_oid = rd_take(v, c->purpose_oid_len);
		}
		break;
	case CF_ITEM_PEER_NAME:
		kind = rd_u8(v);
		if (v->err == NULL && (kind < CF_PEER_DNS || kind > CF_PEER_EMAIL))
			v->err = "an unassigned peer name kind";
		c->peer_kind = (cf_peer_kind)kind;
		c->peer_name_len = rd_left(v);
		c->peer_name = rd_take(v, c->peer_name_len);
		if (v->err == NULL)
			check_peer_name(v, c);
		break;
	case CF_ITEM_MAX_DEPTH:
		c->has_max_depth = 1;
		c->max_depth = rd_u8(v);
		break;
	default: /* CF_ITEM_POLICY: read_context checked the range */
		read_policy(v, q, run);
		break;
	}
	if (v->err == NULL && rd_left(v) != 0)
		v->err = "octets after a context item";
}

/* The time and the optional items of a context. */
static void read_context(cf_reader *r, request *q, bool run)
{
	cf_reader items;
	size_t len;
	const uint8_t *p;
	unsigned prev = 0;

	q->ctx.time = rd_i64(r);
	p = rd_bytes(r, &len);
	if (r->err != NULL)
		return;
	rd_init(&items, p, len);
	while (rd_left(&items) > 0) {
		cf_reader v;
		unsigned id = rd_u8(&items);
		size_t vlen;
		const uint8_t *vp = rd_bytes(&items, &vlen);

		if (items.err != NULL) {
			r->err = items.err;
			return;
		}
		if (id < CF_ITEM_PURPOSE || id > CF_ITEM_POLICY) {
			r->err = "an unassigned context item";
			return;
		}
		if (id <= prev) {
			r->err = "context items are not strictly ascending";
			return;
		}
		prev = id;
		rd_init(&v, vp, vlen);
		read_context_item(id, &v, q, run);
		if (v.err != NULL) {
			r->err = v.err;
			return;
		}
	}
}

static void read_path(cf_reader *r, request *q, bool run)
{
	uint32_t n = rd_u32(r);

	if (r->err != NULL)
		return;
	if (n > rd_left(r) / MIN_BYTES) {
		r->err = "a certificate count exceeds the payload";
		return;
	}
	q->cert_count = n;
	if (run && n > 0) {
		w.pm.certs = malloc((size_t)n * sizeof(*w.pm.certs));
		if (w.pm.certs == NULL)
			fatal("out of memory");
	}
	for (uint32_t i = 0; i < n; i++) {
		size_t len;
		const uint8_t *p = rd_bytes(r, &len);

		if (r->err != NULL)
			return;
		if (run) {
			w.pm.certs[i].p = p;
			w.pm.certs[i].len = len;
		}
	}
	q->leaf = rd_u32(r);
	if (r->err == NULL && q->leaf >= n)
		r->err = "a path index outside the pool";
	read_indices(r, n, run, &w.pm.intermediates, &q->intermediate_count);
	read_indices(r, n, run, &w.pm.anchors, &q->anchor_count);
	read_context(r, q, run);
}

/* Reads one request. A path request's arrays are allocated only if run. */
static void read_request(cf_reader *r, request *q, bool run)
{
	memset(q, 0, sizeof(*q));
	q->op = rd_u8(r);
	if (r->err != NULL)
		return;
	if (q->op != CF_OP_PARSE && q->op != CF_OP_VERIFY && q->op != CF_OP_PATH) {
		r->err = "unassigned op in BATCH";
		return;
	}
	if (q->op == CF_OP_PATH) {
		read_path(r, q, run);
		return;
	}
	q->a = rd_bytes(r, &q->a_len);
	if (q->op == CF_OP_VERIFY)
		q->b = rd_bytes(r, &q->b_len);
}

static void answer(const request *q, uint32_t index)
{
	char msg[160];

	sink_begin(&w.sink, q->op, index);
	if ((w.adapter->handshake->ops & CF_BIT(q->op)) == 0)
		cf_unsupported(&w.sink, 0, NULL, 0);
	else if (q->op == CF_OP_PARSE)
		w.adapter->parse(&w.sink, q->a, q->a_len);
	else if (q->op == CF_OP_VERIFY)
		w.adapter->verify(&w.sink, q->a, q->a_len, q->b, q->b_len);
	else
		w.adapter->path(&w.sink, w.pm.certs, q->cert_count, q->leaf, w.pm.intermediates,
			        q->intermediate_count, w.pm.anchors, q->anchor_count, &q->ctx);
	if (w.sink.misuse == NULL && !w.sink.done)
		w.sink.misuse = "the shim returned without a verdict";
	if (w.sink.misuse != NULL) {
		snprintf(msg, sizeof(msg), "shim bug: %s", w.sink.misuse);
		fatal(msg);
	}
	stderr_marker();
	if (!write_all(w.sink.frame.p, w.sink.frame.len))
		exit(1);
}

static void on_batch(void)
{
	cf_reader r;
	request q;
	uint32_t count;

	/* The whole message is checked before any request runs. */
	rd_init(&r, w.in.p, w.in.len);
	count = rd_u32(&r);
	if (r.err != NULL)
		fatal("truncated BATCH");
	if (count > w.max_batch)
		fatal("BATCH exceeds max_batch");
	if (count > rd_left(&r) / MIN_REQUEST)
		fatal("BATCH count exceeds the payload");
	for (uint32_t i = 0; i < count; i++) {
		read_request(&r, &q, false);
		if (r.err != NULL)
			fatal(r.err);
	}
	if (rd_left(&r) != 0)
		fatal("octets after the last request of BATCH");

	rd_init(&r, w.in.p, w.in.len);
	(void)rd_u32(&r);
	for (uint32_t i = 0; i < count; i++) {
		read_request(&r, &q, true);
		if (r.err != NULL)
			fatal("internal error: a validated BATCH no longer decodes");
		answer(&q, i);
		free_path_mem();
	}
	start_out_frame();
	send_out_frame(CF_MSG_BATCH_END);
}

static void load_adapter(void)
{
	const certfuzz_adapter_v1 *t = certfuzz_adapter_v1_get();

	if (t == NULL || t->abi_version != CERTFUZZ_ADAPTER_ABI_VERSION ||
	    t->struct_size < CERTFUZZ_ADAPTER_V1_BASE_SIZE || t->handshake == NULL ||
	    t->parse == NULL || t->verify == NULL)
		fatal("shim bug: not a certfuzz adapter v1");
	w.adapter = t;
	w.has_path = t->struct_size >= sizeof(*t) && t->path != NULL;
	if ((t->handshake->ops & CF_BIT(CF_OP_PATH)) != 0 && !w.has_path)
		fatal("shim bug: the handshake declares Path but the table has no path function");
}

/*
 * The driver passes --no-core-dumps when a crash must not dump core (spec
 * section 9). RLIMIT_CORE, which the driver sets as well, does not stop a
 * core_pattern that pipes to a helper (systemd-coredump), and the crash is
 * seen only once the helper has read the dump; a process that is not
 * dumpable is not dumped. Every other argument is ignored: a shim never
 * sees argv (the ABI passes it none), so a shim is configured at build time
 * or through its environment.
 */
static void apply_arguments(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--no-core-dumps") != 0)
			continue;
#ifdef __linux__
		if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
			perror("certfuzz worker: prctl(PR_SET_DUMPABLE)");
			exit(1);
		}
#endif
	}
}

int main(int argc, char **argv)
{
	uint8_t type;
	bool first = true;
	int null_fd;

	apply_arguments(argc, argv);

	/*
	 * Whatever the shim or its library prints must not become a frame, and
	 * whatever it reads must not be the driver's frames: the stream moves to
	 * private descriptors that a process started by the shim does not
	 * inherit, and descriptors 0 and 1 become /dev/null and stderr.
	 */
	w.out_fd = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
	w.in_fd = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
	if (w.out_fd < 0 || w.in_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0)
		return 1;
	null_fd = open("/dev/null", O_RDONLY);
	if (null_fd < 0 || (null_fd != STDIN_FILENO && dup2(null_fd, STDIN_FILENO) < 0))
		return 1;
	if (null_fd != STDIN_FILENO)
		close(null_fd);
	atexit(cleanup);

	wb_put(&w.out, MAGIC, sizeof(MAGIC));
	wb_u16(&w.out, PROTOCOL_VERSION);
	if (w.out.failed || !write_all(w.out.p, w.out.len))
		return 1;

	load_adapter();
	read_preamble();
	while (read_frame(&type, first)) {
		switch (type) {
		case CF_MSG_HELLO:
			if (!first)
				fatal("unexpected HELLO");
			on_hello();
			send_handshake();
			break;
		case CF_MSG_BATCH:
			on_batch();
			break;
		case CF_MSG_BYE:
			if (w.in.len != 0)
				fatal("BYE with a payload");
			return 0;
		case CF_MSG_ERROR:
			if (!utf8_valid(w.in.p, w.in.len))
				fatal("the text of ERROR is not UTF-8");
			fputs("certfuzz-worker: the driver sent ERROR: ", stderr);
			if (w.in.len > 0)
				fwrite(w.in.p, 1, w.in.len, stderr);
			fputc('\n', stderr);
			return 1;
		default:
			fatal("unexpected message for the state of the session");
		}
		first = false;
	}
	return 0;
}
