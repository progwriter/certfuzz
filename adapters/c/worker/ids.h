/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The wire ids of spec section 6 that the worker uses and shims never see:
 * message types (6.1), verdict kinds (6.7) and context items (6.11). The
 * ids a shim uses are in certfuzz_adapter.h. crates/certfuzz/tests/c_header.rs
 * checks both against the Rust tables, one member per line.
 */
#ifndef CERTFUZZ_IDS_H
#define CERTFUZZ_IDS_H

enum cf_msg_type {
	CF_MSG_HELLO = 1,
	CF_MSG_HANDSHAKE = 2,
	CF_MSG_BATCH = 3,
	CF_MSG_VERDICT = 4,
	CF_MSG_BATCH_END = 5,
	CF_MSG_ERROR = 6,
	CF_MSG_BYE = 7,
};

enum cf_verdict_kind {
	CF_KIND_PARSED = 1,
	CF_KIND_VERIFIED = 2,
	CF_KIND_REJECT = 3,
	CF_KIND_UNSUPPORTED = 4,
	CF_KIND_PATH_OK = 5,
};

/* Written to stderr before each frame (spec section 9): NUL "certfuzz" NUL. */
#define CF_STDERR_MARKER { 0, 'c', 'e', 'r', 't', 'f', 'u', 'z', 'z', 0 }

enum cf_context_item {
	CF_ITEM_PURPOSE = 1,
	CF_ITEM_PEER_NAME = 2,
	CF_ITEM_MAX_DEPTH = 3,
	CF_ITEM_POLICY = 4,
};

#endif
