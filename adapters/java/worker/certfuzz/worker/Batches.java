// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import certfuzz.worker.Ids.PeerKind;
import certfuzz.worker.Ids.PurposeKind;
import certfuzz.worker.Request.PathContext;
import certfuzz.worker.Wire.DecodeException;
import certfuzz.worker.Wire.Reader;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;

/**
 * The decoding of the requests of a BATCH (spec 5.3 and 5.7). Every count is checked against the octets that remain
 * before anything is sized by it. Each request is read twice: once to check it, without building anything, and once
 * to build it when it is about to run, so that nothing of a batch runs before the whole of it is known to be valid.
 */
final class Batches {
    private Batches() {}

    /** An op and one empty byte string. */
    private static final int MIN_REQUEST = 5;
    /** An empty byte string, and a u32. */
    private static final int MIN_BYTES = 4;

    /** Checks the count of a batch and returns it; the reader is then at the first request. */
    static int count(Reader r, int maxBatch) throws DecodeException {
        long count;
        try {
            count = r.u32();
        } catch (DecodeException e) {
            throw new DecodeException("truncated BATCH");
        }
        if (count > maxBatch) {
            throw new DecodeException("BATCH exceeds max_batch");
        }
        if (count > r.left() / MIN_REQUEST) {
            throw new DecodeException("BATCH count exceeds the payload");
        }
        return (int) count;
    }

    /** Reads one request; builds it only if {@code build}, else returns null. */
    static Request read(Reader r, boolean build) throws DecodeException {
        int op = r.u8();
        if (op == Ids.Op.PARSE.id) {
            Reader der = r.bytes();
            return build ? new Request.Parse(der.rest()) : null;
        }
        if (op == Ids.Op.VERIFY.id) {
            Reader cert = r.bytes();
            Reader spki = r.bytes();
            return build ? new Request.Verify(cert.rest(), spki.rest()) : null;
        }
        if (op == Ids.Op.PATH.id) {
            return path(r, build);
        }
        throw new DecodeException("unassigned op in BATCH");
    }

    private static Request path(Reader r, boolean build) throws DecodeException {
        long n = r.u32();
        if (n > r.left() / MIN_BYTES) {
            throw new DecodeException("a certificate count exceeds the payload");
        }
        List<byte[]> certs = build ? new ArrayList<>((int) n) : null;
        for (long i = 0; i < n; i++) {
            Reader cert = r.bytes();
            if (build) {
                certs.add(cert.rest());
            }
        }
        long leaf = r.u32();
        if (leaf >= n) {
            throw new DecodeException("a path index outside the pool");
        }
        int[] intermediates = indices(r, n, build);
        int[] anchors = indices(r, n, build);
        long time = r.i64();
        PathContext context = context(r.bytes(), time, build);
        return build ? new Request.Path(certs, (int) leaf, intermediates, anchors, context) : null;
    }

    private static int[] indices(Reader r, long n, boolean build) throws DecodeException {
        long count = r.u32();
        if (count > r.left() / MIN_BYTES) {
            throw new DecodeException("an index count exceeds the payload");
        }
        int[] out = build ? new int[(int) count] : null;
        for (int i = 0; i < count; i++) {
            long index = r.u32();
            if (index >= n) {
                throw new DecodeException("a path index outside the pool");
            }
            if (build) {
                out[i] = (int) index;
            }
        }
        return out;
    }

    /** The octets that remain in {@code v}, copied only if {@code build}. */
    private static byte[] rest(Reader v, boolean build) {
        if (build) {
            return v.rest();
        }
        v.skipRest();
        return null;
    }

    /** The optional items of a context, strictly ascending, each consumed exactly. */
    private static PathContext context(Reader items, long time, boolean build) throws DecodeException {
        Request.Purpose purpose = null;
        Request.PeerName peer = null;
        OptionalInt depth = OptionalInt.empty();
        Request.Policy policy = null;
        int prev = 0;
        while (items.left() > 0) {
            int id = items.u8();
            Reader v = items.bytes();
            if (id < Ids.ITEM_PURPOSE || id > Ids.ITEM_POLICY) {
                throw new DecodeException("an unassigned context item");
            }
            if (id <= prev) {
                throw new DecodeException("context items are not strictly ascending");
            }
            prev = id;
            switch (id) {
                case Ids.ITEM_PURPOSE -> purpose = purpose(v, build);
                case Ids.ITEM_PEER_NAME -> peer = peerName(v, build);
                case Ids.ITEM_MAX_DEPTH -> depth = OptionalInt.of(v.u8());
                default -> policy = policy(v, build);
            }
            if (v.left() != 0) {
                throw new DecodeException("octets after a context item");
            }
        }
        return build ? new PathContext(time, purpose, peer, depth, policy) : null;
    }

    private static Request.Purpose purpose(Reader v, boolean build) throws DecodeException {
        PurposeKind kind = Ids.byId(PurposeKind.values(), k -> k.id, v.u8());
        if (kind == null) {
            throw new DecodeException("an unassigned purpose");
        }
        return new Request.Purpose(kind, kind == PurposeKind.OID ? rest(v, build) : null);
    }

    private static Request.PeerName peerName(Reader v, boolean build) throws DecodeException {
        PeerKind kind = Ids.byId(PeerKind.values(), k -> k.id, v.u8());
        if (kind == null) {
            throw new DecodeException("an unassigned peer name kind");
        }
        if (kind == PeerKind.IP) {
            if (v.left() != 4 && v.left() != 16) {
                throw new DecodeException("an IP peer name that is not 4 or 16 octets");
            }
        } else if (!v.restIsAscii()) {
            throw new DecodeException("a peer name that is not ASCII");
        }
        return new Request.PeerName(kind, rest(v, build));
    }

    private static Request.Policy policy(Reader v, boolean build) throws DecodeException {
        boolean explicit = v.bool();
        boolean inhibitAny = v.bool();
        boolean inhibitMap = v.bool();
        long count = v.u32();
        if (count > v.left() / MIN_BYTES) {
            throw new DecodeException("a policy count exceeds the payload");
        }
        List<byte[]> initial = build ? new ArrayList<>((int) count) : null;
        for (long i = 0; i < count; i++) {
            byte[] oid = rest(v.bytes(), build);
            if (build) {
                initial.add(oid);
            }
        }
        return new Request.Policy(explicit, inhibitAny, inhibitMap, initial);
    }
}
