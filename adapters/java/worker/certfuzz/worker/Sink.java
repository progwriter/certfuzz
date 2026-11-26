// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import certfuzz.worker.FieldView.BasicConstraints;
import certfuzz.worker.FieldView.Extension;
import certfuzz.worker.FieldView.GeneralName;
import certfuzz.worker.FieldView.Name;
import certfuzz.worker.FieldView.Time;
import certfuzz.worker.Ids.Op;
import java.util.List;
import java.util.Optional;

/**
 * The encoding of VERDICT frames and the checking of the adapter's verdicts. This class must not read or write any
 * stream.
 */
final class Sink {
    private Sink() {}

    private static final int MAX_GENERAL_NAME_TAG = 30;
    private static final int UNSUPPORTED_SIG_ALG = 1;
    private static final int UNSUPPORTED_KEY_BITS = 2;
    private static final int UNSUPPORTED_FEATURE = 4;
    private static final long U32_MAX = 0xffff_ffffL;

    /** A verdict the adapter should not have given; the text is ASCII. */
    static final class AdapterBug extends Exception {
        private static final long serialVersionUID = 1L;

        AdapterBug(String message) {
            super(message);
        }
    }

    /**
     * The VERDICT frame, header included, that answers the request at {@code index} of the batch, whose operation is
     * {@code op}.
     */
    static byte[] verdict(Op op, long index, Verdict verdict, int maxFrame) throws AdapterBug {
        if (verdict == null) {
            throw new AdapterBug("the adapter returned without a verdict");
        }
        Wire.Writer w = new Wire.Writer(Worker.HEADER_LEN + maxFrame);
        try {
            w.u32(0);
            w.u8(Ids.MSG_VERDICT);
            w.u32(index);
            switch (verdict) {
                case Verdict.Parsed p -> {
                    if (op != Op.PARSE) {
                        throw new AdapterBug("a field view for a request that is not a parse");
                    }
                    w.u8(Ids.KIND_PARSED);
                    view(w, p.view());
                }
                case Verdict.Verified v -> {
                    if (op != Op.VERIFY) {
                        throw new AdapterBug("a Verified verdict for a request that is not a verify");
                    }
                    w.u8(Ids.KIND_VERIFIED);
                }
                case Verdict.PathOk p -> {
                    if (op != Op.PATH) {
                        throw new AdapterBug("a PathOk verdict for a request that is not a path");
                    }
                    w.u8(Ids.KIND_PATH_OK);
                    int[] chain = p.chain();
                    w.bool(chain != null);
                    if (chain != null) {
                        w.u32(chain.length);
                        for (int c : chain) {
                            w.u32(c & U32_MAX);
                        }
                    }
                }
                case Verdict.Reject r -> {
                    w.u8(Ids.KIND_REJECT);
                    w.u8(r.cls().id);
                    int at = w.length();
                    w.u32(0);
                    Wire.utf8Lossy(w, r.detail());
                    w.patchU32(at, w.length() - at - 4);
                }
                case Verdict.Unsupported u -> unsupported(w, op, u);
            }
        } catch (Wire.TooLarge e) {
            throw new AdapterBug("the verdict does not fit max_frame");
        } catch (NullPointerException e) {
            throw new AdapterBug("a verdict with a null where a value is required");
        }
        w.patchU32(0, w.length() - Worker.HEADER_LEN);
        return w.toArray();
    }

    private static void unsupported(Wire.Writer w, Op op, Verdict.Unsupported u) throws AdapterBug {
        Long bits = u.keyBits();
        if (bits != null && (bits < 0 || bits > U32_MAX)) {
            throw new AdapterBug("a key size outside the range of a u32");
        }
        int flags = (u.sigAlg() != null ? UNSUPPORTED_SIG_ALG : 0)
                | (bits != null ? UNSUPPORTED_KEY_BITS : 0)
                | (u.feature() != null ? UNSUPPORTED_FEATURE : 0);
        w.u8(Ids.KIND_UNSUPPORTED);
        w.u8(op.id);
        w.u8(flags);
        if (u.sigAlg() != null) {
            w.u8(u.sigAlg().id);
        }
        if (bits != null) {
            w.u32(bits);
        }
        if (u.feature() != null) {
            w.u8(u.feature().id);
        }
    }

    /** Opens the item of a field: its id and a length that {@link #close} fills in. */
    private static int open(Wire.Writer w, Ids.Field field) {
        w.u8(field.id);
        int at = w.length();
        w.u32(0);
        return at;
    }

    private static void close(Wire.Writer w, int at) {
        w.patchU32(at, w.length() - at - 4);
    }

    private static void name(Wire.Writer w, Ids.Field field, Name n) {
        int at = open(w, field);
        w.u8(n.provenance().id);
        w.put(n.der());
        close(w, at);
    }

    private static void time(Wire.Writer w, Time t) {
        w.bool(t.tlv() != null);
        w.i64(t.unix());
        if (t.tlv() != null) {
            w.bytes(t.tlv());
        }
    }

    /** The items of the view, in ascending field id order. */
    private static void view(Wire.Writer w, FieldView v) throws AdapterBug {
        if (v.serial != null) {
            int at = open(w, Ids.Field.SERIAL);
            w.put(v.serial);
            close(w, at);
        }
        if (v.issuer != null) {
            name(w, Ids.Field.ISSUER, v.issuer);
        }
        if (v.subject != null) {
            name(w, Ids.Field.SUBJECT, v.subject);
        }
        if (v.validity != null) {
            int at = open(w, Ids.Field.VALIDITY);
            time(w, v.validity.notBefore());
            time(w, v.validity.notAfter());
            close(w, at);
        }
        if (v.spki != null) {
            int at = open(w, Ids.Field.SPKI);
            w.put(v.spki);
            close(w, at);
        }
        if (v.extensions != null) {
            int at = open(w, Ids.Field.EXTENSIONS);
            w.u32(v.extensions.size());
            for (Extension e : v.extensions) {
                w.bytes(e.oid());
                w.bool(e.critical());
                w.bytes(e.value());
            }
            close(w, at);
        }
        if (v.basicConstraints != null) {
            int at = open(w, Ids.Field.BASIC_CONSTRAINTS);
            Optional<BasicConstraints> bc = v.basicConstraints;
            w.bool(bc.isPresent());
            if (bc.isPresent()) {
                w.bool(bc.get().ca());
                byte[] pathLen = bc.get().pathLen();
                w.bool(pathLen != null);
                if (pathLen != null) {
                    w.bytes(pathLen);
                }
            }
            close(w, at);
        }
        if (v.keyUsage != null) {
            int at = open(w, Ids.Field.KEY_USAGE);
            w.bool(v.keyUsage.isPresent());
            if (v.keyUsage.isPresent()) {
                w.put(v.keyUsage.get());
            }
            close(w, at);
        }
        if (v.extKeyUsage != null) {
            int at = open(w, Ids.Field.EXT_KEY_USAGE);
            w.bool(v.extKeyUsage.isPresent());
            if (v.extKeyUsage.isPresent()) {
                List<byte[]> oids = v.extKeyUsage.get();
                w.u32(oids.size());
                for (byte[] oid : oids) {
                    w.bytes(oid);
                }
            }
            close(w, at);
        }
        if (v.subjectAltName != null) {
            int at = open(w, Ids.Field.SUBJECT_ALT_NAME);
            w.bool(v.subjectAltName.isPresent());
            if (v.subjectAltName.isPresent()) {
                List<GeneralName> names = v.subjectAltName.get();
                w.u32(names.size());
                for (GeneralName g : names) {
                    if (g.tag() < 0 || g.tag() > MAX_GENERAL_NAME_TAG) {
                        throw new AdapterBug("a general name tag above 30");
                    }
                    w.u8(g.tag());
                    w.bytes(g.value());
                }
            }
            close(w, at);
        }
    }
}
