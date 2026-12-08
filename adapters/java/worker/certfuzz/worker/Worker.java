// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import certfuzz.worker.Handshake.SigAlgEntry;
import certfuzz.worker.Wire.DecodeException;
import certfuzz.worker.Wire.Reader;
import certfuzz.worker.Wire.Writer;
import com.sun.management.HotSpotDiagnosticMXBean;
import java.io.ByteArrayInputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The generic JVM worker: the framing loop of spec/adapter-protocol.md around an {@link Adapter}. It owns the
 * streams, the session order, the handshake frame and the policy for what an adapter throws; verdicts are encoded in
 * {@link Sink}, requests decoded in {@link Batches}, and the byte primitives are in {@link Wire}. It must not
 * contain anything specific to an X.509 library.
 *
 * <p>Every length and count read from the driver is checked against the limits and the octets that remain before it
 * is used, a BATCH is validated whole before its first request runs, and the payload buffer grows with the octets
 * that arrive, not with the length a header claims.
 */
public final class Worker {
    private Worker() {}

    static final int HEADER_LEN = 5;
    private static final int PREAMBLE_LEN = 6;
    private static final int HELLO_LEN = 10;
    private static final int MIN_FRAME = 1 << 16;
    private static final int HARD_MAX_FRAME = 1 << 26;
    private static final int HARD_MAX_BATCH = 1 << 20;
    private static final int DEFAULT_MAX_FRAME = 1 << 24;
    private static final int DEFAULT_MAX_BATCH = 4096;
    private static final int CHUNK = 1 << 16;
    private static final int MAX_CAUSES = 8;
    private static final byte[] MAGIC = {'C', 'F', 'Z', '1'};

    /** The argument the driver appends when a crash must not dump core (spec section 9). */
    public static final String NO_CORE_DUMPS = "--no-core-dumps";
    /** The exit status after ERROR, sent or received. */
    private static final int EXIT_ERROR = 1;
    /** The exit status after an {@link Error} of the adapter. */
    private static final int EXIT_CRASH = 70;

    private static FileOutputStream out;
    private static InputStream in;
    private static FileOutputStream rawErr;
    private static int maxFrame = DEFAULT_MAX_FRAME;
    private static int maxBatch = DEFAULT_MAX_BATCH;
    private static byte[] payload = new byte[0];
    private static int payloadLen;
    private static Adapter adapter;
    private static Handshake handshake;

    /**
     * Runs the session on standard input and output and exits; never returns.
     *
     * <p>The preamble is written before the adapter is created, so that a slow start (provider loading, warm-up)
     * happens while the driver's preamble and HELLO are on their way.
     *
     * @param args the command line; {@value #NO_CORE_DUMPS} is honoured wherever it is, everything else is ignored
     * @param start creates the adapter
     */
    public static void run(String[] args, Supplier<Adapter> start) {
        // Whatever the adapter or its library prints must not become a frame, and whatever it reads must not be the
        // driver's frames. Code that writes to descriptor 1 itself (the JVM's fatal-error report) still can.
        out = new FileOutputStream(FileDescriptor.out);
        in = new FileInputStream(FileDescriptor.in);
        rawErr = new FileOutputStream(FileDescriptor.err);
        System.setOut(System.err);
        System.setIn(new ByteArrayInputStream(new byte[0]));

        Writer pre = new Writer(PREAMBLE_LEN);
        pre.put(MAGIC);
        pre.u16(Ids.PROTOCOL_VERSION);
        if (!write(pre.toArray())) {
            System.exit(EXIT_ERROR);
        }
        if (Arrays.asList(args).contains(NO_CORE_DUMPS)) {
            checkNoCoreDumps();
        }
        try {
            adapter = start.get();
            handshake = adapter.handshake();
        } catch (Throwable t) {
            t.printStackTrace();
            fatal("the adapter did not start: " + describe(t));
        }
        readPreamble();
        boolean first = true;
        while (true) {
            int type = readFrame(first);
            if (type < 0) {
                System.exit(0);
            }
            switch (type) {
                case Ids.MSG_HELLO -> {
                    if (!first) {
                        fatal("unexpected HELLO");
                    }
                    onHello();
                    sendHandshake();
                }
                case Ids.MSG_BATCH -> onBatch();
                case Ids.MSG_BYE -> {
                    if (payloadLen != 0) {
                        fatal("BYE with a payload");
                    }
                    System.exit(0);
                }
                case Ids.MSG_ERROR -> {
                    if (!Wire.utf8Valid(payload, 0, payloadLen)) {
                        fatal("the text of ERROR is not UTF-8");
                    }
                    System.err.println("certfuzz-worker: the driver sent ERROR: "
                            + new String(payload, 0, payloadLen, java.nio.charset.StandardCharsets.UTF_8));
                    System.exit(EXIT_ERROR);
                }
                default -> fatal("unexpected message for the state of the session");
            }
            first = false;
        }
    }

    /**
     * A JVM cannot make itself not dumpable (that needs prctl), so with {@value #NO_CORE_DUMPS} it refuses to run
     * unless the JVM was started not to dump core on a fatal error (spec section 9).
     */
    private static void checkNoCoreDumps() {
        String value;
        try {
            HotSpotDiagnosticMXBean bean = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
            value = bean.getVMOption("CreateCoredumpOnCrash").getValue();
        } catch (RuntimeException e) {
            value = "unknown (" + describe(e) + ")";
        }
        if (!"false".equals(value)) {
            fatal(NO_CORE_DUMPS + " needs a JVM started with -XX:-CreateCoredumpOnCrash, but CreateCoredumpOnCrash is "
                    + value);
        }
    }

    /** Writes everything; false on an error (the driver is gone). */
    private static boolean write(byte[] frame) {
        try {
            out.write(frame);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Writes the stderr marker of the next frame (spec section 9), after whatever the adapter printed, so the driver
     * can tell which request wrote it. A failed write is not fatal: the driver then falls back to a guess.
     */
    private static void marker() {
        System.err.flush();
        try {
            rawErr.write(Ids.STDERR_MARKER);
        } catch (IOException e) {
            // The driver attributes stderr without the marker.
        }
    }

    /** Writes a frame: the marker, then the frame in one write; exits if the driver is gone. */
    private static void send(byte[] frame) {
        marker();
        if (!write(frame)) {
            System.exit(EXIT_ERROR);
        }
    }

    /** Sends ERROR, as the spec asks of a worker that meets an invalid frame or cannot go on, and stops. */
    private static void fatal(String message) {
        sendError(message);
        System.err.println("certfuzz-worker: " + message);
        System.exit(EXIT_ERROR);
    }

    private static void sendError(String message) {
        // The minimum max_frame holds this in any encoding.
        String text = message.length() > 4096 ? message.substring(0, 4096) : message;
        Writer w = new Writer(HEADER_LEN + MIN_FRAME);
        w.u32(0);
        w.u8(Ids.MSG_ERROR);
        Wire.utf8Lossy(w, text);
        w.patchU32(0, w.length() - HEADER_LEN);
        marker();
        write(w.toArray());
    }

    /**
     * The class and message of a throwable and of its causes, for a Reject detail or an ERROR.
     *
     * @param t the throwable
     * @return {@code class: message; caused by class: message ...}, at most eight deep
     */
    public static String describe(Throwable t) {
        StringBuilder s = new StringBuilder();
        Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        int depth = 0;
        for (Throwable c = t; c != null && depth < MAX_CAUSES && seen.add(c); c = c.getCause(), depth++) {
            if (depth > 0) {
                s.append("; caused by ");
            }
            s.append(c.getClass().getName());
            String m = c.getMessage();
            if (m != null) {
                s.append(": ").append(m);
            }
        }
        return s.toString();
    }

    /** Reads up to {@code n} octets; fewer only at the end of the input or on an error. */
    private static int readFull(byte[] b, int off, int n) {
        int got = 0;
        while (got < n) {
            int k;
            try {
                k = in.read(b, off + got, n - got);
            } catch (IOException e) {
                break;
            }
            if (k <= 0) {
                break;
            }
            got += k;
        }
        return got;
    }

    private static void readPreamble() {
        byte[] p = new byte[PREAMBLE_LEN];
        if (readFull(p, 0, PREAMBLE_LEN) != PREAMBLE_LEN) {
            fatal("end of input inside the preamble");
        }
        if (!Arrays.equals(p, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
            fatal("bad magic in the preamble");
        }
        int version = (p[4] & 0xff) | (p[5] & 0xff) << 8;
        // The worker implements version 3 only: it answers with it, and stops if the driver's newest is older.
        if (version < Ids.PROTOCOL_VERSION) {
            fatal("the driver speaks no protocol version this worker implements");
        }
    }

    /** Reads the next frame into the payload buffer and returns its type, or -1 at the end of the input. */
    private static int readFrame(boolean first) {
        byte[] h = new byte[HEADER_LEN];
        if (readFull(h, 0, 1) == 0) {
            return -1;
        }
        if (readFull(h, 1, HEADER_LEN - 1) != HEADER_LEN - 1) {
            fatal("end of input inside a frame header");
        }
        long len = (h[0] & 0xffL) | (h[1] & 0xffL) << 8 | (h[2] & 0xffL) << 16 | (h[3] & 0xffL) << 24;
        int type = h[4] & 0xff;
        if (type < Ids.MSG_HELLO || type > Ids.MSG_BYE) {
            fatal("unknown message type");
        }
        if (len > maxFrame) {
            fatal("frame exceeds max_frame");
        }
        if (first && (type != Ids.MSG_HELLO || len != HELLO_LEN)) {
            fatal("the first frame is not a valid HELLO");
        }
        int have = 0;
        while (have < len) {
            int want = (int) Math.min(len - have, Math.max(have, CHUNK));
            if (have + want > payload.length) {
                payload = Arrays.copyOf(payload, have + want);
            }
            int got = readFull(payload, have, want);
            have += got;
            if (got < want) {
                fatal("end of input inside a frame");
            }
        }
        payloadLen = have;
        return type;
    }

    private static void onHello() {
        Reader r = new Reader(payload, 0, payloadLen);
        int version = 0;
        long mf = 0;
        long mb = 0;
        try {
            version = r.u16();
            mf = r.u32();
            mb = r.u32();
        } catch (DecodeException e) {
            fatal("invalid HELLO");
        }
        if (r.left() != 0) {
            fatal("invalid HELLO");
        }
        if (version != Ids.PROTOCOL_VERSION) {
            fatal("HELLO version differs from the preamble");
        }
        if (mf < MIN_FRAME || mf > HARD_MAX_FRAME || mb < 1 || mb > HARD_MAX_BATCH) {
            fatal("HELLO limits out of range");
        }
        maxFrame = (int) mf;
        maxBatch = (int) mb;
    }

    private static void putString(Writer w, String s) {
        if (s == null || !Wire.isText(s)) {
            fatal("adapter bug: a handshake string is null or not UTF-8");
        }
        int at = w.length();
        w.u32(0);
        Wire.utf8Lossy(w, s);
        w.patchU32(at, w.length() - at - 4);
    }

    /** An id list of the members of {@code set}, ascending: the constants are declared in id order. */
    private static <E extends Enum<E>> void putIds(
            Writer w, E[] values, Set<E> set, java.util.function.ToIntFunction<E> idOf) {
        if (set == null || set.contains(null)) {
            fatal("adapter bug: a handshake set is null or holds null");
        }
        w.u16(set.size());
        for (E e : values) {
            if (set.contains(e)) {
                w.u8(idOf.applyAsInt(e));
            }
        }
    }

    private static boolean isU32(Long v) {
        return v >= 0 && v <= 0xffff_ffffL;
    }

    private static void putSigAlgs(Writer w, java.util.List<SigAlgEntry> entries) {
        if (entries == null || entries.size() > 0xffff) {
            fatal("adapter bug: a sig_alg table that is null or too long");
        }
        w.u16(entries.size());
        int prev = 0;
        for (SigAlgEntry e : entries) {
            if (e == null || e.op() == null || e.sigAlg() == null) {
                fatal("adapter bug: a sig_alg entry that is null or holds null");
            }
            int key = e.op().id << 8 | e.sigAlg().id;
            if (key <= prev) {
                fatal("adapter bug: sig_alg entries are not strictly ascending");
            }
            prev = key;
            boolean sizes = e.minBits() != null;
            if (sizes != (e.maxBits() != null) || sizes && !(isU32(e.minBits()) && isU32(e.maxBits()))) {
                fatal("adapter bug: a sig_alg entry with one size or a size outside a u32");
            }
            w.u8(e.op().id);
            w.u8(e.sigAlg().id);
            w.bool(sizes);
            if (sizes) {
                w.u32(e.minBits());
                w.u32(e.maxBits());
            }
        }
    }

    private static void sendHandshake() {
        Handshake h = handshake;
        Writer w = new Writer(HEADER_LEN + maxFrame);
        try {
            w.u32(0);
            w.u8(Ids.MSG_HANDSHAKE);
            w.u32(h.contractVersion() & 0xffff_ffffL);
            putString(w, h.name());
            putString(w, h.version());
            putString(w, h.build());
            putIds(w, Ids.Op.values(), h.ops(), e -> e.id);
            putSigAlgs(w, h.sigAlgs());
            putIds(w, Ids.Field.values(), h.fields(), e -> e.id);
            putIds(w, Ids.Feature.values(), h.features(), e -> e.id);
        } catch (Wire.TooLarge e) {
            fatal("a frame does not fit max_frame");
        }
        w.patchU32(0, w.length() - HEADER_LEN);
        send(w.toArray());
    }

    private static void onBatch() {
        // The whole message is checked before any request runs.
        Reader r = new Reader(payload, 0, payloadLen);
        int count = 0;
        try {
            count = Batches.count(r, maxBatch);
            for (int i = 0; i < count; i++) {
                Batches.read(r, false);
            }
        } catch (DecodeException e) {
            fatal(e.getMessage());
        }
        if (r.left() != 0) {
            fatal("octets after the last request of BATCH");
        }
        r = new Reader(payload, 0, payloadLen);
        try {
            r.u32();
            for (int i = 0; i < count; i++) {
                answer(Batches.read(r, true), i);
            }
        } catch (DecodeException e) {
            fatal("internal error: a validated BATCH no longer decodes");
        }
        Writer end = new Writer(HEADER_LEN);
        end.u32(0);
        end.u8(Ids.MSG_BATCH_END);
        send(end.toArray());
    }

    private static void answer(Request request, int index) {
        Verdict verdict;
        if (!handshake.ops().contains(request.op())) {
            verdict = new Verdict.Unsupported(null, null, null);
        } else {
            try {
                verdict = adapter.run(request);
            } catch (Error e) {
                crash(e);
                return;
            } catch (Throwable t) {
                verdict = new Verdict.Reject(Ids.RejectClass.OTHER, describe(t));
            }
        }
        byte[] frame = null;
        try {
            frame = Sink.verdict(request.op(), index, verdict, maxFrame);
        } catch (Sink.AdapterBug e) {
            fatal("adapter bug: " + e.getMessage());
        } catch (RuntimeException e) {
            // A verdict the adapter built so that reading it throws (a list or view of its own): not a frame the
            // worker can send, so ERROR as for any other broken verdict, not an uncaught exit.
            fatal("adapter bug: the verdict cannot be encoded: " + describe(e));
        }
        send(frame);
    }

    /** An {@link Error} of the adapter (a stack overflow, a linkage error, an assertion): a crash, not a verdict. */
    private static void crash(Error e) {
        e.printStackTrace();
        sendError("the adapter threw " + describe(e));
        System.exit(EXIT_CRASH);
    }
}
