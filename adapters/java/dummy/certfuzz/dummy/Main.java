// SPDX-License-Identifier: Apache-2.0
package certfuzz.dummy;

import certfuzz.worker.Adapter;
import certfuzz.worker.FieldView;
import certfuzz.worker.FieldView.BasicConstraints;
import certfuzz.worker.FieldView.Extension;
import certfuzz.worker.FieldView.GeneralName;
import certfuzz.worker.FieldView.Name;
import certfuzz.worker.FieldView.Time;
import certfuzz.worker.FieldView.Validity;
import certfuzz.worker.Handshake;
import certfuzz.worker.Handshake.SigAlgEntry;
import certfuzz.worker.Ids;
import certfuzz.worker.Ids.Feature;
import certfuzz.worker.Ids.Field;
import certfuzz.worker.Ids.Op;
import certfuzz.worker.Ids.Provenance;
import certfuzz.worker.Ids.RejectClass;
import certfuzz.worker.Ids.SigAlg;
import certfuzz.worker.Request;
import certfuzz.worker.Verdict;
import com.sun.management.HotSpotDiagnosticMXBean;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/**
 * An adapter that wraps no library, to test the worker; it answers as {@code adapters/c/dummy/shim.c} does, so that
 * the tests of the C worker apply and the two workers can be compared octet for octet. What it does depends on the
 * bytes of the request:
 *
 * <ul>
 *   <li>{@code reject}, {@code reject-surrogate}: a Reject (the second with a detail holding unpaired surrogates)
 *   <li>{@code unsupported}: Unsupported
 *   <li>{@code throw}: an exception with a cause, which the worker turns into a Reject
 *   <li>{@code error}, {@code recurse}: an {@link InternalError} with "boom" on standard error, or a stack overflow:
 *       crashes
 *   <li>{@code segv}: a fatal error of the JVM (a write to address 0)
 *   <li>{@code alloc}: allocate until the heap is exhausted; {@code alloc-message}: print what the JVM prints then,
 *       and accept
 *   <li>{@code exit}: leave at once with status 0; {@code hang}: never answer
 *   <li>{@code no-verdict}, {@code wrong-kind}, {@code bad-tag}, {@code overflow}: break the rules of a verdict (no
 *       verdict, a Verified for a parse, a general name tag above 30, a view larger than any frame); the worker
 *       sends ERROR
 *   <li>{@code sink-throws}: a view whose list of extensions throws an {@link IllegalStateException} when it is
 *       read; the worker sends ERROR
 *   <li>{@code stdout-noise}: print to standard output, then accept
 *   <li>{@code missing-serial}: accept without the Serial the handshake declares
 *   <li>{@code core-dumps}: a Reject whose detail is "CreateCoredumpOnCrash=" and the JVM's value
 *   <li>anything else: accept; a parse reports the view of {@link #view}, which the tests recompute
 * </ul>
 *
 * <p>A verify behaves the same way on the bytes of the certificate. A path behaves the same way on the bytes of the
 * leaf, with these as well: {@code describe} (a Reject whose detail is the text {@link #describe} makes of the
 * request), {@code no-chain}, {@code bad-chain} (PathOk without a chain, or with one that leaves the pool); anything
 * else is PathOk with the chain [leaf, anchors[0]], or [leaf] if the leaf is an anchor or there is none.
 *
 * <p>The argument {@code --handshake=unsorted} or {@code --handshake=surrogate} makes the declaration one the worker
 * must refuse.
 */
public final class Main implements Adapter {
    /** The longest describe text, as the C shim's buffer allows. */
    private static final int DESCRIBE_MAX = (1 << 20) - 1;

    private final String handshakeMode;

    private Main(String handshakeMode) {
        this.handshakeMode = handshakeMode;
    }

    /**
     * Runs the worker with this adapter.
     *
     * @param args the command line
     */
    public static void main(String[] args) {
        String mode = "";
        for (String a : args) {
            if (a.startsWith("--handshake=")) {
                mode = a.substring("--handshake=".length());
            }
        }
        String chosen = mode;
        certfuzz.worker.Worker.run(args, () -> new Main(chosen));
    }

    @Override
    public Handshake handshake() {
        List<SigAlgEntry> sigAlgs = new ArrayList<>(List.of(
                new SigAlgEntry(Op.VERIFY, SigAlg.RSA_PKCS1_SHA256, 2048L, 4096L),
                new SigAlgEntry(Op.VERIFY, SigAlg.ED25519, null, null),
                new SigAlgEntry(Op.PATH, SigAlg.RSA_PKCS1_SHA256, 1024L, 3072L),
                new SigAlgEntry(Op.PATH, SigAlg.ED25519, null, null)));
        if (handshakeMode.equals("unsorted")) {
            sigAlgs.add(sigAlgs.remove(0));
        }
        String build = handshakeMode.equals("surrogate") ? "certfuzz \ud800" : "certfuzz Java worker test adapter";
        return new Handshake(
                Ids.CONTRACT_VERSION,
                "dummy",
                "0",
                build,
                EnumSet.allOf(Op.class),
                sigAlgs,
                EnumSet.allOf(Field.class),
                EnumSet.of(
                        Feature.REJECTS_TRAILING_DATA,
                        Feature.PEER_NAME_DNS,
                        Feature.PEER_NAME_IP,
                        Feature.PEER_NAME_EMAIL,
                        Feature.PURPOSE_CHECK,
                        Feature.PURPOSE_OID,
                        Feature.MAX_DEPTH,
                        Feature.POLICY_CHECK,
                        Feature.REPORTS_CHAIN));
    }

    @Override
    public Verdict run(Request request) {
        return switch (request) {
            case Request.Parse p -> parse(p.der());
            case Request.Verify v -> {
                Verdict bad = misbehave(v.cert(), RejectClass.SIGNATURE);
                yield bad == NO_VERDICT ? null : bad != null ? bad : new Verdict.Verified();
            }
            case Request.Path p -> path(p);
        };
    }

    private static boolean is(byte[] d, String word) {
        return Arrays.equals(d, word.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] slice(byte[] d, int from, int to) {
        return Arrays.copyOfRange(d, from, to);
    }

    /** The view of the bytes {@code d}, as {@code report_view} of the C shim computes it. */
    static FieldView view(byte[] d, boolean skipSerial) {
        int n = d.length;
        FieldView v = new FieldView();
        if (!skipSerial) {
            v.serial = d;
        }
        v.issuer = new Name(Provenance.ORIGINAL, d);
        v.subject = new Name(Provenance.REENCODED, d);
        v.spki = d;
        v.validity = new Validity(new Time(n, slice(d, 0, Math.min(n, 3))), new Time(-n, null));
        List<Extension> extensions = new ArrayList<>();
        for (int i = 0; i < Math.min(n, 3); i++) {
            extensions.add(new Extension(slice(d, 0, i), (i & 1) == 1, slice(d, i, n)));
        }
        v.extensions = extensions;
        v.basicConstraints = n > 0
                ? Optional.of(new BasicConstraints((d[0] & 1) != 0, (d[0] & 2) != 0 ? slice(d, 0, 1) : null))
                : Optional.empty();
        v.keyUsage = n > 1 ? Optional.of(d) : Optional.empty();
        if (n > 1) {
            List<byte[]> oids = new ArrayList<>();
            for (int i = 0; i < Math.min(n, 8); i++) {
                oids.add(slice(d, i, i + 1));
            }
            v.extKeyUsage = Optional.of(oids);
        } else {
            v.extKeyUsage = Optional.empty();
        }
        if (n > 0) {
            List<GeneralName> names = new ArrayList<>();
            for (int i = 0; i < Math.min(n, 4); i++) {
                names.add(new GeneralName((d[i] & 0xff) % 31, slice(d, i, n)));
            }
            v.subjectAltName = Optional.of(names);
        } else {
            v.subjectAltName = Optional.empty();
        }
        return v;
    }

    private static int depth(int n) {
        return n <= 0 ? 0 : 1 + depth(n + 1);
    }

    /**
     * Does what the bytes {@code d} ask when they name a way to fail; returns null for any other bytes, which the
     * caller answers. {@code cls} is the class of a reject.
     */
    private static Verdict misbehave(byte[] d, RejectClass cls) {
        if (is(d, "reject")) {
            return new Verdict.Reject(cls, "rejected");
        }
        if (is(d, "reject-surrogate")) {
            return new Verdict.Reject(RejectClass.OTHER, "a\ud800b\udc00c😀é");
        }
        if (is(d, "unsupported")) {
            return new Verdict.Unsupported(SigAlg.RSA_PKCS1_SHA256, 1024L, Feature.REJECTS_TRAILING_DATA);
        }
        if (is(d, "throw")) {
            throw new IllegalStateException("boom", new IllegalArgumentException("inner"));
        }
        if (is(d, "error")) {
            System.err.println("boom");
            throw new InternalError("boom");
        }
        if (is(d, "recurse")) {
            return new Verdict.Reject(cls, "depth " + depth(1));
        }
        if (is(d, "segv")) {
            System.err.println("boom");
            segv();
        }
        if (is(d, "alloc")) {
            List<long[]> hoard = new ArrayList<>();
            while (true) {
                hoard.add(new long[1 << 20]);
            }
        }
        if (is(d, "alloc-message")) {
            System.err.println("Terminating due to java.lang.OutOfMemoryError: Java heap space (not really)");
            return null;
        }
        if (is(d, "exit")) {
            Runtime.getRuntime().halt(0);
        }
        if (is(d, "hang")) {
            while (true) {
                try {
                    Thread.sleep(3_600_000);
                } catch (InterruptedException e) {
                    // Keep hanging.
                }
            }
        }
        if (is(d, "no-verdict")) {
            return NO_VERDICT;
        }
        if (is(d, "wrong-kind")) {
            return new Verdict.Verified();
        }
        if (is(d, "bad-tag")) {
            FieldView v = new FieldView();
            v.subjectAltName = Optional.of(List.of(new GeneralName(31, d)));
            return new Verdict.Parsed(v);
        }
        if (is(d, "sink-throws")) {
            FieldView v = new FieldView();
            v.extensions = new AbstractList<Extension>() {
                @Override
                public Extension get(int index) {
                    throw new IllegalStateException("a list that throws");
                }

                @Override
                public int size() {
                    return 1;
                }
            };
            return new Verdict.Parsed(v);
        }
        if (is(d, "overflow")) {
            // 128 references to one array of 1 MiB: more than any max_frame, at no cost.
            byte[] big = new byte[1 << 20];
            List<Extension> extensions = new ArrayList<>();
            for (int i = 0; i < 128; i++) {
                extensions.add(new Extension(d, false, big));
            }
            FieldView v = new FieldView();
            v.extensions = extensions;
            return new Verdict.Parsed(v);
        }
        if (is(d, "core-dumps")) {
            HotSpotDiagnosticMXBean bean = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
            return new Verdict.Reject(
                    RejectClass.OTHER, "CreateCoredumpOnCrash=" + bean.getVMOption("CreateCoredumpOnCrash").getValue());
        }
        return null;
    }

    /** The marker of {@code no-verdict}: run returns null for it. */
    private static final Verdict NO_VERDICT = new Verdict.Verified();

    /** A write to address 0 through sun.misc.Unsafe, found by reflection so that javac has nothing to warn of. */
    private static void segv() {
        try {
            Class<?> c = Class.forName("sun.misc.Unsafe");
            java.lang.reflect.Field f = c.getDeclaredField("theUnsafe");
            f.setAccessible(true);
            c.getMethod("putAddress", long.class, long.class).invoke(f.get(null), 0L, 0L);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("no sun.misc.Unsafe", e);
        }
    }

    private Verdict parse(byte[] der) {
        Verdict bad = misbehave(der, RejectClass.POLICY);
        if (bad == NO_VERDICT) {
            return null;
        }
        if (bad != null) {
            return bad;
        }
        if (is(der, "stdout-noise")) {
            System.out.println("noise on standard output");
        }
        return new Verdict.Parsed(view(der, is(der, "missing-serial")));
    }

    private static String hex(byte[] b, int n) {
        return HexFormat.of().formatHex(b, 0, Math.min(n, b.length));
    }

    private static String list(int[] l) {
        StringBuilder s = new StringBuilder("[");
        for (int i = 0; i < l.length; i++) {
            if (i > 0) {
                s.append(',');
            }
            s.append(Integer.toUnsignedString(l[i]));
        }
        return s.append(']').toString();
    }

    /** The text of a path request, as {@code describe_path} of the C shim makes it. */
    static String describe(Request.Path p) {
        StringBuilder s = new StringBuilder("certs=");
        for (int i = 0; i < p.certs().size(); i++) {
            byte[] c = p.certs().get(i);
            s.append(i == 0 ? "" : ",").append(c.length).append(':').append(hex(c, 4));
        }
        s.append(" leaf=").append(p.leaf()).append(" intermediates=").append(list(p.intermediates()));
        s.append(" anchors=").append(list(p.anchors()));
        Request.PathContext c = p.context();
        s.append(" time=").append(c.time()).append(" purpose=");
        if (c.purpose() == null) {
            s.append("none");
        } else if (c.purpose().kind() == Ids.PurposeKind.OID) {
            s.append("oid:").append(hex(c.purpose().oid(), Integer.MAX_VALUE));
        } else {
            s.append("kind").append(c.purpose().kind().id);
        }
        s.append(" peer=");
        if (c.peerName() == null) {
            s.append("none");
        } else {
            s.append("kind").append(c.peerName().kind().id).append(':');
            s.append(hex(c.peerName().name(), Integer.MAX_VALUE));
        }
        s.append(" depth=").append(c.maxDepth().isPresent() ? Integer.toString(c.maxDepth().getAsInt()) : "none");
        if (c.policy() == null) {
            s.append(" policy=none");
        } else {
            Request.Policy pol = c.policy();
            s.append(" policy=")
                    .append(pol.explicit() ? 1 : 0)
                    .append(pol.inhibitAny() ? 1 : 0)
                    .append(pol.inhibitMap() ? 1 : 0)
                    .append(':');
            for (int i = 0; i < pol.initial().size(); i++) {
                s.append(i == 0 ? "" : ",").append(hex(pol.initial().get(i), Integer.MAX_VALUE));
            }
        }
        return s.length() > DESCRIBE_MAX ? s.substring(0, DESCRIBE_MAX) : s.toString();
    }

    private static Verdict path(Request.Path p) {
        byte[] d = p.certs().get(p.leaf());
        if (is(d, "describe")) {
            return new Verdict.Reject(RejectClass.PATH, describe(p));
        }
        if (is(d, "no-chain")) {
            return new Verdict.PathOk(null);
        }
        if (is(d, "bad-chain")) {
            return new Verdict.PathOk(new int[] {p.leaf(), -1});
        }
        Verdict bad = misbehave(d, RejectClass.PATH);
        if (bad == NO_VERDICT) {
            return null;
        }
        if (bad != null) {
            return bad;
        }
        int[] anchors = p.anchors();
        boolean leafIsAnchor = Arrays.stream(anchors).anyMatch(a -> a == p.leaf());
        if (anchors.length == 0 || leafIsAnchor) {
            return new Verdict.PathOk(new int[] {p.leaf()});
        }
        return new Verdict.PathOk(new int[] {p.leaf(), anchors[0]});
    }
}
