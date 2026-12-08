// SPDX-License-Identifier: Apache-2.0
package certfuzz.bc;

import certfuzz.worker.Adapter;
import certfuzz.worker.FieldView;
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
import certfuzz.worker.Request;
import certfuzz.worker.Verdict;
import certfuzz.worker.Worker;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;

/**
 * The BouncyCastle adapter of both flavours: Parse and Verify through the JCA API that BC users and BC's own path
 * validator call, with the flavour's provider registered at position 1 and passed to every {@code getInstance}.
 *
 * <p>Parse is {@code CertificateFactory.generateCertificate}, then the accessors of the declared fields; bc-fips decodes
 * lazily, so an accessor can throw. Verify decodes the same way, builds the issuer key with the {@code KeyFactory} that
 * the SPKI's algorithm OID names, and calls {@code X509Certificate.verify}, which checks the signature over BC's DER
 * re-encoding of the TBS, not over the received octets.
 *
 * <p>Started with {@value #RECEIVED_TBS}, the adapter is the flavour's {@code +received-tbs} sibling: Verify only, over
 * the TBS octets as received, which it cuts out of the input with BC's own reader and verifies with bcpkix's
 * {@code JcaContentVerifierProviderBuilder}, so that a case it accepts and the plain flavour rejects isolates BC's
 * re-encoding of the TBS from its cryptography. Path is {@link BcPath}.
 *
 * <p>A checked exception is a Reject of the class of the step that threw it; an unchecked one is a Reject of class
 * Other naming the exception (and only such a Reject is of class Other, so a report can count them); an {@link Error}
 * is a crash unless the flavour names it a refusal. The adapter's own rejects start with {@code shim:}. Must not hold
 * anything a flavour's {@code Main} decides (the provider, the algorithm table, the mode).
 */
public final class Bc implements Adapter {
    /**
     * A self-signed P-256 certificate (openssl 3.5, valid 2026 to 2126), parsed and verified at start so that class
     * loading and the provider's self-tests are paid before the handshake, and by the build's probe.
     */
    private static final byte[] WARM_UP = Base64.getDecoder().decode(
            "MIIBejCCASCgAwIBAgIBATAKBggqhkjOPQQDAjAbMRkwFwYDVQQDDBBjZXJ0ZnV6eiB3YXJtLXVwMCAXDTI2MTEyNjAxNTc1NVoY"
                    + "DzIxMjYxMTAyMDE1NzU1WjAbMRkwFwYDVQQDDBBjZXJ0ZnV6eiB3YXJtLXVwMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/yql"
                    + "XMi1JWxnSeP3O+pLqatL3VfhLtzHtjHqad9QbwDNKI5b2Uy+6fdk2PG4waJkXmJZIvAZwdvrtdfHaM0G46NTMFEwHQYDVR0OBBYE"
                    + "FATCDZIL3Wm4PH9gb2UZXYTZVYhQMB8GA1UdIwQYMBaAFATCDZIL3Wm4PH9gb2UZXYTZVYhQMA8GA1UdEwEB/wQFMAMBAf8wCgYI"
                    + "KoZIzj0EAwIDSAAwRQIhAJr5eat4X7g+NrVA5QmvFnZDfU+ZFsT1JmfD/+kQCFXBAiADb28Lo3PzGDkNrysuK3YjARVInPYl/3dD"
                    + "EdIKfjgSxQ==");

    /** A time within the validity of {@link #WARM_UP}: 2027-01-01T00:00:00Z. */
    private static final long WARM_UP_TIME = 1_798_761_600L;

    /** The argument that makes {@link #main} print the probe instead of running the worker. */
    public static final String PROBE = "--probe";

    /** The argument that starts the {@code +received-tbs} sibling of the flavour. */
    public static final String RECEIVED_TBS = "--verify=received-tbs";

    /** The suffix of the sibling's target name. */
    private static final String SIBLING = "+received-tbs";

    final Flavour flavour;
    private final boolean receivedTbs;
    private final CertificateFactory factory;
    private final String version;
    private final String build;

    /**
     * Registers the flavour's provider and runs the self-test.
     *
     * @param flavour the flavour
     * @param receivedTbs whether this is the {@code +received-tbs} sibling
     * @throws GeneralSecurityException the provider has no X.509 certificate factory
     */
    public Bc(Flavour flavour, boolean receivedTbs) throws GeneralSecurityException {
        this.flavour = flavour;
        this.receivedTbs = receivedTbs;
        int at = Security.insertProviderAt(flavour.provider(), 1);
        if (at != 1) {
            throw new IllegalStateException("the provider " + flavour.provider().getName()
                    + " could not be registered at position 1 (" + at + ")");
        }
        factory = CertificateFactory.getInstance("X.509", flavour.provider());
        version = Jars.versionOf(flavour.provider().getClass());
        String jars = Jars.classPath().stream()
                .map(j -> j.file() + " " + j.version())
                .collect(Collectors.joining(", "));
        build = "JDK " + System.getProperty("java.vendor") + " " + System.getProperty("java.runtime.version")
                + "; provider " + flavour.provider().getName() + " " + flavour.provider().getVersionStr()
                + "; jars " + jars + "; " + flavour.mode()
                + (receivedTbs
                        ? "; verify over received TBS: JcaContentVerifierProviderBuilder over the TBS octets of the input"
                        : "; verify: X509Certificate.verify (over BC's DER re-encoding of the TBS)"
                                + "; path: CertPathBuilder PKIX, policy constraints always enforced");
        selfTest();
    }

    /**
     * Runs the worker with a {@link Bc} of the flavour, or with {@value #PROBE} prints the probe of the build and
     * exits: the provider, the jars of the class path and their manifest versions, the mode, and the self-test.
     *
     * @param args the command line
     * @param flavour creates the flavour; called after the worker's preamble, since a provider's start is slow
     */
    public static void main(String[] args, Supplier<Flavour> flavour) {
        if (Arrays.asList(args).contains(PROBE)) {
            System.out.print(probe(flavour.get()));
            System.exit(0);
        }
        boolean receivedTbs = Arrays.asList(args).contains(RECEIVED_TBS);
        Worker.run(args, () -> {
            try {
                return new Bc(flavour.get(), receivedTbs);
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    private static String probe(Flavour flavour) {
        StringBuilder s = new StringBuilder();
        Bc bc;
        try {
            bc = new Bc(flavour, false);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        s.append("provider ").append(flavour.provider().getName()).append(' ')
                .append(flavour.provider().getVersionStr()).append('\n');
        s.append("version ").append(bc.version).append('\n');
        for (Jars.Jar j : Jars.classPath()) {
            s.append("jar ").append(j.file()).append(' ').append(j.version()).append('\n');
        }
        s.append("mode ").append(flavour.mode()).append('\n');
        s.append("self-test ok\n");
        return s.toString();
    }

    private void selfTest() {
        Verdict parsed = run(new Request.Parse(WARM_UP));
        if (!(parsed instanceof Verdict.Parsed)) {
            throw new IllegalStateException("self-test: the parse of the built-in certificate gave " + parsed);
        }
        byte[] spki;
        try {
            spki = decode(WARM_UP).getPublicKey().getEncoded();
        } catch (Refused e) {
            throw new IllegalStateException("self-test: " + e.reject);
        }
        Verdict verified = run(new Request.Verify(WARM_UP, spki));
        if (!(verified instanceof Verdict.Verified)) {
            throw new IllegalStateException("self-test: the verify of the built-in certificate gave " + verified);
        }
        Verdict received = verifyReceived(new Request.Verify(WARM_UP, spki));
        if (!(received instanceof Verdict.Verified)) {
            throw new IllegalStateException(
                    "self-test: the verify over the received TBS of the built-in certificate gave " + received);
        }
        Request.Path path = new Request.Path(List.of(WARM_UP), 0, new int[0], new int[] {0},
                new Request.PathContext(WARM_UP_TIME, null, null, OptionalInt.empty(), null));
        Verdict built = runPath(path);
        if (!(built instanceof Verdict.PathOk)) {
            throw new IllegalStateException("self-test: the path of the built-in certificate gave " + built);
        }
    }

    private Verdict verifyReceived(Request.Verify v) {
        try {
            return ReceivedTbs.verify(this, v);
        } catch (Refused e) {
            return e.reject;
        }
    }

    private Verdict runPath(Request.Path p) {
        try {
            return BcPath.path(this, p);
        } catch (Refused e) {
            return e.reject;
        }
    }

    @Override
    public Handshake handshake() {
        // POLICY_EXTENSIONS: PKIXCertPathValidatorSpi takes certificatePolicies, policyMappings, policyConstraints and
        // inhibitAnyPolicy off the critical extensions it refuses, and Parse and Verify never read the flag.
        if (receivedTbs) {
            return new Handshake(
                    Ids.CONTRACT_VERSION,
                    flavour.name() + SIBLING,
                    version,
                    build,
                    EnumSet.of(Op.VERIFY),
                    flavour.sigAlgs(),
                    EnumSet.noneOf(Field.class),
                    EnumSet.of(Feature.REJECTS_TRAILING_DATA, Feature.POLICY_EXTENSIONS));
        }
        // BC's path validator checks each signature with X509Certificate.verify, as Verify does.
        List<SigAlgEntry> sigAlgs = new ArrayList<>(flavour.sigAlgs());
        for (SigAlgEntry e : flavour.sigAlgs()) {
            sigAlgs.add(new SigAlgEntry(Op.PATH, e.sigAlg(), e.minBits(), e.maxBits()));
        }
        EnumSet<Feature> features = EnumSet.of(Feature.REJECTS_TRAILING_DATA, Feature.POLICY_EXTENSIONS);
        features.addAll(flavour.pathFeatures());
        return new Handshake(
                Ids.CONTRACT_VERSION,
                flavour.name(),
                version,
                build,
                EnumSet.of(Op.PARSE, Op.VERIFY, Op.PATH),
                sigAlgs,
                EnumSet.of(Field.SERIAL, Field.ISSUER, Field.SUBJECT, Field.VALIDITY, Field.EXTENSIONS),
                features);
    }

    @Override
    public Verdict run(Request request) {
        try {
            return switch (request) {
                case Request.Parse p -> new Verdict.Parsed(view(decode(p.der())));
                case Request.Verify v -> receivedTbs ? ReceivedTbs.verify(this, v) : verify(v);
                case Request.Path p -> BcPath.path(this, p);
            };
        } catch (Refused e) {
            return e.reject;
        } catch (RuntimeException e) {
            return new Verdict.Reject(RejectClass.OTHER, Worker.describe(e));
        } catch (Error e) {
            if (flavour.rejectError().test(e)) {
                return new Verdict.Reject(RejectClass.ALGORITHM, Worker.describe(e));
            }
            throw e;
        }
    }

    /** A reject decided inside a step, with the class of that step. */
    /**
     * The content types that bcprov's {@code CertificateFactory} reads as a SignedData: PKCS#7 and SM2
     * ({@code jcajce/provider/asymmetric/x509/CertificateFactory.getCertificate}); bc-fips reads the first only, and
     * neither is a certificate.
     */
    private static final Set<String> SIGNED_DATA = Set.of("1.2.840.113549.1.7.2", "1.2.156.10197.6.1.4.2.2");

    /**
     * The dotted OID that is the first element of the SEQUENCE {@code der} starts with, read by BC's reader, or null
     * if that element is not an OBJECT IDENTIFIER or cannot be read.
     */
    private static String firstOid(byte[] der) {
        // A SEQUENCE's identifier is one octet; its length is one octet, or one plus the count the first gives
        // (0x80, indefinite, has none).
        int header = 2 + (der.length > 1 && (der[1] & 0xff) > 0x80 ? der[1] & 0x7f : 0);
        // Only an OBJECT IDENTIFIER is read: a certificate's first element, its TBS, is not.
        if (der.length <= header || der[header] != 0x06) {
            return null;
        }
        try (ASN1InputStream r = new ASN1InputStream(
                new ByteArrayInputStream(der, header, der.length - header), der.length)) {
            return r.readObject() instanceof ASN1ObjectIdentifier o ? o.getId() : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    static final class Refused extends Exception {
        private static final long serialVersionUID = 1L;
        final transient Verdict.Reject reject;

        Refused(RejectClass cls, String detail) {
            super(detail, null, false, false);
            reject = new Verdict.Reject(cls, detail);
        }

        Refused(RejectClass cls, Exception cause) {
            this(cls, Worker.describe(cause));
        }
    }

    /**
     * The certificate of {@code der} as {@code CertificateFactory} decodes it. {@code generateCertificate} reads
     * anything that does not start with a SEQUENCE as PEM, reads a SEQUENCE whose first element is a SignedData
     * content type as a SignedData and returns its first certificate, and leaves octets after the certificate in
     * the stream: all three are refused here.
     */
    X509Certificate decode(byte[] der) throws Refused {
        if (der.length == 0 || der[0] != 0x30) {
            throw new Refused(RejectClass.ENCODING,
                    "shim: the input does not start with a SEQUENCE (0x30), which CertificateFactory would read as PEM");
        }
        String contentType = firstOid(der);
        if (contentType != null && SIGNED_DATA.contains(contentType)) {
            throw new Refused(RejectClass.STRUCTURE, "shim: a SignedData (content type " + contentType
                    + "), whose first certificate CertificateFactory would return");
        }
        ByteArrayInputStream in = new ByteArrayInputStream(der);
        Certificate c;
        try {
            c = factory.generateCertificate(in);
        } catch (CertificateException e) {
            throw new Refused(RejectClass.ENCODING, e);
        }
        if (c == null) {
            throw new Refused(RejectClass.ENCODING, "shim: CertificateFactory returned no certificate");
        }
        if (in.available() > 0) {
            throw new Refused(RejectClass.ENCODING,
                    "shim: " + in.available() + " bytes of trailing data after the certificate");
        }
        if (!(c instanceof X509Certificate x)) {
            throw new Refused(RejectClass.STRUCTURE, "shim: not an X.509 certificate: " + c.getClass().getName());
        }
        return x;
    }

    /**
     * The certificate of {@code der} if the Parse op accepts it, its fields read as Parse reads them (bc-fips decodes
     * lazily, so this is where it fails), else the Parse op's reject.
     */
    X509Certificate accept(byte[] der) throws Refused {
        try {
            X509Certificate c = decode(der);
            view(c);
            return c;
        } catch (RuntimeException e) {
            throw new Refused(RejectClass.OTHER, e);
        } catch (Error e) {
            if (flavour.rejectError().test(e)) {
                throw new Refused(RejectClass.ALGORITHM, Worker.describe(e));
            }
            throw e;
        }
    }

    /**
     * The declared fields, each from BC's accessors: the names and the TBS are BC's DER re-encoding (hence
     * {@link Provenance#REENCODED}), the extnValue contents are the received octets, which BC keeps.
     */
    static FieldView view(X509Certificate c) throws Refused {
        FieldView v = new FieldView();
        // BC refuses a non-minimal INTEGER, so the minimal two's complement is the received content.
        v.serial = c.getSerialNumber().toByteArray();
        v.issuer = new Name(Provenance.REENCODED, c.getIssuerX500Principal().getEncoded());
        v.subject = new Name(Provenance.REENCODED, c.getSubjectX500Principal().getEncoded());
        v.validity = new Validity(time(c.getNotBefore()), time(c.getNotAfter()));
        TBSCertificate tbs;
        try {
            tbs = TBSCertificate.getInstance(c.getTBSCertificate());
        } catch (CertificateException e) {
            throw new Refused(RejectClass.ENCODING, e);
        }
        List<FieldView.Extension> list = new ArrayList<>();
        Extensions extensions = tbs.getExtensions();
        if (extensions != null) {
            for (ASN1ObjectIdentifier oid : extensions.getExtensionOIDs()) {
                Extension e = extensions.getExtension(oid);
                byte[] encoded;
                try {
                    encoded = oid.getEncoded();
                } catch (IOException x) {
                    throw new Refused(RejectClass.ENCODING, x);
                }
                list.add(new FieldView.Extension(contents(encoded), e.isCritical(), e.getExtnValue().getOctets()));
            }
        }
        v.extensions = list;
        return v;
    }

    private static Time time(Date d) {
        return new Time(Math.floorDiv(d.getTime(), 1000L), null);
    }

    /** The content octets of a DER TLV that BC encoded: a one-octet tag, a definite length, the contents. */
    static byte[] contents(byte[] tlv) {
        if (tlv.length < 2) {
            throw new IllegalStateException("a TLV of " + tlv.length + " octets");
        }
        int len = tlv[1] & 0xff;
        int at = 2;
        if (len >= 0x80) {
            int n = len & 0x7f;
            if (n == 0 || n > 3 || tlv.length < at + n) {
                throw new IllegalStateException("a TLV whose length has " + n + " octets");
            }
            len = 0;
            for (int i = 0; i < n; i++) {
                len = (len << 8) | (tlv[at++] & 0xff);
            }
        }
        if (len != tlv.length - at) {
            throw new IllegalStateException("a TLV of length " + len + " with " + (tlv.length - at) + " content octets");
        }
        return Arrays.copyOfRange(tlv, at, tlv.length);
    }

    private Verdict verify(Request.Verify v) throws Refused {
        X509Certificate c = decode(v.cert());
        PublicKey key = issuerKey(v.issuerSpki());
        try {
            c.verify(key, flavour.provider());
        } catch (SignatureException e) {
            throw new Refused(RejectClass.SIGNATURE, e);
        } catch (GeneralSecurityException e) {
            throw new Refused(RejectClass.ALGORITHM, e);
        }
        return new Verdict.Verified();
    }

    /**
     * The issuer key from the {@code KeyFactory} that the SPKI's algorithm OID names, the look-up that bcpkix's
     * {@code JcaContentVerifierProviderBuilder} makes. Octets after the SPKI are refused, as the C shims do.
     */
    PublicKey issuerKey(byte[] spki) throws Refused {
        ByteArrayInputStream in = new ByteArrayInputStream(spki);
        ASN1Primitive p;
        try (ASN1InputStream a = new ASN1InputStream(in)) {
            p = a.readObject();
        } catch (IOException e) {
            throw new Refused(RejectClass.ENCODING, e);
        }
        if (p == null) {
            throw new Refused(RejectClass.ENCODING, "shim: an empty issuer SPKI");
        }
        if (in.available() > 0) {
            throw new Refused(RejectClass.ENCODING,
                    "shim: " + in.available() + " bytes of trailing data after the issuer SPKI");
        }
        String oid = SubjectPublicKeyInfo.getInstance(p).getAlgorithm().getAlgorithm().getId();
        try {
            return KeyFactory.getInstance(oid, flavour.provider()).generatePublic(new X509EncodedKeySpec(spki));
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new Refused(RejectClass.ALGORITHM, e);
        }
    }
}
