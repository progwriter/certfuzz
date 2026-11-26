// SPDX-License-Identifier: Apache-2.0
package certfuzz.bc;

import certfuzz.bc.Bc.Refused;
import certfuzz.worker.Ids.RejectClass;
import certfuzz.worker.Request;
import certfuzz.worker.Verdict;
import certfuzz.worker.Worker;
import java.io.IOException;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;

/**
 * Path (design 0009 D9): the JCA {@code CertPathBuilder} "PKIX" of the flavour's provider, as BC users build a path.
 * The anchors are {@code TrustAnchor}s without name constraints, the intermediates a {@code Collection} CertStore, the
 * leaf the target constraints, with the purpose as the selector's extended key usage; the date is the request's,
 * revocation is off, the depth unbounded unless asked. Each certificate of the pool must pass the Parse op's
 * acceptance first; one that does not is left out, and a leaf that does not is a reject (spec 5.7). The chain is
 * mapped back to the pool by object identity: BC hands back the objects it was given.
 *
 * <p>Must not hold anything a flavour decides (the provider, the declared features).
 */
final class BcPath {
    private BcPath() {}

    private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

    static Verdict path(Bc bc, Request.Path p) throws Refused {
        X509Certificate[] pool = new X509Certificate[p.certs().size()];
        boolean[] tried = new boolean[pool.length];
        X509Certificate leaf = bc.accept(p.certs().get(p.leaf()));
        pool[p.leaf()] = leaf;
        tried[p.leaf()] = true;
        List<X509Certificate> intermediates = new ArrayList<>();
        Set<Integer> offered = new LinkedHashSet<>();
        for (int at : p.intermediates()) {
            if (offered.add(at) && decoded(bc, p, pool, tried, at) != null && at != p.leaf()) {
                intermediates.add(pool[at]);
            }
        }
        Set<TrustAnchor> anchors = new LinkedHashSet<>();
        Set<Integer> trusted = new LinkedHashSet<>();
        for (int at : p.anchors()) {
            if (trusted.add(at) && decoded(bc, p, pool, tried, at) != null) {
                anchors.add(new TrustAnchor(pool[at], null));
            }
        }
        Map<Certificate, Integer> index = new IdentityHashMap<>();
        for (int i = 0; i < pool.length; i++) {
            if (pool[i] != null) {
                index.put(pool[i], i);
            }
        }

        X509CertSelector target = new X509CertSelector();
        target.setCertificate(leaf);
        Request.PathContext c = p.context();
        if (c.purpose() != null) {
            String oid = switch (c.purpose().kind()) {
                case SERVER_AUTH -> SERVER_AUTH;
                case CLIENT_AUTH -> CLIENT_AUTH;
                case ANY -> null;
                case OID -> oid(c.purpose().oid());
            };
            if (oid != null) {
                try {
                    target.setExtendedKeyUsage(Set.of(oid));
                } catch (IOException e) {
                    throw new Refused(RejectClass.OTHER, "shim: the selector does not take the purpose OID: "
                            + Worker.describe(e));
                }
            }
        }
        PKIXBuilderParameters params;
        try {
            params = new PKIXBuilderParameters(anchors, target);
        } catch (InvalidAlgorithmParameterException e) {
            throw new Refused(RejectClass.PATH, e);
        }
        long millis;
        try {
            millis = Math.multiplyExact(c.time(), 1000L);
        } catch (ArithmeticException e) {
            throw new Refused(RejectClass.TIME, "shim: the validation time does not fit a java.util.Date");
        }
        params.setDate(new Date(millis));
        params.setRevocationEnabled(false);
        // The JDK's default is 5; the contract's absent item is no limit.
        params.setMaxPathLength(c.maxDepth().isPresent() ? c.maxDepth().getAsInt() : -1);
        if (c.policy() != null) {
            params.setExplicitPolicyRequired(c.policy().explicit());
            params.setAnyPolicyInhibited(c.policy().inhibitAny());
            params.setPolicyMappingInhibited(c.policy().inhibitMap());
            Set<String> initial = new LinkedHashSet<>();
            for (byte[] o : c.policy().initial()) {
                initial.add(oid(o));
            }
            params.setInitialPolicies(initial);
        }
        PKIXCertPathBuilderResult result;
        try {
            params.addCertStore(CertStore.getInstance(
                    "Collection", new CollectionCertStoreParameters(intermediates), bc.flavour.provider()));
            result = (PKIXCertPathBuilderResult)
                    CertPathBuilder.getInstance("PKIX", bc.flavour.provider()).build(params);
        } catch (CertPathBuilderException e) {
            throw new Refused(classOf(e), e);
        } catch (InvalidAlgorithmParameterException | NoSuchAlgorithmException e) {
            throw new Refused(RejectClass.OTHER, "shim: " + Worker.describe(e));
        }
        List<Certificate> built = new ArrayList<>(result.getCertPath().getCertificates());
        built.add(result.getTrustAnchor().getTrustedCert());
        List<Integer> chain = new ArrayList<>();
        for (Certificate x : built) {
            Integer at = index.get(x);
            if (at == null) {
                throw new Refused(RejectClass.OTHER, "shim: a certificate of the chain is not in the pool");
            }
            chain.add(at);
            if (trusted.contains(at)) {
                break;
            }
        }
        return new Verdict.PathOk(chain.stream().mapToInt(Integer::intValue).toArray());
    }

    /** The certificate at {@code at}, decoded and accepted once, or null if the Parse op would reject it. */
    private static X509Certificate decoded(
            Bc bc, Request.Path p, X509Certificate[] pool, boolean[] tried, int at) {
        if (!tried[at]) {
            tried[at] = true;
            try {
                pool[at] = bc.accept(p.certs().get(at));
            } catch (Refused e) {
                pool[at] = null;
            }
        }
        return pool[at];
    }

    /** The dotted form of OID content octets, through BC's decoder of the DER of an OBJECT IDENTIFIER. */
    private static String oid(byte[] contents) throws Refused {
        if (contents.length > 0xffff) {
            throw new Refused(RejectClass.OTHER, "shim: an OID of the request is longer than 65535 octets");
        }
        int header = contents.length < 0x80 ? 2 : contents.length <= 0xff ? 3 : 4;
        byte[] der = new byte[header + contents.length];
        der[0] = 0x06;
        if (header == 2) {
            der[1] = (byte) contents.length;
        } else if (header == 3) {
            der[1] = (byte) 0x81;
            der[2] = (byte) contents.length;
        } else {
            der[1] = (byte) 0x82;
            der[2] = (byte) (contents.length >> 8);
            der[3] = (byte) contents.length;
        }
        System.arraycopy(contents, 0, der, header, contents.length);
        try {
            return ASN1ObjectIdentifier.getInstance(ASN1Primitive.fromByteArray(der)).getId();
        } catch (IOException | RuntimeException e) {
            throw new Refused(RejectClass.OTHER, "shim: BC does not take an OID of the request: " + Worker.describe(e));
        }
    }

    /**
     * The class of a builder's reject, for grouping only: a validity exception among the causes is Time; a key usage
     * or a target constraint (the leaf's extended key usage) Usage; a signature Signature; an unknown algorithm
     * Algorithm; the rest Path.
     */
    private static RejectClass classOf(CertPathBuilderException e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof CertificateExpiredException || t instanceof CertificateNotYetValidException) {
                return RejectClass.TIME;
            }
            if (t instanceof NoSuchAlgorithmException) {
                return RejectClass.ALGORITHM;
            }
        }
        String text = Worker.describe(e).toLowerCase(Locale.ROOT);
        if (text.contains("key usage") || text.contains("keyusage") || text.contains("targetcon")) {
            return RejectClass.USAGE;
        }
        if (text.contains("signature")) {
            return RejectClass.SIGNATURE;
        }
        if (text.contains("algorithm")) {
            return RejectClass.ALGORITHM;
        }
        return RejectClass.PATH;
    }
}
