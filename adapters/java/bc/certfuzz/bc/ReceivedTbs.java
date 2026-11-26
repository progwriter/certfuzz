// SPDX-License-Identifier: Apache-2.0
package certfuzz.bc;

import certfuzz.bc.Bc.Refused;
import certfuzz.worker.Ids.RejectClass;
import certfuzz.worker.Request;
import certfuzz.worker.Verdict;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.PublicKey;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.RuntimeOperatorException;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/**
 * Verify of the {@code +received-tbs} siblings: the signature over the TBS octets as the input holds them, with the
 * verifier bcpkix builds for BC users ({@code JcaContentVerifierProviderBuilder}, the flavour's provider), where
 * {@code X509Certificate.verify} signs over BC's DER re-encoding. Everything else is the plain flavour's: the input is
 * first decoded as Verify decodes it, the issuer key is the same, and the TBS signature algorithm must be the outer
 * one, as {@code X509Certificate.verify} requires. Must not hold anything a flavour decides.
 */
final class ReceivedTbs {
    private ReceivedTbs() {}

    static Verdict verify(Bc bc, Request.Verify v) throws Refused {
        byte[] der = v.cert();
        bc.decode(der);
        PublicKey key = bc.issuerKey(v.issuerSpki());
        ByteArrayInputStream in = new ByteArrayInputStream(der);
        byte[] tbs;
        TBSCertificate parsedTbs;
        AlgorithmIdentifier outer;
        byte[] signature;
        // decode() accepted the input, so it starts with a SEQUENCE whose identifier is one octet; its length is
        // one octet, or one plus the count the first gives (0x80, indefinite, has none).
        int header = 2 + (der.length > 1 && (der[1] & 0xff) > 0x80 ? der[1] & 0x7f : 0);
        if (der.length <= header || in.skip(header) != header) {
            throw new Refused(RejectClass.ENCODING, "shim: no TBSCertificate in the input");
        }
        try (ASN1InputStream r = new ASN1InputStream(in, der.length)) {
            int start = header;
            ASN1Primitive tbsObject = r.readObject();
            int end = der.length - in.available();
            if (tbsObject == null || end <= start) {
                throw new Refused(RejectClass.ENCODING, "shim: no TBSCertificate in the input");
            }
            tbs = Arrays.copyOfRange(der, start, end);
            parsedTbs = TBSCertificate.getInstance(tbsObject);
            outer = AlgorithmIdentifier.getInstance(r.readObject());
            if (!(r.readObject() instanceof ASN1BitString bits)) {
                throw new Refused(RejectClass.ENCODING, "shim: the signature is not a BIT STRING");
            }
            signature = bits.getOctets();
        } catch (IOException e) {
            throw new Refused(RejectClass.ENCODING, e);
        }
        if (!parsedTbs.getSignature().equals(outer)) {
            throw new Refused(RejectClass.ALGORITHM,
                    "shim: signature algorithm in TBS cert not same as outer cert (as X509Certificate.verify checks)");
        }
        ContentVerifier verifier;
        try {
            verifier = new JcaContentVerifierProviderBuilder().setProvider(bc.flavour.provider()).build(key).get(outer);
        } catch (OperatorCreationException e) {
            throw new Refused(RejectClass.ALGORITHM, e);
        }
        boolean ok;
        try (OutputStream out = verifier.getOutputStream()) {
            out.write(tbs);
            ok = verifier.verify(signature);
        } catch (IOException | RuntimeOperatorException e) {
            throw new Refused(RejectClass.SIGNATURE, e);
        }
        if (!ok) {
            throw new Refused(
                    RejectClass.SIGNATURE, "ContentVerifier.verify: the signature over the received TBS is not valid");
        }
        return new Verdict.Verified();
    }
}
