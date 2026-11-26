// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import certfuzz.worker.Ids.Provenance;
import java.util.List;
import java.util.Optional;

/**
 * The field view of an accepted parse (spec 5.5). A field left null is not reported; an adapter reports exactly the
 * fields its handshake declares, which the driver checks. For the extension fields, {@code Optional.empty()} reports
 * that the extension is absent from the certificate.
 */
public final class FieldView {
    /** The INTEGER content octets of the serial number. */
    public byte[] serial;
    /** The issuer Name. */
    public Name issuer;
    /** The subject Name. */
    public Name subject;
    /** The validity. */
    public Validity validity;
    /** The full SubjectPublicKeyInfo TLV. */
    public byte[] spki;
    /** The raw extensions, in encoded order. */
    public List<Extension> extensions;
    /** basicConstraints. */
    public Optional<BasicConstraints> basicConstraints;
    /** keyUsage: the BIT STRING contents (unused-bits octet, then the bit octets). */
    public Optional<byte[]> keyUsage;
    /** extKeyUsage: OID content octets in encoded order, duplicates kept. */
    public Optional<List<byte[]>> extKeyUsage;
    /** subjectAltName. */
    public Optional<List<GeneralName>> subjectAltName;

    /** A view that reports no field. */
    public FieldView() {}

    /**
     * A Name.
     *
     * @param provenance where the octets come from
     * @param der the DER of the Name
     */
    public record Name(Provenance provenance, byte[] der) {}

    /**
     * One end of the validity.
     *
     * @param unix the instant as the target interprets it, in seconds since the Unix epoch, fractions floored
     * @param tlv the original UTCTime or GeneralizedTime TLV, or null if the target does not expose it
     */
    public record Time(long unix, byte[] tlv) {}

    /**
     * The validity.
     *
     * @param notBefore notBefore
     * @param notAfter notAfter
     */
    public record Validity(Time notBefore, Time notAfter) {}

    /**
     * One extension.
     *
     * @param oid the OID content octets
     * @param critical the critical flag (false when absent)
     * @param value the contents of the extnValue OCTET STRING
     */
    public record Extension(byte[] oid, boolean critical, byte[] value) {}

    /**
     * basicConstraints.
     *
     * @param ca cA (false when absent)
     * @param pathLen the pathLenConstraint INTEGER content octets, or null
     */
    public record BasicConstraints(boolean ca, byte[] pathLen) {}

    /**
     * A general name.
     *
     * @param tag the context-specific tag number of the choice, at most 30
     * @param value the content octets of the name
     */
    public record GeneralName(int tag, byte[] value) {}
}
