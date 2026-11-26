// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import certfuzz.worker.Ids.PeerKind;
import certfuzz.worker.Ids.PurposeKind;
import java.util.List;
import java.util.OptionalInt;

/**
 * One unit of work for an adapter (spec 5.3), as the worker decoded it. The arrays are the adapter's to keep; the
 * worker does not reuse them.
 */
public sealed interface Request {
    /** The operation this request asks for. */
    Ids.Op op();

    /**
     * Decode a certificate.
     *
     * @param der the certificate DER, possibly followed by garbage
     */
    record Parse(byte[] der) implements Request {
        @Override
        public Ids.Op op() {
            return Ids.Op.PARSE;
        }
    }

    /**
     * Check a certificate's signature against an issuer public key.
     *
     * @param cert the certificate DER
     * @param issuerSpki the issuer's full SubjectPublicKeyInfo TLV
     */
    record Verify(byte[] cert, byte[] issuerSpki) implements Request {
        @Override
        public Ids.Op op() {
            return Ids.Op.VERIFY;
        }
    }

    /**
     * Build and validate a chain from {@code certs.get(leaf)} to a trust anchor (spec 5.7). Every index is below
     * {@code certs.size()}; the worker checked it.
     *
     * @param certs the pool, in the order the driver gave
     * @param leaf the index of the end-entity certificate
     * @param intermediates the indices offered as intermediates, in order
     * @param anchors the indices of the trust anchors, in order
     * @param context the validation context
     */
    record Path(List<byte[]> certs, int leaf, int[] intermediates, int[] anchors, PathContext context)
            implements Request {
        @Override
        public Ids.Op op() {
            return Ids.Op.PATH;
        }
    }

    /**
     * The validation context of a path request. A null item is a check the harness does not ask for.
     *
     * @param time the validation time, seconds since the Unix epoch
     * @param purpose the purpose the chain must be valid for, or null
     * @param peerName the name the leaf must match, or null
     * @param maxDepth the most intermediates a chain may have (0 to 255), or empty
     * @param policy the policy inputs, or null
     */
    record PathContext(long time, Purpose purpose, PeerName peerName, OptionalInt maxDepth, Policy policy) {}

    /**
     * What a chain must be valid for.
     *
     * @param kind the purpose
     * @param oid the OID content octets for {@link PurposeKind#OID}, else null
     */
    record Purpose(PurposeKind kind, byte[] oid) {}

    /**
     * The name the leaf must match: ASCII for a DNS name or an email address, 4 or 16 octets for an IP address
     * (the worker checked it).
     *
     * @param kind the kind of name
     * @param name the name
     */
    record PeerName(PeerKind kind, byte[] name) {}

    /**
     * The policy inputs of RFC 5280 6.1.1 (c) to (g).
     *
     * @param explicit initial-explicit-policy
     * @param inhibitAny initial-any-policy-inhibit
     * @param inhibitMap initial-policy-mapping-inhibit
     * @param initial user-initial-policy-set as OID content octets; empty means anyPolicy
     */
    record Policy(boolean explicit, boolean inhibitAny, boolean inhibitMap, List<byte[]> initial) {}
}
