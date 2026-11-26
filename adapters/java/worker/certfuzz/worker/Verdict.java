// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import certfuzz.worker.Ids.Feature;
import certfuzz.worker.Ids.RejectClass;
import certfuzz.worker.Ids.SigAlg;

/**
 * An adapter's answer to one request (spec 5.4). Parsed answers a parse, Verified a verify and PathOk a path;
 * Reject and Unsupported answer any. A verdict that does not fit its request, or that cannot be encoded, is a bug of
 * the adapter: the worker sends ERROR and exits.
 */
public sealed interface Verdict {
    /**
     * The certificate was accepted by a parse.
     *
     * @param view the fields the handshake declares, each reported
     */
    record Parsed(FieldView view) implements Verdict {}

    /** The signature verified. */
    record Verified() implements Verdict {}

    /**
     * The request was rejected.
     *
     * @param cls the class, for grouping only
     * @param detail the stack's own message; unpaired surrogates become U+FFFD on the wire. An adapter's own
     *     rejection starts with {@code shim:}
     */
    record Reject(RejectClass cls, String detail) implements Verdict {}

    /**
     * The target cannot do what was asked; the operation is the request's.
     *
     * @param sigAlg the algorithm that was not supported, or null
     * @param keyBits the key size outside the declared range (0 to 2^32-1), or null
     * @param feature the feature that was missing, or null
     */
    record Unsupported(SigAlg sigAlg, Long keyBits, Feature feature) implements Verdict {}

    /**
     * A chain was built and validated.
     *
     * @param chain the indices of the chain in the pool, from the leaf to the anchor (unsigned), if the adapter
     *     declares {@link Feature#REPORTS_CHAIN}; else null
     */
    record PathOk(int[] chain) implements Verdict {}
}
