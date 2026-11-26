// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

import certfuzz.worker.Ids.Feature;
import certfuzz.worker.Ids.Field;
import certfuzz.worker.Ids.Op;
import certfuzz.worker.Ids.SigAlg;
import java.util.List;
import java.util.Set;

/**
 * The declaration of the target (spec 5.2). The worker encodes the sets in ascending id order; the sig_alg entries
 * must already be strictly ascending by (op, sig_alg), else the worker refuses to start.
 *
 * @param contractVersion {@link Ids#CONTRACT_VERSION}
 * @param name the stack under test
 * @param version the stack's version
 * @param build free-form: features, backend, JDK
 * @param ops the operations the target performs
 * @param sigAlgs the algorithms the target verifies, per operation
 * @param fields the fields every accepted parse reports
 * @param features the behaviours the target declares
 */
public record Handshake(
        int contractVersion,
        String name,
        String version,
        String build,
        Set<Op> ops,
        List<SigAlgEntry> sigAlgs,
        Set<Field> fields,
        Set<Feature> features) {

    /**
     * An algorithm the target verifies for an operation.
     *
     * @param op the operation (Verify or Path)
     * @param sigAlg the algorithm
     * @param minBits the smallest key size in bits for RSA and DSA (0 to 2^32-1), or null for no sizes
     * @param maxBits the largest, or null; present exactly when {@code minBits} is
     */
    public record SigAlgEntry(Op op, SigAlg sigAlg, Long minBits, Long maxBits) {}
}
